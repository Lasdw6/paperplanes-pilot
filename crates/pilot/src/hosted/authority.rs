use super::enrollment::{EnrollmentError, read_bounded};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pilot_link::HostAuthorityChallenge;
use pilot_proto::unix_ms;
use ring::signature::Ed25519KeyPair;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, io::ErrorKind, path::Path};
use uuid::{Uuid, Variant};

pub(crate) const CAPABILITY: &str = "hosted.authority_proof.v1";

pub(super) struct Authority(Ed25519KeyPair);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    account_id: String,
    host_id: String,
    session_epoch: u64,
    nonce: String,
    sequence: u64,
}

/// The exact text a host authority key signs for one request.
pub fn authority_message(path: &str, body: &str, request_id: &str, issued_at: u64) -> String {
    let digest = hex::encode(Sha256::digest(body.as_bytes()));
    format!("paperplanes.host-authority.v1\nPOST\n{path}\n{digest}\n{request_id}\n{issued_at}")
}

impl Authority {
    pub(super) fn read(path: &Path) -> Result<Vec<u8>, EnrollmentError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Err(EnrollmentError::MissingAuthorityKey(path.to_owned()));
            }
            Err(error) => return Err(EnrollmentError::Read(error)),
        };
        if !metadata.is_file() {
            return Err(EnrollmentError::Invalid);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(EnrollmentError::Invalid);
            }
        }
        read_bounded(path, 4096)
    }

    pub(super) fn from_der(encoded: &[u8]) -> Result<Self, EnrollmentError> {
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(encoded)
            .map(Self)
            .map_err(|_| EnrollmentError::Invalid)
    }

    pub(super) fn load(enrollment: &Path) -> Result<Self, EnrollmentError> {
        Self::from_der(&Self::read(&super::Hosted::authority_key_path(enrollment))?)
    }

    pub(super) fn proof(
        &self,
        request: &HostAuthorityChallenge,
        account: &str,
        host: &str,
        epoch: u64,
        nonce: &str,
        applied: u64,
    ) -> Option<Value> {
        if !Self::well_formed(request) {
            return None;
        }
        let claim: Claim = serde_json::from_str(&request.body).ok()?;
        if claim.account_id != account
            || claim.host_id != host
            || claim.session_epoch != epoch
            || claim.nonce != nonce
        {
            return None;
        }
        match request.path.as_str() {
            "/authorize/watermark" if claim.sequence == applied => {}
            "/authorize/revocation"
                if claim.sequence > 0
                    && (claim.sequence == applied
                        || applied.checked_add(1) == Some(claim.sequence)) => {}
            _ => return None,
        }
        Some(self.answer(request))
    }

    /// Sign an activation request the root install worker has already accepted.
    #[cfg(unix)]
    pub(super) fn activation_proof(&self, request: &HostAuthorityChallenge) -> Option<Value> {
        (Self::well_formed(request) && request.path == "/authorize/datacenter-activation")
            .then(|| self.answer(request))
    }

    /// Tell the Console that the root install worker saved this cleanup receipt.
    #[cfg(unix)]
    pub(super) fn receipt_saved(&self, receipt: &Value) -> Option<Value> {
        let text = |name: &str| receipt[name].as_str();
        let number = |name: &str| receipt[name].as_u64();
        let input = format!(
            "paperplanes.datacenter.cleanup-receipt-saved.v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            text("account_id")?,
            text("host_id")?,
            number("session_epoch")?,
            text("operation_id")?,
            text("plan_sha256")?,
            text("remove_sha256")?,
            number("seq")?,
        );
        let mut saved = receipt.clone();
        saved["type"] = json!("host.operation.datacenter.receipt_saved.v1");
        saved["signature"] = json!(self.sign_bytes(input.as_bytes()));
        Some(saved)
    }

    fn well_formed(request: &HostAuthorityChallenge) -> bool {
        request.body.len() <= 4096
            && Uuid::parse_str(&request.request_id).is_ok_and(|id| {
                id.get_version_num() == 4
                    && id.get_variant() == Variant::RFC4122
                    && id.to_string() == request.request_id
            })
    }

    fn answer(&self, request: &HostAuthorityChallenge) -> Value {
        let issued_at = unix_ms() / 1000;
        json!({
            "type": "host.authority.proof",
            "request_id": request.request_id,
            "issued_at": issued_at,
            "signature": self.sign(request, issued_at),
        })
    }

    fn sign(&self, request: &HostAuthorityChallenge, issued_at: u64) -> String {
        let input = authority_message(&request.path, &request.body, &request.request_id, issued_at);
        self.sign_bytes(input.as_bytes())
    }

    pub(super) fn sign_bytes(&self, input: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(self.0.sign(input).as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{ED25519, KeyPair, UnparsedPublicKey},
    };

    #[test]
    fn signs_the_shared_authority_proof_vector() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../contracts/pilot-protocol/v1/authority-proof.json"
        ))
        .unwrap();
        let field = |name: &str| fixture[name].as_str().unwrap();
        let key =
            Ed25519KeyPair::from_seed_unchecked(&hex::decode(field("test_seed")).unwrap()).unwrap();
        assert_eq!(hex::encode(key.public_key()), field("public_key"));
        let request = HostAuthorityChallenge {
            kind: "host.authority.challenge".into(),
            request_id: field("request_id").into(),
            path: field("path").into(),
            body: field("body").into(),
        };
        assert_eq!(
            Authority(key).sign(&request, fixture["issued_at"].as_u64().unwrap()),
            field("signature")
        );
    }

    #[cfg(unix)]
    #[test]
    fn signs_the_shared_cleanup_receipt_vector() {
        let read = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        let vector = read(include_str!(
            "../../../../contracts/pilot-protocol/v1/authority-proof.json"
        ));
        let seed = hex::decode(vector["test_seed"].as_str().unwrap()).unwrap();
        let signer = Authority(Ed25519KeyPair::from_seed_unchecked(&seed).unwrap());
        let mut receipt = read(include_str!(
            "../../../../contracts/datacenter-install-v1/fixtures/hosted-cleanup-receipt.json"
        ));
        assert_eq!(
            signer.receipt_saved(&receipt).unwrap(),
            read(include_str!(
                "../../../../contracts/datacenter-install-v1/fixtures/hosted-cleanup-receipt-saved.json"
            ))
        );
        receipt["seq"] = Value::Null;
        assert!(signer.receipt_saved(&receipt).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn activation_proof_signs_only_the_activation_path() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Authority(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
        let mut request = HostAuthorityChallenge {
            kind: "host.authority.challenge".into(),
            request_id: Uuid::new_v4().to_string(),
            path: "/authorize/datacenter-activation".into(),
            body: "{}".into(),
        };
        assert!(signer.activation_proof(&request).is_some());
        // The ordinary path never signs an activation, whatever the body claims.
        assert!(signer.proof(&request, "a", "h", 1, "n", 0).is_none());
        request.path = "/authorize/watermark".into();
        assert!(signer.activation_proof(&request).is_none());
        request.path = "/authorize/datacenter-activation".into();
        request.request_id = "not-a-uuid".into();
        assert!(signer.activation_proof(&request).is_none());
    }

    #[test]
    fn missing_key_names_the_hosted_configuration_file() {
        let temp = tempfile::tempdir().unwrap();
        let enrollment = temp.path().join("hosted-enrollment.json");
        let expected = enrollment.with_added_extension("authority.der");
        assert!(
            matches!(Authority::load(&enrollment), Err(EnrollmentError::MissingAuthorityKey(path)) if path == expected)
        );
    }

    #[test]
    fn signs_exact_requests_for_the_active_local_host() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Authority(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
        let nonce = Uuid::new_v4().to_string();
        let mut request = HostAuthorityChallenge {
            kind: "host.authority.challenge".into(),
            request_id: Uuid::new_v4().to_string(),
            path: "/authorize/watermark".into(),
            body: json!({ "account_id": "alice", "host_id": "host-a",
                "session_epoch": 2, "nonce": nonce, "sequence": 3 })
            .to_string(),
        };
        for (account, host, epoch, nonce, applied) in [
            ("bob", "host-a", 2, nonce.as_str(), 3),
            ("alice", "host-b", 2, nonce.as_str(), 3),
            ("alice", "host-a", 3, nonce.as_str(), 3),
            ("alice", "host-a", 2, "wrong-nonce", 3),
            ("alice", "host-a", 2, nonce.as_str(), 2),
        ] {
            assert!(
                signer
                    .proof(&request, account, host, epoch, nonce, applied)
                    .is_none()
            );
        }
        let proof = signer
            .proof(&request, "alice", "host-a", 2, &nonce, 3)
            .unwrap();
        let body_digest = hex::encode(Sha256::digest(request.body.as_bytes()));
        let signed = format!(
            "paperplanes.host-authority.v1\nPOST\n/authorize/watermark\n{}\n{}\n{}",
            body_digest, request.request_id, proof["issued_at"]
        );
        let signature = URL_SAFE_NO_PAD
            .decode(proof["signature"].as_str().unwrap())
            .unwrap();
        UnparsedPublicKey::new(&ED25519, signer.0.public_key().as_ref())
            .verify(signed.as_bytes(), &signature)
            .unwrap();

        request.path = "/authorize/revocation".into();
        assert!(
            signer
                .proof(&request, "alice", "host-a", 2, &nonce, 2)
                .is_some()
        );
        assert!(
            signer
                .proof(&request, "alice", "host-a", 2, &nonce, 3)
                .is_some()
        );
        assert!(
            signer
                .proof(&request, "alice", "host-a", 2, &nonce, 1)
                .is_none()
        );
    }
}
