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

impl Authority {
    pub(super) fn load(enrollment: &Path) -> Result<Option<Self>, EnrollmentError> {
        let path = enrollment.with_added_extension("authority.der");
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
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
        let encoded = read_bounded(&path, 4096)?;
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(&encoded)
            .map(|key| Some(Self(key)))
            .map_err(|_| EnrollmentError::Invalid)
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
        if request.body.len() > 4096 {
            return None;
        }
        let id = Uuid::parse_str(&request.request_id).ok()?;
        if id.get_version_num() != 4
            || id.get_variant() != Variant::RFC4122
            || id.to_string() != request.request_id
        {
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
        let issued_at = unix_ms() / 1000;
        let digest = hex::encode(Sha256::digest(request.body.as_bytes()));
        let input = format!(
            "paperplanes.host-authority.v1\nPOST\n{}\n{}\n{}\n{}",
            request.path, digest, request.request_id, issued_at
        );
        let signature = URL_SAFE_NO_PAD.encode(self.0.sign(input.as_bytes()).as_ref());
        Some(json!({
            "type": "host.authority.proof",
            "request_id": request.request_id,
            "issued_at": issued_at,
            "signature": signature,
        }))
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
