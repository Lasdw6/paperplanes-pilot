use super::schema::{strict_json, valid};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pilot_proto::{Identity, valid_identifier};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use runtime_client::{HostedHttp, Runtime};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum EnrollmentError {
    #[error("could not read the local hosted enrollment or credentials")]
    Read(#[source] std::io::Error),
    #[error(
        "hosted enrollment requires an Ed25519 authority key at {0}; see the hosted enrollment guide"
    )]
    MissingAuthorityKey(PathBuf),
    #[error("invalid local hosted enrollment")]
    Invalid,
    #[error("hosted trust bundle does not match the independently verified SHA-256 pin")]
    Fingerprint,
    #[error(
        "hosted state journal is missing; use recover-hosted-state with a verified backup for an enrolled Pilot"
    )]
    MissingJournal,
    #[error("hosted enrollment marker and journal do not match; use recover-hosted-state")]
    RecoveryRequired,
    #[error("new hosted state requires an independently verified enrollment SHA-256 pin")]
    InitialPinRequired,
    #[error(
        "the Pilot gateway denied hosted state initialization; obtain one-time approval for this enrollment"
    )]
    AuthorizationDenied,
    #[error("could not obtain hosted state authorization from the Pilot gateway")]
    AuthorizationUnavailable,
    #[error("could not load Pilot credentials for hosted state authorization")]
    AuthorizationCredentials(#[source] pilot_link::TlsError),
    #[error(
        "no local hosted identity or journal survives; obtain recovery approval and initialize with --re-enroll"
    )]
    FullHostLoss,
    #[error(
        "create the protected identity directory beside the hosted enrollment file before initializing"
    )]
    MissingIdentityDirectory,
    #[error(
        "hosted enrollment identity record is missing; initialize a verified journal or recover from backup"
    )]
    MissingIdentity,
    #[error(
        "recovery without an enrollment marker requires --fence-through from the authorization issuer"
    )]
    RecoveryCutoffRequired,
    #[error("could not open or update the hosted state journal")]
    Journal(#[source] std::io::Error),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Enrollment {
    pub account_id: String,
    pub host_id: String,
    pub data_origin: String,
    data_listener_enabled: bool,
    management_url: Url,
    lifecycle_token_file: PathBuf,
    customer_delete_token_file: PathBuf,
    trust_admin_token_file: PathBuf,
    pub state_file: PathBuf,
    trust_root_id: String,
    root_public_jwk: Value,
    pub initial_signer_set: String,
    pub delete_issuer: String,
    bootstrap_issuer: Option<String>,
    pub customer_delete_keys: BTreeMap<String, Value>,
    pub profiles: Vec<Value>,
    pub placement: Value,
    pub max_sandboxes: u32,
}

pub(super) fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>, EnrollmentError> {
    let mut contents = Vec::new();
    let file = File::open(path).map_err(EnrollmentError::Read)?;
    if !file.metadata().map_err(EnrollmentError::Read)?.is_file() {
        return Err(EnrollmentError::Invalid);
    }
    file.take(maximum as u64 + 1)
        .read_to_end(&mut contents)
        .map_err(EnrollmentError::Read)?;
    if contents.len() > maximum {
        return Err(EnrollmentError::Invalid);
    }
    Ok(contents)
}

impl Enrollment {
    pub fn read(
        path: &Path,
        identity: &Identity,
        pin: Option<&str>,
    ) -> Result<(Self, Vec<u8>), EnrollmentError> {
        let bytes = read_bounded(path, 128 * 1024)?;
        if pin.is_some_and(|pin| hex::encode(Sha256::digest(&bytes)) != pin) {
            return Err(EnrollmentError::Fingerprint);
        }
        let enrollment: Self =
            serde_json::from_value(strict_json(&bytes).ok_or(EnrollmentError::Invalid)?)
                .map_err(|_| EnrollmentError::Invalid)?;
        enrollment.validate(identity)?;
        Ok((enrollment, bytes))
    }

    pub(super) fn bootstrap_issuer(&self) -> &str {
        self.bootstrap_issuer
            .as_deref()
            .unwrap_or(&self.delete_issuer)
    }

    pub(super) fn signer_revocation_path(&self, kid: &str) -> PathBuf {
        let context = (&self.account_id, &self.host_id, &self.trust_root_id, kid);
        let digest = Sha256::digest(serde_json::to_vec(&context).expect("string tuple"));
        self.state_file
            .with_file_name(format!("revoked-{}", hex::encode(digest)))
    }

    pub(super) fn validate(&self, identity: &Identity) -> Result<(), EnrollmentError> {
        let mut ids = HashSet::new();
        let origin = Url::parse(&self.data_origin).map_err(|_| EnrollmentError::Invalid)?;
        let valid_issuer = |raw: &str| {
            Url::parse(raw).is_ok_and(|issuer| {
                issuer.scheme() == "https"
                    && issuer.has_host()
                    && issuer.username().is_empty()
                    && issuer.password().is_none()
                    && issuer.fragment().is_none()
                    && issuer.query().is_none()
            })
        };
        if self.account_id != identity.account_id
            || !valid_identifier(&self.host_id)
            || !valid_identifier(&self.trust_root_id)
            || !self.data_listener_enabled
            || origin.scheme() != "https"
            || origin.origin().ascii_serialization() != self.data_origin
            || !valid_issuer(&self.delete_issuer)
            || !valid_issuer(self.bootstrap_issuer())
            || [
                &self.state_file,
                &self.lifecycle_token_file,
                &self.customer_delete_token_file,
                &self.trust_admin_token_file,
            ]
            .into_iter()
            .any(|path| !path.is_absolute())
            || !(1..=100).contains(&self.profiles.len())
            || self.max_sandboxes == 0
            || !valid("Placement", &self.placement)
            || !(1..=32).contains(&self.customer_delete_keys.len())
            || self.customer_delete_keys.iter().any(|(id, key)| {
                !valid_identifier(id) || point(key).is_none() || key == &self.root_public_jwk
            })
            || !self.profiles.iter().all(|profile| {
                valid("Profile", profile)
                    && ids.insert(profile["profile_id"].as_str().unwrap())
                    && profile["binding_tier"] == "hosted"
                    && profile["lease_policy"]["default_seconds"].as_u64()
                        <= profile["lease_policy"]["maximum_seconds"].as_u64()
                    && profile["data_operations"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|op| {
                            matches!(op.as_str(), Some("exec" | "files:read" | "files:write"))
                        })
            })
            || self.signer_version(&self.initial_signer_set).is_none()
        {
            return Err(EnrollmentError::Invalid);
        }
        Ok(())
    }

    pub fn http(&self, runtime: Option<&dyn Runtime>) -> Result<HostedHttp, EnrollmentError> {
        let read_token = |path: &Path| {
            let bytes = read_bounded(path, 4096)?;
            let token = String::from_utf8(bytes).map_err(|_| EnrollmentError::Invalid)?;
            let token = token.trim_end_matches(['\r', '\n']);
            if runtime.is_some_and(|runtime| runtime.contains_credential(token.as_bytes())) {
                return Err(EnrollmentError::Invalid);
            }
            Ok(token.to_owned())
        };
        HostedHttp::new(
            self.management_url.clone(),
            &read_token(&self.lifecycle_token_file)?,
            &read_token(&self.customer_delete_token_file)?,
            &read_token(&self.trust_admin_token_file)?,
        )
        .map_err(|_| EnrollmentError::Invalid)
    }

    pub fn signer_version(&self, signed_set: &str) -> Option<u64> {
        self.signer_claims(signed_set)?["version"].as_u64()
    }

    pub(super) fn signer_claims(&self, signed_set: &str) -> Option<Value> {
        let claims = verified_claims(signed_set, "pp-signers+jwt", |kid| {
            (kid == self.trust_root_id).then_some(&self.root_public_jwk)
        })?;
        if valid("SignerSetClaims", &claims)
            && claims["account_id"] == self.account_id
            && claims["root_id"] == self.trust_root_id
        {
            Some(claims)
        } else {
            None
        }
    }
}

fn point(jwk: &Value) -> Option<[u8; 65]> {
    if !valid("PublicJwk", jwk) {
        return None;
    }
    let mut point = [0; 65];
    point[0] = 4;
    if URL_SAFE_NO_PAD
        .decode_slice(jwk["x"].as_str()?, &mut point[1..33])
        .ok()?
        != 32
        || URL_SAFE_NO_PAD
            .decode_slice(jwk["y"].as_str()?, &mut point[33..])
            .ok()?
            != 32
    {
        return None;
    }
    Some(point)
}

pub(super) fn verified_claims<'a>(
    compact: &str,
    purpose: &str,
    key: impl FnOnce(&str) -> Option<&'a Value>,
) -> Option<Value> {
    verified_claims_bounded(compact, purpose, 8192, key)
}

pub(super) fn verified_claims_bounded<'a>(
    compact: &str,
    purpose: &str,
    maximum: usize,
    key: impl FnOnce(&str) -> Option<&'a Value>,
) -> Option<Value> {
    if compact.len() > maximum {
        return None;
    }
    let (input, signature) = compact.rsplit_once('.')?;
    let (header, claims) = input.split_once('.')?;
    let header = strict_json(&URL_SAFE_NO_PAD.decode(header).ok()?)?;
    if header.as_object()?.len() != 3 || header["alg"] != "ES256" || header["typ"] != purpose {
        return None;
    }
    let key = point(key(header["kid"].as_str()?)?)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key)
        .verify(input.as_bytes(), &URL_SAFE_NO_PAD.decode(signature).ok()?)
        .ok()?;
    strict_json(&URL_SAFE_NO_PAD.decode(claims).ok()?)
}
