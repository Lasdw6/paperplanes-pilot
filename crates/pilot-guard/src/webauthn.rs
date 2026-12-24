use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use ed25519_dalek::VerifyingKey;
use pilot_proto::WebAuthnApproval;
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, Read},
};
use url::{Host, Url};

pub(super) const MAX_CREDENTIAL_ID_BYTES: usize = 1024;
const MAX_COSE_KEY_BYTES: usize = 1024;
const MAX_AUTHENTICATOR_DATA_BYTES: usize = 1024;
pub(super) const MAX_CLIENT_DATA_BYTES: usize = 4096;
const MAX_SIGNATURE_BYTES: usize = 128;

const AUTHENTICATOR_HEADER_BYTES: usize = 37;
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
const EXTENSION_DATA: u8 = 0x80;

pub(super) struct WebAuthnKey {
    key: PublicKey,
    rp_id_hash: [u8; 32],
    origins: Vec<String>,
}

enum PublicKey {
    Es256([u8; 65]),
    Ed25519([u8; 32]),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ClientData {
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    top_origin: Option<String>,
}

impl ClientData {
    pub(super) fn allows_origin(&self, origins: &[String]) -> bool {
        origins.contains(&self.origin)
            && !self.cross_origin
            && self
                .top_origin
                .as_ref()
                .is_none_or(|origin| origin == &self.origin)
    }
}

pub(super) fn valid_rp(rp_id: &str, origins: &[String]) -> bool {
    Host::parse(rp_id).is_ok_and(|host| host.to_string() == rp_id)
        && !origins.is_empty()
        && origins.iter().all(|origin| valid_origin(origin, rp_id))
}

impl WebAuthnKey {
    pub(super) fn new(
        credential_id: &str,
        cose: &str,
        rp_id: &str,
        origins: &[String],
    ) -> Option<Self> {
        decode(credential_id, MAX_CREDENTIAL_ID_BYTES)?;
        if !valid_rp(rp_id, origins) {
            return None;
        }
        let key = parse_cose_key(&decode(cose, MAX_COSE_KEY_BYTES)?)?;
        Some(Self {
            key,
            rp_id_hash: Sha256::digest(rp_id.as_bytes()).into(),
            origins: origins.to_vec(),
        })
    }

    pub(super) fn verify(&self, approval: &WebAuthnApproval, canonical_payload: &[u8]) -> bool {
        self.verify_assertion(
            &approval.authenticator_data,
            &approval.client_data_json,
            &approval.signature,
            canonical_payload,
        )
        .is_some()
    }

    fn verify_assertion(
        &self,
        authenticator_data: &str,
        client_data_json: &str,
        signature: &str,
        canonical_payload: &[u8],
    ) -> Option<()> {
        let client_bytes = decode(client_data_json, MAX_CLIENT_DATA_BYTES)?;
        let client: ClientData = serde_json::from_slice(&client_bytes).ok()?;
        let expected_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_payload));
        if client.kind != "webauthn.get"
            || client.challenge != expected_challenge
            || !client.allows_origin(&self.origins)
        {
            return None;
        }

        let mut signed = decode_authenticator_data(authenticator_data)?;
        if signed[..32] != self.rp_id_hash {
            return None;
        }
        let flags = signed[32];
        if flags & (USER_PRESENT | USER_VERIFIED) != (USER_PRESENT | USER_VERIFIED)
            || flags & ATTESTED_CREDENTIAL_DATA != 0
            || (flags & EXTENSION_DATA != 0) != (signed.len() > AUTHENTICATOR_HEADER_BYTES)
        {
            return None;
        }

        signed.extend_from_slice(&Sha256::digest(&client_bytes));
        let signature = decode(signature, MAX_SIGNATURE_BYTES)?;
        match &self.key {
            PublicKey::Es256(bytes) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, bytes)
                .verify(&signed, &signature)
                .ok(),
            PublicKey::Ed25519(bytes) => UnparsedPublicKey::new(&ED25519, bytes)
                .verify(&signed, &signature)
                .ok(),
        }
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct FleetAssertion {
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetApproval {
    pub manifest: String,
    pub assertion: FleetAssertion,
}

impl FleetApproval {
    pub fn verifies(&self, keys: &[FleetPasskey]) -> bool {
        keys.iter()
            .any(|key| key.verifies(&self.assertion, self.manifest.as_bytes()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetPasskey {
    credential_id: String,
    public_key_cose: String,
    rp_id: String,
    origins: Vec<String>,
}

impl FleetPasskey {
    pub fn read_pins(source: impl Read) -> io::Result<Vec<Self>> {
        let mut bytes = Vec::new();
        source.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
        let keys: Vec<Self> = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if bytes.len() > 64 * 1024 || keys.is_empty() || !keys.iter().all(Self::is_valid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid approval passkey pins",
            ));
        }
        Ok(keys)
    }

    fn key(&self) -> Option<WebAuthnKey> {
        WebAuthnKey::new(
            &self.credential_id,
            &self.public_key_cose,
            &self.rp_id,
            &self.origins,
        )
    }

    pub fn is_valid(&self) -> bool {
        self.key().is_some()
    }

    pub fn verifies(&self, assertion: &FleetAssertion, manifest: &[u8]) -> bool {
        self.credential_id == assertion.credential_id
            && self.key().is_some_and(|key| {
                key.verify_assertion(
                    &assertion.authenticator_data,
                    &assertion.client_data_json,
                    &assertion.signature,
                    manifest,
                )
                .is_some()
            })
    }
}

pub(super) fn decode(encoded: &str, limit: usize) -> Option<Vec<u8>> {
    if encoded.is_empty() || encoded.len() > (limit * 4).div_ceil(3) {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

fn decode_authenticator_data(encoded: &str) -> Option<Vec<u8>> {
    decode(encoded, MAX_AUTHENTICATOR_DATA_BYTES)
        .filter(|bytes| bytes.len() >= AUTHENTICATOR_HEADER_BYTES)
}

#[cfg(test)]
#[test]
fn assertion_encoding_matches_shared_boundaries() {
    let Some(installer) = std::env::var_os("PAPERPLANES_HOST_OPS_INSTALL") else {
        return;
    };
    let fixtures = std::path::PathBuf::from(installer).join("host-upgrade-vectors.json");
    let vectors: serde_json::Value =
        serde_json::from_reader(std::fs::File::open(fixtures).unwrap()).unwrap();
    for vector in vectors["assertion_cases"].as_array().unwrap() {
        let bytes = usize::try_from(vector["bytes"].as_u64().unwrap()).unwrap();
        let encoded = URL_SAFE_NO_PAD.encode(vec![0; bytes]);
        let field = vector["field"].as_str().unwrap();
        let decoded = match field {
            "credential_id" => decode(&encoded, MAX_CREDENTIAL_ID_BYTES),
            "authenticator_data" => decode_authenticator_data(&encoded),
            "client_data_json" => decode(&encoded, MAX_CLIENT_DATA_BYTES),
            "signature" => decode(&encoded, MAX_SIGNATURE_BYTES),
            _ => panic!("unexpected assertion field {field}"),
        };
        assert_eq!(
            decoded.is_some(),
            vector["valid"].as_bool().unwrap(),
            "{field} ({bytes} bytes)"
        );
    }
}

fn valid_origin(origin: &str, rp_id: &str) -> bool {
    let Ok(url) = Url::parse(origin) else {
        return false;
    };
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain("localhost")) => true,
        _ => false,
    };
    url.origin().ascii_serialization() == origin
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
        && url.host_str().is_some_and(|host| {
            host == rp_id
                || host
                    .strip_suffix(rp_id)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

fn parse_cose_key(mut encoded: &[u8]) -> Option<PublicKey> {
    let Value::Map(fields) = ciborium::de::from_reader(&mut encoded).ok()? else {
        return None;
    };
    if !encoded.is_empty() {
        return None;
    }
    let mut labels = HashMap::new();
    for (label, value) in fields {
        let label = i64::try_from(label.as_integer()?).ok()?;
        if label == -4 || labels.insert(label, value).is_some() {
            return None;
        }
    }

    let integer = |label| i64::try_from(labels.get(&label)?.as_integer()?).ok();
    let coordinate = |label| <[u8; 32]>::try_from(labels.get(&label)?.as_bytes()?.as_slice()).ok();
    match (integer(1)?, integer(3)?, integer(-1)?) {
        (2, -7, 1) => {
            let mut key = [0; 65];
            key[0] = 4;
            key[1..33].copy_from_slice(&coordinate(-2)?);
            key[33..].copy_from_slice(&coordinate(-3)?);
            Some(PublicKey::Es256(key))
        }
        (1, -8, 6) => {
            let key = coordinate(-2)?;
            let verifier = VerifyingKey::from_bytes(&key).ok()?;
            (!verifier.is_weak()).then_some(PublicKey::Ed25519(key))
        }
        _ => None,
    }
}
