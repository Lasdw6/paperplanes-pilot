use crate::{
    ApprovalKeyConfig, Config, ConfigError, Journal, Policy,
    webauthn::{ClientData, MAX_CLIENT_DATA_BYTES, MAX_CREDENTIAL_ID_BYTES, WebAuthnKey, decode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use pilot_audit::{ApprovalKeyEvent, ApprovalKeyRecord, Audit};
use pilot_proto::{Identity, unix_ms};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use webauthn_attestation_ca::{AttestationCaList, SerialisableAttestationCa};
use webauthn_rs_core::{WebauthnCore, proto::*};

const REGISTRATION_FORMAT: &str = "paperplanes.passkey-registration.v1";
const CHALLENGE_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_ATTESTATION_BYTES: usize = 64 * 1024;
const MAX_REGISTRATION_BYTES: usize = 128 * 1024;
const MAX_STATE_BYTES: usize = 1024 * 1024;
const YUBICO_ROOTS: &[u8] = include_bytes!("../../../install/attestation-roots.pem");

pub const TOFU_WARNING: &str =
    "Trust on first use: the console could substitute its own key during enrollment or rotation.";

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum AttestationPolicy {
    #[default]
    Hardware,
    Any,
}

impl AttestationPolicy {
    pub fn warning(self) -> Option<&'static str> {
        (self == Self::Any).then_some(TOFU_WARNING)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Any => "any",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EnrollmentError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(
        "could not open or lock the approval key state; retry if a local change or approval is in progress: {0}"
    )]
    Lock(#[source] io::Error),
    #[error("could not read or write approval key state: {0}")]
    State(#[source] io::Error),
    #[cfg(unix)]
    #[error(
        "run approval-key commands as the Pilot service user (for example, sudo -u pilot pilot approval-key). The service user must own the approval key state directory"
    )]
    ServiceUser,
    #[error("approval key state is invalid or belongs to another Pilot")]
    InvalidState,
    #[error("issue a fresh approval-key challenge before adding a passkey")]
    Challenge,
    #[error("invalid registration file")]
    Registration,
    #[error("unrecognized passkey registration format")]
    Format,
    #[error("registration challenge, type or origin does not match local policy")]
    ClientData,
    #[error("passkey attestation failed verification or is disallowed by local policy: {0:?}")]
    Attestation(#[source] webauthn_rs_core::error::WebauthnError),
    #[error("passkey is incompatible with the configured attestation policy")]
    AttestationPolicy,
    #[error("could not load valid attestation roots")]
    Roots,
    #[error("approval credential ID is already enrolled")]
    DuplicateKey,
    #[error("no enrolled passkey has that credential ID")]
    MissingKey,
    #[error("could not write approval key audit record: {0}")]
    Audit(#[source] io::Error),
}

#[derive(Deserialize)]
struct Registration {
    format: String,
    credential_id: String,
    attestation_object: String,
    client_data_json: String,
}

#[derive(Deserialize)]
struct AttestationHeader {
    fmt: String,
    #[serde(rename = "attStmt")]
    statement: Value,
}

#[derive(Serialize, Deserialize)]
struct Challenge {
    value: String,
    issued_at_ms: u64,
    verification: RegistrationState,
}

#[derive(Serialize, Deserialize)]
struct StoredPasskey {
    credential_id: String,
    public_key_cose: String,
    rp_id: String,
    attestation_policy: AttestationPolicy,
}

#[derive(Serialize, Deserialize)]
struct State {
    identity: Identity,
    challenge: Option<Challenge>,
    keys: Vec<StoredPasskey>,
}

#[derive(Clone, Copy)]
enum KeyChange {
    Add,
    Remove,
}

pub struct Enrollment {
    path: PathBuf,
    audit_path: PathBuf,
    state: State,
    _lock: File,
}

impl Enrollment {
    pub fn lock(config: &Config) -> Result<Option<Self>, EnrollmentError> {
        let Some(path) = &config.policy.approval_key_state else {
            return Ok(None);
        };
        #[cfg(unix)]
        {
            let user = rustix::process::geteuid();
            if user.is_root()
                || user.as_raw() != state_owner(path).map_err(EnrollmentError::State)?
            {
                return Err(EnrollmentError::ServiceUser);
            }
        }
        let lock = state_lock(path, true)?;
        let state = Self::read_state(path, &config.identity)?;
        Ok(Some(Self {
            path: path.clone(),
            audit_path: config
                .audit
                .as_ref()
                .map_or_else(|| sidecar(path, ".audit.jsonl"), |audit| audit.file.clone()),
            state,
            _lock: lock,
        }))
    }

    fn read_state(path: &Path, identity: &Identity) -> Result<State, EnrollmentError> {
        let state = match File::open(path) {
            Ok(file) => {
                #[cfg(unix)]
                check_state_file(path, &file).map_err(EnrollmentError::State)?;
                let bytes = read_bounded(file, MAX_STATE_BYTES).map_err(EnrollmentError::State)?;
                serde_json::from_slice(&bytes).map_err(|_| EnrollmentError::InvalidState)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => State {
                identity: identity.clone(),
                challenge: None,
                keys: Vec::new(),
            },
            Err(error) => return Err(EnrollmentError::State(error)),
        };
        if state.identity != *identity {
            return Err(EnrollmentError::InvalidState);
        }
        Ok(state)
    }

    pub(super) fn read_keys(
        path: &Path,
        identity: &Identity,
        policy: &Policy,
    ) -> Result<Vec<ApprovalKeyConfig>, EnrollmentError> {
        let (rp_id, origins) = relying_party(policy)?;
        let hardware = policy.attestation_policy == AttestationPolicy::Hardware;
        Self::read_state(path, identity)?
            .keys
            .into_iter()
            .map(|key| {
                if key.rp_id != rp_id
                    || (hardware && key.attestation_policy != AttestationPolicy::Hardware)
                {
                    return Err(EnrollmentError::AttestationPolicy);
                }
                Ok(ApprovalKeyConfig::WebAuthn {
                    credential_id: key.credential_id,
                    public_key_cose: key.public_key_cose,
                    rp_id: rp_id.into(),
                    origins: origins.to_vec(),
                })
            })
            .collect()
    }

    pub fn challenge(&mut self, policy: &Policy) -> Result<String, EnrollmentError> {
        let core = core(policy)?;
        let hardware = policy.attestation_policy == AttestationPolicy::Hardware;
        if hardware {
            roots(policy)?;
        }
        let builder = core
            .new_challenge_register_builder(b"pilot", "pilot", "Pilot approval")
            .map_err(EnrollmentError::Attestation)?
            .credential_algorithms(vec![COSEAlgorithm::ES256, COSEAlgorithm::EDDSA])
            .user_verification_policy(UserVerificationPolicy::Required)
            .reject_synchronised_authenticators(hardware);
        let (options, verification) = core
            .generate_challenge_register(builder)
            .map_err(EnrollmentError::Attestation)?;
        let value = URL_SAFE_NO_PAD.encode(options.public_key.challenge);
        self.state.challenge = Some(Challenge {
            value: value.clone(),
            issued_at_ms: unix_ms(),
            verification,
        });
        self.save().map_err(EnrollmentError::State)?;
        Ok(value)
    }

    pub fn add(&mut self, policy: &Policy, path: &Path) -> Result<(), EnrollmentError> {
        let file = File::open(path).map_err(|_| EnrollmentError::Registration)?;
        let bytes = read_bounded(file, MAX_REGISTRATION_BYTES)
            .map_err(|_| EnrollmentError::Registration)?;
        let challenge = self
            .state
            .challenge
            .take()
            .ok_or(EnrollmentError::Challenge)?;
        // Spend the challenge durably before verifying or storing a key.
        self.save().map_err(EnrollmentError::State)?;
        let age = unix_ms().checked_sub(challenge.issued_at_ms);
        if age.is_none_or(|age| age >= CHALLENGE_TTL.as_millis() as u64) {
            return Err(EnrollmentError::Challenge);
        }

        let key = verify_registration(&bytes, &challenge, policy)?;
        if self
            .state
            .keys
            .iter()
            .any(|existing| existing.credential_id == key.credential_id)
        {
            return Err(EnrollmentError::DuplicateKey);
        }
        let audit_digest = key.audit_digest()?;
        let attestation_policy = key.attestation_policy;
        self.state.keys.push(key);
        self.save_key_change(KeyChange::Add, &audit_digest, attestation_policy)
    }

    pub fn remove(&mut self, credential_id: &str) -> Result<(), EnrollmentError> {
        let index = self
            .state
            .keys
            .iter()
            .position(|key| key.credential_id == credential_id)
            .ok_or(EnrollmentError::MissingKey)?;
        let audit_digest = self.state.keys[index].audit_digest()?;
        let key = self.state.keys.remove(index);
        self.save_key_change(KeyChange::Remove, &audit_digest, key.attestation_policy)
    }

    fn save_key_change(
        &self,
        change: KeyChange,
        audit_digest: &str,
        attestation_policy: AttestationPolicy,
    ) -> Result<(), EnrollmentError> {
        let temp = self.stage().map_err(EnrollmentError::State)?;
        self.commit_key_change(temp, change, audit_digest, attestation_policy)
    }

    fn commit_key_change(
        &self,
        temp: tempfile::NamedTempFile,
        change: KeyChange,
        audit_digest: &str,
        attestation_policy: AttestationPolicy,
    ) -> Result<(), EnrollmentError> {
        use ApprovalKeyEvent::*;
        let (intent, success, failure, warning) = match change {
            KeyChange::Add => (
                ApprovalKeyAddIntent,
                ApprovalKeyAdd,
                ApprovalKeyAddFailed,
                attestation_policy.warning(),
            ),
            KeyChange::Remove => (
                ApprovalKeyRemoveIntent,
                ApprovalKeyRemove,
                ApprovalKeyRemoveFailed,
                None,
            ),
        };
        let mut audit = Audit::open(Some(&self.audit_path)).map_err(EnrollmentError::Audit)?;
        Journal::sync_parent(&self.audit_path).map_err(EnrollmentError::Audit)?;
        let change_id = uuid::Uuid::new_v4().to_string();
        let mut record = |event| {
            audit
                .approval_key(&ApprovalKeyRecord {
                    event,
                    account_id: &self.state.identity.account_id,
                    pilot_id: &self.state.identity.pilot_id,
                    recorded_at_ms: unix_ms(),
                    change_id: &change_id,
                    credential_id_sha256: audit_digest,
                    attestation_policy: attestation_policy.name(),
                    warning,
                })
                .map_err(EnrollmentError::Audit)
        };
        record(intent)?;
        let result = self.persist(temp);
        record(if result.is_ok() { success } else { failure })?;
        result.map_err(EnrollmentError::State)
    }

    fn save(&self) -> io::Result<()> {
        self.persist(self.stage()?)
    }

    fn stage(&self) -> io::Result<tempfile::NamedTempFile> {
        let bytes = serde_json::to_vec(&self.state)?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized approval key state",
            ));
        }
        let mut temp = tempfile::NamedTempFile::new_in(state_parent(&self.path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
            check_state_file(&self.path, temp.as_file())?;
        }
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        Ok(temp)
    }

    fn persist(&self, temp: tempfile::NamedTempFile) -> io::Result<()> {
        temp.persist(&self.path)?;
        Journal::sync_parent(&self.path)
    }
}

impl StoredPasskey {
    fn audit_digest(&self) -> Result<String, EnrollmentError> {
        let bytes = decode(&self.credential_id, MAX_CREDENTIAL_ID_BYTES)
            .ok_or(EnrollmentError::InvalidState)?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

pub(super) fn state_lock(path: &Path, exclusive: bool) -> Result<File, EnrollmentError> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(unix)]
    if state_owner(path).map_err(EnrollmentError::Lock)? != rustix::process::geteuid().as_raw() {
        return Err(EnrollmentError::ServiceUser);
    }
    let lock = options
        .open(sidecar(path, ".lock"))
        .map_err(EnrollmentError::Lock)?;
    #[cfg(unix)]
    check_state_file(path, &lock).map_err(EnrollmentError::Lock)?;
    if exclusive {
        fs2::FileExt::try_lock_exclusive(&lock)
    } else {
        fs2::FileExt::try_lock_shared(&lock)
    }
    .map_err(EnrollmentError::Lock)?;
    Ok(lock)
}

fn state_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
fn state_owner(path: &Path) -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(state_parent(path))?.uid())
}

#[cfg(unix)]
fn check_state_file(path: &Path, file: &File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != state_owner(path)?
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(io::Error::other(
            "approval key state and lock must be regular files owned by the Pilot service user with mode 0600",
        ));
    }
    Ok(())
}

fn relying_party(policy: &Policy) -> Result<(&str, &[String]), EnrollmentError> {
    let rp_id = policy
        .approval_rp_id
        .as_deref()
        .ok_or(ConfigError::Invalid(
            "configure policy.approval_rp_id for passkey enrollment",
        ))?;
    Ok((rp_id, &policy.approval_origins))
}

fn core(policy: &Policy) -> Result<WebauthnCore, EnrollmentError> {
    let (rp_id, origins) = relying_party(policy)?;
    let origins = origins
        .iter()
        .map(|origin| origin.parse())
        .collect::<Result<_, _>>()
        .map_err(|_| ConfigError::Invalid("invalid policy.approval_origins entry"))?;
    Ok(WebauthnCore::new_unsafe_experts_only(
        "Paperplanes",
        rp_id,
        origins,
        CHALLENGE_TTL,
        None,
        None,
    ))
}

fn roots(policy: &Policy) -> Result<AttestationCaList, EnrollmentError> {
    let configured;
    let mut pem = if let Some(path) = &policy.attestation_roots {
        let file = File::open(path).map_err(|_| EnrollmentError::Roots)?;
        configured = read_bounded(file, MAX_STATE_BYTES).map_err(|_| EnrollmentError::Roots)?;
        configured.as_slice()
    } else {
        YUBICO_ROOTS
    };
    let mut roots = AttestationCaList::default();
    for cert in rustls_pemfile::certs(&mut pem) {
        let cert = cert.map_err(|_| EnrollmentError::Roots)?;
        // A configured root authorizes any authenticator it attests. The format and
        // hardware requirements are enforced separately on the verified response.
        let root: SerialisableAttestationCa = serde_json::from_value(serde_json::json!({
            "ca": URL_SAFE_NO_PAD.encode(cert),
            "aaguids": {},
            "blanket_allow": true,
        }))
        .map_err(|_| EnrollmentError::Roots)?;
        roots
            .insert(root.try_into().map_err(|_| EnrollmentError::Roots)?)
            .map_err(|_| EnrollmentError::Roots)?;
    }
    if roots.is_empty() {
        return Err(EnrollmentError::Roots);
    }
    Ok(roots)
}

fn verify_registration(
    bytes: &[u8],
    challenge: &Challenge,
    policy: &Policy,
) -> Result<StoredPasskey, EnrollmentError> {
    let registration: Registration =
        serde_json::from_slice(bytes).map_err(|_| EnrollmentError::Registration)?;
    if registration.format != REGISTRATION_FORMAT {
        return Err(EnrollmentError::Format);
    }
    let (rp_id, origins) = relying_party(policy)?;
    let raw_id = decode(&registration.credential_id, MAX_CREDENTIAL_ID_BYTES)
        .ok_or(EnrollmentError::Registration)?;
    let client_data_json = decode(&registration.client_data_json, MAX_CLIENT_DATA_BYTES)
        .ok_or(EnrollmentError::Registration)?;
    let client: ClientData =
        serde_json::from_slice(&client_data_json).map_err(|_| EnrollmentError::ClientData)?;
    if client.kind != "webauthn.create"
        || client.challenge != challenge.value
        || !client.allows_origin(origins)
    {
        return Err(EnrollmentError::ClientData);
    }

    let attestation_object = decode(&registration.attestation_object, MAX_ATTESTATION_BYTES)
        .ok_or(EnrollmentError::Registration)?;
    let mut cbor = attestation_object.as_slice();
    let header: AttestationHeader =
        ciborium::from_reader(&mut cbor).map_err(|_| EnrollmentError::Registration)?;
    if !cbor.is_empty()
        || (header.fmt == "none"
            && !matches!(header.statement, Value::Map(fields) if fields.is_empty()))
    {
        return Err(EnrollmentError::Registration);
    }
    let hardware = policy.attestation_policy == AttestationPolicy::Hardware;
    let roots = if hardware {
        if !matches!(header.fmt.as_str(), "packed" | "tpm" | "android-key") {
            return Err(EnrollmentError::AttestationPolicy);
        }
        Some(roots(policy)?)
    } else {
        None
    };
    let reg = RegisterPublicKeyCredential {
        id: registration.credential_id,
        raw_id,
        response: AuthenticatorAttestationResponseRaw {
            attestation_object,
            client_data_json,
            transports: None,
        },
        type_: "public-key".into(),
        extensions: Default::default(),
    };
    let verified = core(policy)?
        .register_credential(&reg, &challenge.verification, roots.as_ref())
        .map_err(EnrollmentError::Attestation)?;
    if verified.cred_id != reg.raw_id {
        return Err(EnrollmentError::Registration);
    }
    if hardware
        && (verified.backup_eligible
            || (verified.attestation_format == AttestationFormat::AndroidKey
                && !matches!(
                    verified.attestation.metadata,
                    AttestationMetadata::AndroidKey {
                        is_km_tee: true,
                        is_attest_tee: true,
                    }
                )))
    {
        return Err(EnrollmentError::AttestationPolicy);
    }
    let public_key_cose = encode_cose(verified.cred)?;
    WebAuthnKey::new(&reg.id, &public_key_cose, rp_id, origins)
        .ok_or(EnrollmentError::Registration)?;
    Ok(StoredPasskey {
        credential_id: reg.id,
        public_key_cose,
        rp_id: rp_id.to_owned(),
        attestation_policy: policy.attestation_policy,
    })
}

fn encode_cose(key: COSEKey) -> Result<String, EnrollmentError> {
    let int = |value: i64| Value::Integer(value.into());
    let (kind, curve, x, y) = match key.key {
        COSEKeyType::EC_EC2(ec)
            if key.type_ == COSEAlgorithm::ES256 && ec.curve == ECDSACurve::SECP256R1 =>
        {
            (2, 1, ec.x, Some(ec.y))
        }
        COSEKeyType::EC_OKP(okp)
            if key.type_ == COSEAlgorithm::EDDSA && okp.curve == EDDSACurve::ED25519 =>
        {
            (1, 6, okp.x, None)
        }
        _ => return Err(EnrollmentError::Registration),
    };
    let mut fields = vec![
        (int(1), int(kind)),
        (int(3), int(key.type_ as i64)),
        (int(-1), int(curve)),
        (int(-2), Value::Bytes(x)),
    ];
    if let Some(y) = y {
        fields.push((int(-3), Value::Bytes(y)));
    }
    let mut bytes = Vec::new();
    ciborium::into_writer(&Value::Map(fields), &mut bytes)
        .map_err(|_| EnrollmentError::Registration)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(super) fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn read_bounded(file: File, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized input",
        ));
    }
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn approval_state_and_lock_require_service_owned_private_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approval-keys.json");
        let lock_path = sidecar(&path, ".lock");
        drop(state_lock(&path, true).unwrap());
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            state_lock(&path, true),
            Err(EnrollmentError::Lock(_))
        ));

        let identity = Identity {
            account_id: "account".into(),
            pilot_id: "pilot".into(),
        };
        let state = State {
            identity: identity.clone(),
            challenge: None,
            keys: Vec::new(),
        };
        fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Enrollment::read_state(&path, &identity),
            Err(EnrollmentError::State(_))
        ));
    }

    #[test]
    fn failed_atomic_replace_audits_intent_and_failure_and_keeps_active_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approval-keys.json");
        let mut enrollment = Enrollment {
            _lock: state_lock(&path, true).unwrap(),
            audit_path: sidecar(&path, ".audit.jsonl"),
            path,
            state: State {
                identity: Identity {
                    account_id: "account".into(),
                    pilot_id: "pilot".into(),
                },
                challenge: None,
                keys: vec![StoredPasskey {
                    credential_id: "Y3JlZGVudGlhbA".into(),
                    public_key_cose: "test".into(),
                    rp_id: "console.example.test".into(),
                    attestation_policy: AttestationPolicy::Hardware,
                }],
            },
        };
        enrollment.save().unwrap();
        let digest = enrollment.state.keys.pop().unwrap().audit_digest().unwrap();
        let replacement = enrollment.stage().unwrap();
        fs::remove_file(replacement.path()).unwrap();

        assert!(matches!(
            enrollment.commit_key_change(
                replacement,
                KeyChange::Remove,
                &digest,
                AttestationPolicy::Hardware
            ),
            Err(EnrollmentError::State(_))
        ));
        let active = Enrollment::read_state(&enrollment.path, &enrollment.state.identity).unwrap();
        assert_eq!(active.keys.len(), 1);
        assert_eq!(active.keys[0].audit_digest().unwrap(), digest);
        let audit = fs::read_to_string(&enrollment.audit_path).unwrap();
        let audit: Vec<serde_json::Value> = audit
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[0]["event"], "approval_key_remove_intent");
        assert_eq!(audit[1]["event"], "approval_key_remove_failed");
        assert_eq!(audit[0]["change_id"], audit[1]["change_id"]);
    }
}
