use ed25519_dalek::{Signature, VerifyingKey};
use pilot_proto::{
    ApprovalToken, ErrorCode, Identity, MAX_SAFE_JSON_INTEGER, Op, Params, valid_identifier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use url::{Host, Url};

mod enrollment;
mod webauthn;
pub use enrollment::{AttestationPolicy, Enrollment, EnrollmentError, TOFU_WARNING};
use webauthn::WebAuthnKey;
pub use webauthn::{FleetApproval, FleetAssertion, FleetPasskey};

const MAX_APPROVAL_TTL_MS: u64 = 300_000;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not read the config file")]
    Read(#[source] std::io::Error),
    #[error("invalid config TOML; check the fields and value types against examples/pilot.toml")]
    Parse,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("could not open or validate the locked approval journal")]
    Journal(#[source] std::io::Error),
    #[error(
        "approval journal is missing; provision it for a new Pilot with init-state or restore the existing journal"
    )]
    MissingJournal,
    #[error(
        "could not provision the approval journal (its parent must exist and the journal must be new): {0}"
    )]
    ProvisionJournal(#[source] std::io::Error),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub identity: Identity,
    pub console: ConsoleConfig,
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub policy: Policy,
    pub audit: Option<AuditConfig>,
    pub hosted_enrollment: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    pub url: Url,
    pub ca_cert: Option<PathBuf>,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub client_ca_cert: Option<PathBuf>,
    pub renewed_credentials: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub url: Url,
    #[serde(default)]
    pub operate_token_env: String,
    pub admin_token_env: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    pub file: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub allowed_ops: HashSet<Op>,
    pub requests_per_minute: usize,
    pub max_concurrent_sandboxes: usize,
    pub allowed_profiles: HashSet<String>,
    pub approval_keys: Vec<ApprovalKeyConfig>,
    pub approval_public_keys_hex: Vec<String>,
    pub approval_public_key_hex: Option<String>,
    pub replay_journal: Option<PathBuf>,
    pub approval_key_state: Option<PathBuf>,
    pub approval_rp_id: Option<String>,
    pub approval_origins: Vec<String>,
    pub attestation_policy: AttestationPolicy,
    pub attestation_roots: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ApprovalKeyConfig {
    Ed25519 {
        public_key_hex: String,
    },
    WebAuthn {
        credential_id: String,
        public_key_cose: String,
        rp_id: String,
        origins: Vec<String>,
    },
}

#[derive(Default)]
struct ApprovalKeys {
    ed25519: Vec<VerifyingKey>,
    webauthn: HashMap<String, WebAuthnKey>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allowed_ops: HashSet::new(),
            requests_per_minute: 60,
            max_concurrent_sandboxes: 0,
            allowed_profiles: HashSet::new(),
            approval_keys: Vec::new(),
            approval_public_keys_hex: Vec::new(),
            approval_public_key_hex: None,
            replay_journal: None,
            approval_key_state: None,
            approval_rp_id: None,
            approval_origins: Vec::new(),
            attestation_policy: AttestationPolicy::Hardware,
            attestation_roots: None,
        }
    }
}

fn clean_url(url: &Url) -> bool {
    url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let contents = fs::read_to_string(path).map_err(ConfigError::Read)?;
        let mut config: Self = toml::from_str(&contents).map_err(|_| ConfigError::Parse)?;
        config.validate()?;

        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        let relative_paths = [
            &mut config.console.client_cert,
            &mut config.console.client_key,
        ];
        for path in relative_paths
            .into_iter()
            .chain(config.console.ca_cert.iter_mut())
            .chain(config.console.client_ca_cert.iter_mut())
            .chain(config.console.renewed_credentials.iter_mut())
            .chain(config.policy.replay_journal.iter_mut())
            .chain(config.policy.approval_key_state.iter_mut())
            .chain(config.policy.attestation_roots.iter_mut())
            .chain(config.audit.iter_mut().map(|config| &mut config.file))
            .chain(config.hosted_enrollment.iter_mut())
        {
            if path.as_os_str().is_empty() {
                return Err(ConfigError::Invalid("local file paths must not be empty"));
            }
            *path = directory.join(&*path);
        }
        if let Some(bundle) = &config.console.renewed_credentials
            && [
                config.console.ca_cert.as_ref(),
                Some(&config.console.client_cert),
                Some(&config.console.client_key),
                config.console.client_ca_cert.as_ref(),
                config.policy.replay_journal.as_ref(),
                config.audit.as_ref().map(|audit| &audit.file),
            ]
            .into_iter()
            .flatten()
            .any(|path| {
                path == bundle
                    || fs::canonicalize(path).ok().is_some_and(|path| {
                        fs::canonicalize(bundle).is_ok_and(|bundle| path == bundle)
                    })
            })
        {
            return Err(ConfigError::Invalid(
                "console.renewed_credentials must be a dedicated file",
            ));
        }
        config.validate_enrollment_paths()?;
        Ok(config)
    }

    pub fn approval_fingerprints(&self) -> Result<Vec<String>, EnrollmentError> {
        let mut fingerprints = self
            .policy
            .verification_keys()?
            .ed25519
            .iter()
            .map(|key| format!("ed25519 {}", hex::encode(Sha256::digest(key.as_bytes()))))
            .collect::<Vec<_>>();
        if let Some(path) = &self.policy.approval_key_state {
            let keys = Enrollment::read_keys(path, &self.identity, &self.policy)?;
            let keys = self.policy.verification_keys_with(&keys)?;
            for id in keys.webauthn.keys() {
                let bytes = webauthn::decode(id, webauthn::MAX_CREDENTIAL_ID_BYTES)
                    .ok_or(EnrollmentError::InvalidState)?;
                fingerprints.push(format!("webauthn {}", hex::encode(Sha256::digest(bytes))));
            }
        }
        fingerprints.sort();
        fingerprints.dedup();
        Ok(fingerprints)
    }

    fn validate_enrollment_paths(&self) -> Result<(), ConfigError> {
        let Some(state) = &self.policy.approval_key_state else {
            return Ok(());
        };
        let lock = enrollment::sidecar(state, ".lock");
        let default_audit = enrollment::sidecar(state, ".audit.jsonl");
        let audit = self
            .audit
            .as_ref()
            .map_or(&default_audit, |audit| &audit.file);
        let paths = [
            Some(state),
            Some(&lock),
            Some(audit),
            self.console.ca_cert.as_ref(),
            Some(&self.console.client_cert),
            Some(&self.console.client_key),
            self.console.client_ca_cert.as_ref(),
            self.console.renewed_credentials.as_ref(),
            self.policy.replay_journal.as_ref(),
            self.policy.attestation_roots.as_ref(),
        ];
        for (index, path) in [state, &lock, audit].into_iter().enumerate() {
            if paths[index + 1..].iter().flatten().any(|other| {
                path == *other
                    || fs::canonicalize(path).ok().is_some_and(|path| {
                        fs::canonicalize(other).is_ok_and(|other| path == other)
                    })
            }) {
                return Err(ConfigError::Invalid(
                    "approval key state, its lock, and its audit must use dedicated files",
                ));
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.identity.valid() {
            return Err(ConfigError::Invalid("invalid account_id or pilot_id"));
        }
        if self.console.url.scheme() != "wss" || !clean_url(&self.console.url) {
            return Err(ConfigError::Invalid("console.url must be a clean wss URL"));
        }
        if self.console.client_ca_cert.is_some() != self.console.renewed_credentials.is_some() {
            return Err(ConfigError::Invalid(
                "configure both console.client_ca_cert and console.renewed_credentials to enable renewal",
            ));
        }
        if !clean_url(&self.runtime.url)
            || !matches!(self.runtime.url.path(), "" | "/")
            || !(self.runtime.url.scheme() == "https"
                || (self.runtime.url.scheme() == "http" && loopback(&self.runtime.url)))
        {
            return Err(ConfigError::Invalid(
                "runtime.url must be an HTTPS origin or a literal loopback HTTP origin",
            ));
        }
        let runtime = &self.runtime;
        if runtime.operate_token_env.is_empty() {
            return Err(ConfigError::Invalid(
                "configure runtime.operate_token_env for a scoped operate token and runtime.admin_token_env for a separate scoped admin token",
            ));
        }
        for name in [&runtime.operate_token_env, &runtime.admin_token_env] {
            let name = name.as_bytes();
            if !name
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return Err(ConfigError::Invalid(
                    "invalid runtime token environment variable name",
                ));
            }
        }
        if runtime.operate_token_env == runtime.admin_token_env {
            return Err(ConfigError::Invalid(
                "runtime token environment variable names must be distinct",
            ));
        }
        if self
            .policy
            .approval_keys
            .iter()
            .any(|key| matches!(key, ApprovalKeyConfig::WebAuthn { .. }))
        {
            return Err(ConfigError::Invalid(
                "remove WebAuthn blocks from the config and enroll passkeys with approval-key add",
            ));
        }
        self.policy.validate()?;
        if self.policy.approval_key_state.is_some() {
            if !self
                .policy
                .approval_rp_id
                .as_deref()
                .is_some_and(|rp_id| webauthn::valid_rp(rp_id, &self.policy.approval_origins))
            {
                return Err(ConfigError::Invalid(
                    "configure policy.approval_rp_id and policy.approval_origins for passkey enrollment",
                ));
            }
        } else if self.policy.approval_rp_id.is_some()
            || !self.policy.approval_origins.is_empty()
            || self.policy.attestation_roots.is_some()
            || self.policy.attestation_policy != AttestationPolicy::Hardware
        {
            return Err(ConfigError::Invalid(
                "configure policy.approval_key_state for passkey enrollment",
            ));
        }
        Ok(())
    }
}

impl Policy {
    fn validate_settings(&self) -> Result<(), ConfigError> {
        if self.allowed_ops.contains(&Op::HostAssess) {
            return Err(ConfigError::Invalid(
                "pilot.host.assess requires read-only assessment mode",
            ));
        }
        if [Op::HostInstall, Op::HostInstallManaged]
            .iter()
            .any(|op| self.allowed_ops.contains(op))
        {
            return Err(ConfigError::Invalid(
                "pilot.host.install requires a locally opted-in data center connection",
            ));
        }
        if !(1..=60_000).contains(&self.requests_per_minute) {
            return Err(ConfigError::Invalid(
                "requests_per_minute must be 1 through 60000",
            ));
        }
        if !self
            .allowed_profiles
            .iter()
            .all(|profile| valid_identifier(profile))
        {
            return Err(ConfigError::Invalid("invalid allowed_profiles entry"));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), ConfigError> {
        self.validate_settings()?;
        self.verification_keys()?;
        if self.uses_approval_journal() && self.replay_journal.is_none() {
            return Err(ConfigError::Invalid(
                "approval verification requires a replay journal",
            ));
        }
        Ok(())
    }

    fn uses_approval_journal(&self) -> bool {
        self.allowed_ops.contains(&Op::SandboxesDelete)
            || (self.allowed_ops.iter().any(|op| op.accepts_webauthn())
                && (self.approval_key_state.is_some()
                    || self
                        .approval_keys
                        .iter()
                        .any(|key| matches!(key, ApprovalKeyConfig::WebAuthn { .. }))))
    }

    fn verification_keys(&self) -> Result<ApprovalKeys, ConfigError> {
        self.verification_keys_with(&[])
    }

    fn verification_keys_with(
        &self,
        local_keys: &[ApprovalKeyConfig],
    ) -> Result<ApprovalKeys, ConfigError> {
        let ed25519 = self
            .approval_public_keys_hex
            .iter()
            .chain(self.approval_public_key_hex.iter())
            .map(|hex| decode_key(hex))
            .collect::<Result<_, _>>()?;
        let mut keys = ApprovalKeys {
            ed25519,
            ..ApprovalKeys::default()
        };
        for key in self.approval_keys.iter().chain(local_keys) {
            match key {
                ApprovalKeyConfig::Ed25519 { public_key_hex } => {
                    keys.ed25519.push(decode_key(public_key_hex)?);
                }
                ApprovalKeyConfig::WebAuthn {
                    credential_id,
                    public_key_cose,
                    rp_id,
                    origins,
                } => {
                    let key = WebAuthnKey::new(credential_id, public_key_cose, rp_id, origins)
                        .ok_or(ConfigError::Invalid("invalid WebAuthn approval key"))?;
                    if keys.webauthn.insert(credential_id.clone(), key).is_some() {
                        return Err(ConfigError::Invalid("duplicate WebAuthn credential ID"));
                    }
                }
            }
        }
        Ok(keys)
    }

    pub fn capabilities(&self) -> Vec<Op> {
        Op::ALL
            .into_iter()
            .filter(|op| self.allowed_ops.contains(op))
            .collect()
    }

    pub fn allowed_profiles(&self) -> Vec<String> {
        let mut profiles: Vec<_> = self.allowed_profiles.iter().cloned().collect();
        profiles.sort();
        profiles
    }

    pub fn journal_status(&self) -> &'static str {
        let Some(path) = &self.replay_journal else {
            return "not configured";
        };
        match Journal::inspect(path) {
            Ok(()) => "healthy",
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => "missing",
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                "locked by another process"
            }
            Err(_) => "unavailable or malformed",
        }
    }

    pub fn init_state(&self) -> Result<(), ConfigError> {
        self.validate()?;
        let path = self
            .replay_journal
            .as_deref()
            .ok_or(ConfigError::MissingJournal)?;
        Journal::initialize(path).map_err(ConfigError::ProvisionJournal)
    }
}

fn decode_key(value: &str) -> Result<VerifyingKey, ConfigError> {
    decode_hex::<32>(value)
        .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
        .filter(|key| !key.is_weak())
        .ok_or(ConfigError::Invalid("invalid Ed25519 public key"))
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || b"abcdef".contains(&b))
    {
        return None;
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).ok()?;
    Some(bytes)
}

struct Journal {
    path: PathBuf,
    file: File,
    seen: HashSet<[u8; 16]>,
    failed: bool,
}

impl Journal {
    fn initialize(path: &Path) -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        fs2::FileExt::try_lock_exclusive(&file)?;
        file.sync_all()?;
        Self::sync_parent(path)
    }

    fn sync_parent(_path: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            let parent = _path.parent().filter(|path| !path.as_os_str().is_empty());
            File::open(parent.unwrap_or_else(|| Path::new(".")))?.sync_all()?;
        }
        Ok(())
    }

    fn open(path: &Path) -> std::io::Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        fs2::FileExt::try_lock_exclusive(&file)?;
        Self::sync_parent(path)?;
        let seen = Self::read(&mut file)?;
        Ok(Self {
            path: path.into(),
            file,
            seen,
            failed: false,
        })
    }

    fn inspect(path: &Path) -> std::io::Result<()> {
        let mut file = File::open(path)?;
        fs2::FileExt::try_lock_shared(&file)?;
        Self::read(&mut file)?;
        Ok(())
    }

    fn read(file: &mut File) -> std::io::Result<HashSet<[u8; 16]>> {
        let mut seen = HashSet::new();
        let mut reader = BufReader::new(file);
        let mut record = [0; 33];
        while !reader.fill_buf()?.is_empty() {
            use std::io::Read;
            reader.read_exact(&mut record)?;
            let nonce = std::str::from_utf8(&record[..32])
                .ok()
                .and_then(decode_hex::<16>)
                .filter(|_| record[32] == b'\n')
                .filter(|nonce| seen.insert(*nonce));
            if nonce.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid approval journal",
                ));
            }
        }
        Ok(seen)
    }

    fn status(&self) -> &'static str {
        if self.failed {
            return "write failed";
        }
        let Ok(named) = fs::metadata(&self.path) else {
            return "missing or unavailable";
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !self.file.metadata().is_ok_and(|locked| {
                locked.dev() == named.dev() && locked.ino() == named.ino() && locked.nlink() > 0
            }) {
                return "replaced or unavailable";
            }
        }
        if !named.is_file() {
            return "replaced or unavailable";
        }
        "healthy"
    }

    fn consume(&mut self, nonce: [u8; 16]) -> Result<(), ErrorCode> {
        if self.status() != "healthy" {
            return Err(ErrorCode::Internal);
        }
        if self.seen.contains(&nonce) {
            return Err(ErrorCode::ApprovalReplayed);
        }
        let record = format!("{}\n", hex::encode(nonce));
        if self
            .file
            .write_all(record.as_bytes())
            .and_then(|()| self.file.sync_all())
            .is_err()
        {
            self.failed = true;
            return Err(ErrorCode::Internal);
        }
        self.seen.insert(nonce);
        if self.status() != "healthy" {
            return Err(ErrorCode::Internal);
        }
        Ok(())
    }
}

pub struct Guard {
    policy: Policy,
    identity: Identity,
    keys: ApprovalKeys,
    journal: Option<Journal>,
    requests: VecDeque<Instant>,
}

impl Guard {
    pub fn new(policy: Policy, identity: Identity) -> Result<Self, ConfigError> {
        policy.validate()?;
        let keys = policy.verification_keys()?;
        let journal = if policy.uses_approval_journal() {
            let path = policy
                .replay_journal
                .as_deref()
                .ok_or(ConfigError::MissingJournal)?;
            Some(Journal::open(path).map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => ConfigError::MissingJournal,
                _ => ConfigError::Journal(error),
            })?)
        } else {
            None
        };
        Ok(Self {
            policy,
            identity,
            keys,
            journal,
            requests: VecDeque::new(),
        })
    }

    pub fn admit_request(&mut self, now: Instant) -> Result<(), ErrorCode> {
        while self
            .requests
            .front()
            .is_some_and(|previous| now.duration_since(*previous) >= Duration::from_secs(60))
        {
            self.requests.pop_front();
        }
        if self.requests.len() >= self.policy.requests_per_minute {
            return Err(ErrorCode::RateLimited);
        }
        self.requests.push_back(now);
        Ok(())
    }

    pub fn capabilities(&self) -> Vec<Op> {
        self.policy.capabilities()
    }

    pub fn authorize_op(&self, op: Op, params: &Params) -> Result<(), ErrorCode> {
        if !self.policy.allowed_ops.contains(&op) {
            return Err(ErrorCode::Forbidden);
        }
        if let Params::Create(params) = params
            && !self.policy.allowed_profiles.contains(&params.profile_id)
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }

    pub fn check_capacity(&self, existing: usize) -> Result<(), ErrorCode> {
        if existing >= self.policy.max_concurrent_sandboxes {
            return Err(ErrorCode::CapacityExceeded);
        }
        Ok(())
    }

    pub fn journal_status(&self) -> &'static str {
        self.journal.as_ref().map_or("inactive", Journal::status)
    }

    // Keep this lock through the runtime call so a successful local removal
    // cannot race with dispatch of an approval verified using the retired key.
    pub fn verify_current_approval(
        &self,
        op: Op,
        params: &Params,
        approval: Option<&ApprovalToken>,
        now_ms: u64,
    ) -> Result<([u8; 16], Option<File>), ErrorCode> {
        if let Some(path) = &self.policy.approval_key_state
            && matches!(approval, Some(ApprovalToken::WebAuthn(_)))
        {
            let lock = enrollment::state_lock(path, false).map_err(|_| ErrorCode::Internal)?;
            let snapshot = Enrollment::read_keys(path, &self.identity, &self.policy)
                .map_err(|_| ErrorCode::Internal)?;
            let keys = self
                .policy
                .verification_keys_with(&snapshot)
                .map_err(|_| ErrorCode::Internal)?;
            let nonce = self.verify_with_keys(&keys, op, params, approval, now_ms)?;
            return Ok((nonce, Some(lock)));
        }
        self.verify_approval(op, params, approval, now_ms)
            .map(|nonce| (nonce, None))
    }

    pub fn verify_approval(
        &self,
        op: Op,
        params: &Params,
        approval: Option<&ApprovalToken>,
        now_ms: u64,
    ) -> Result<[u8; 16], ErrorCode> {
        self.verify_with_keys(&self.keys, op, params, approval, now_ms)
    }

    fn verify_with_keys(
        &self,
        keys: &ApprovalKeys,
        op: Op,
        params: &Params,
        approval: Option<&ApprovalToken>,
        now_ms: u64,
    ) -> Result<[u8; 16], ErrorCode> {
        let approval = approval.ok_or(ErrorCode::ApprovalRequired)?;
        let payload = approval.payload();
        if payload.op != op.as_str()
            || payload.account_id != self.identity.account_id
            || payload.pilot_id != self.identity.pilot_id
            || payload.params_sha256 != params.sha256()
            || payload.expires_at_ms > MAX_SAFE_JSON_INTEGER
        {
            return Err(ErrorCode::ApprovalInvalid);
        }
        let nonce = decode_hex::<16>(&payload.nonce).ok_or(ErrorCode::ApprovalInvalid)?;
        let message = payload.signing_bytes();
        let verified = match approval {
            ApprovalToken::Ed25519(approval) => {
                let signature =
                    decode_hex::<64>(&approval.signature).ok_or(ErrorCode::ApprovalInvalid)?;
                let signature = Signature::from_bytes(&signature);
                op.always_human()
                    && keys
                        .ed25519
                        .iter()
                        .any(|key| key.verify_strict(&message, &signature).is_ok())
            }
            ApprovalToken::WebAuthn(approval) => {
                op.accepts_webauthn()
                    && keys
                        .webauthn
                        .get(&approval.credential_id)
                        .is_some_and(|key| key.verify(approval, &message))
            }
        };
        if !verified {
            return Err(ErrorCode::ApprovalInvalid);
        }
        if payload.expires_at_ms <= now_ms {
            return Err(ErrorCode::ApprovalExpired);
        }
        if payload.expires_at_ms - now_ms > MAX_APPROVAL_TTL_MS {
            return Err(ErrorCode::ApprovalInvalid);
        }
        let journal = self.journal.as_ref().ok_or(ErrorCode::Internal)?;
        if journal.status() != "healthy" {
            return Err(ErrorCode::Internal);
        }
        if journal.seen.contains(&nonce) {
            return Err(ErrorCode::ApprovalReplayed);
        }
        Ok(nonce)
    }

    pub fn consume_approval(&mut self, nonce: [u8; 16]) -> Result<(), ErrorCode> {
        self.journal
            .as_mut()
            .ok_or(ErrorCode::Internal)?
            .consume(nonce)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn normal_config_rejects_assessment_operation() {
        let mut config: super::Config =
            toml::from_str(include_str!("../../../examples/pilot.toml")).unwrap();
        assert!(config.validate().is_ok());
        config
            .policy
            .allowed_ops
            .insert(pilot_proto::Op::HostAssess);
        assert!(matches!(
            config.validate(),
            Err(super::ConfigError::Invalid(
                "pilot.host.assess requires read-only assessment mode",
            ))
        ));
    }

    use super::*;

    #[test]
    fn approval_journal_reopens_and_rejects_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.log");
        assert_eq!(
            Journal::open(&path).err().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(!path.exists());
        Journal::initialize(&path).unwrap();
        {
            let mut journal = Journal::open(&path).unwrap();
            assert!(Journal::open(&path).is_err());
            journal.consume([42; 16]).unwrap();
        }
        assert_eq!(
            Journal::initialize(&path).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        let mut journal = Journal::open(&path).unwrap();
        assert_eq!(journal.consume([42; 16]), Err(ErrorCode::ApprovalReplayed));
        journal.consume([43; 16]).unwrap();
        drop(journal);
        fs::remove_file(&path).unwrap();
        assert_eq!(
            Journal::open(&path).err().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(!path.exists());
    }
}
