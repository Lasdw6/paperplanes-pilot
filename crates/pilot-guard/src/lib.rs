use ed25519_dalek::{Signature, VerifyingKey};
use pilot_proto::{Approval, ErrorCode, Identity, Op, Params, valid_identifier};
use serde::Deserialize;
use std::{
    collections::{HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use url::{Host, Url};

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub identity: Identity,
    pub console: ConsoleConfig,
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub policy: Policy,
    pub audit: Option<AuditConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    pub url: Url,
    pub ca_cert: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub client_ca_cert: Option<PathBuf>,
    pub renewed_credentials: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub url: Url,
    #[serde(default)]
    pub operate_token_env: String,
    pub admin_token_env: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    pub file: PathBuf,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub allowed_ops: HashSet<Op>,
    pub requests_per_minute: usize,
    pub max_concurrent_sandboxes: usize,
    pub allowed_profiles: HashSet<String>,
    pub approval_public_keys_hex: Vec<String>,
    pub approval_public_key_hex: Option<String>,
    pub replay_journal: Option<PathBuf>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allowed_ops: HashSet::new(),
            requests_per_minute: 60,
            max_concurrent_sandboxes: 0,
            allowed_profiles: HashSet::new(),
            approval_public_keys_hex: Vec::new(),
            approval_public_key_hex: None,
            replay_journal: None,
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
            &mut config.console.ca_cert,
            &mut config.console.client_cert,
            &mut config.console.client_key,
        ];
        for path in relative_paths
            .into_iter()
            .chain(config.console.client_ca_cert.iter_mut())
            .chain(config.console.renewed_credentials.iter_mut())
            .chain(config.policy.replay_journal.iter_mut())
            .chain(config.audit.iter_mut().map(|config| &mut config.file))
        {
            if path.as_os_str().is_empty() {
                return Err(ConfigError::Invalid("local file paths must not be empty"));
            }
            *path = directory.join(&*path);
        }
        if let Some(bundle) = &config.console.renewed_credentials
            && [
                Some(&config.console.ca_cert),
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
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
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
        self.policy.validate()
    }
}

impl Policy {
    fn validate(&self) -> Result<(), ConfigError> {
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
        let keys = self.verification_keys()?;
        if self.allowed_ops.contains(&Op::SandboxesDelete)
            && (keys.is_empty() || self.replay_journal.is_none())
        {
            return Err(ConfigError::Invalid(
                "allowing sandbox deletes requires an approval public key and a replay journal",
            ));
        }
        Ok(())
    }

    fn verification_keys(&self) -> Result<Vec<VerifyingKey>, ConfigError> {
        self.approval_public_keys_hex
            .iter()
            .chain(self.approval_public_key_hex.iter())
            .map(|encoded| {
                let bytes = decode_hex::<32>(encoded)
                    .ok_or(ConfigError::Invalid("invalid Ed25519 public key"))?;
                VerifyingKey::from_bytes(&bytes)
                    .ok()
                    .filter(|key| !key.is_weak())
                    .ok_or(ConfigError::Invalid("invalid Ed25519 public key"))
            })
            .collect()
    }

    pub fn capabilities(&self) -> Vec<Op> {
        Op::ALL
            .into_iter()
            .filter(|op| self.allowed_ops.contains(op))
            .collect()
    }

    pub fn init_state(&self) -> Result<(), ConfigError> {
        self.validate()?;
        if !self.allowed_ops.contains(&Op::SandboxesDelete) {
            return Err(ConfigError::Invalid(
                "init-state requires deletes to be enabled",
            ));
        }
        let path = self
            .replay_journal
            .as_deref()
            .ok_or(ConfigError::MissingJournal)?;
        Journal::initialize(path).map_err(ConfigError::ProvisionJournal)
    }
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
        let mut seen = HashSet::new();
        let mut reader = BufReader::new(&mut file);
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
        Ok(Self {
            file,
            seen,
            failed: false,
        })
    }

    fn consume(&mut self, nonce: [u8; 16]) -> Result<(), ErrorCode> {
        if self.failed {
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
        Ok(())
    }
}

pub struct Guard {
    policy: Policy,
    identity: Identity,
    keys: Vec<VerifyingKey>,
    journal: Option<Journal>,
    requests: VecDeque<Instant>,
}

impl Guard {
    pub fn new(policy: Policy, identity: Identity) -> Result<Self, ConfigError> {
        policy.validate()?;
        let keys = policy.verification_keys()?;
        let journal = if policy.allowed_ops.contains(&Op::SandboxesDelete) {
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

    pub fn verify_approval(
        &self,
        op: Op,
        params: &Params,
        approval: Option<&Approval>,
        now_ms: u64,
    ) -> Result<[u8; 16], ErrorCode> {
        let approval = approval.ok_or(ErrorCode::ApprovalRequired)?;
        if approval.op != op.as_str()
            || approval.account_id != self.identity.account_id
            || approval.pilot_id != self.identity.pilot_id
            || approval.params_sha256 != params.sha256()
        {
            return Err(ErrorCode::ApprovalInvalid);
        }
        let nonce = decode_hex::<16>(&approval.nonce).ok_or(ErrorCode::ApprovalInvalid)?;
        let signature = decode_hex::<64>(&approval.signature).ok_or(ErrorCode::ApprovalInvalid)?;
        let message = approval.signing_bytes();
        let signature = Signature::from_bytes(&signature);
        if !self
            .keys
            .iter()
            .any(|key| key.verify_strict(&message, &signature).is_ok())
        {
            return Err(ErrorCode::ApprovalInvalid);
        }
        if approval.expires_at_ms <= now_ms {
            return Err(ErrorCode::ApprovalExpired);
        }
        if approval.expires_at_ms - now_ms > MAX_APPROVAL_TTL_MS {
            return Err(ErrorCode::ApprovalInvalid);
        }
        let journal = self.journal.as_ref().ok_or(ErrorCode::Internal)?;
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
