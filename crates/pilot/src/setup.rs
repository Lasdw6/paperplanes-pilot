use crate::{CONFIG, credentials};
use clap::Args;
use pilot::Hosted;
use pilot_guard::{AttestationPolicy, Config, ConsoleConfig, Policy, RuntimeConfig};
use pilot_proto::{Identity, Op};
use runtime_client::HttpRuntime;
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown},
    path::{Path, PathBuf},
    process::Command,
};
use url::Url;

mod hosted_console;

const CONFIG_DIR: &str = "/etc/pilot";
const STATE_DIR: &str = "/var/lib/pilot";
const ENV: &str = "/etc/pilot/runtime.env";
const UNIT: &str = "/etc/systemd/system/pilot.service";
const BINARY: &str = "/usr/local/bin/pilot";
const UNIT_CONTENTS: &[u8] = include_bytes!("../../../install/pilot.service");
const OPERATE: &str = "PILOT_RUNTIME_OPERATE_TOKEN";
const ADMIN: &str = "PILOT_RUNTIME_ADMIN_TOKEN";
const MAX_ARCHIVE: u64 = 1024 * 1024;
const MAX_ENTRY: u64 = 64 * 1024;
const MAX_TOKENS: u64 = 16 * 1024;
const BUNDLED_CONFIG: &str = "pilot.toml";
const HOSTED_ENROLLMENT: &str = "hosted-enrollment.json";
const CONSOLE_CA: &str = "console-ca.pem";
const CLIENT_CA: &str = "pilot-client-ca.pem";
const CLIENT_CERT: &str = "pilot-client.pem";
const CLIENT_KEY: &str = "pilot-client.key";
const CLIENT_PEMS: [&str; 3] = [CLIENT_CA, CLIENT_CERT, CLIENT_KEY];
const READ_ONLY: [Op; 5] = [
    Op::Health,
    Op::SandboxesList,
    Op::SandboxesGet,
    Op::ProfilesList,
    Op::PilotInfo,
];

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    bundle: PathBuf,
    /// Read two runtime tokens from piped stdin, one per line
    #[arg(long)]
    tokens_stdin: bool,
    /// Override the hosted console gateway URL
    #[arg(long)]
    console_url: Option<Url>,
    /// Trust this local server CA PEM file in place of the system roots
    #[arg(long)]
    console_ca: Option<PathBuf>,
    /// Install this independently sourced hosted runtime enrollment
    #[arg(long, requires_all = ["hosted_enrollment_sha256", "hosted_authority_key"])]
    hosted_enrollment: Option<PathBuf>,
    /// Independently verified SHA-256 of the hosted runtime enrollment file
    #[arg(long, requires = "hosted_enrollment")]
    hosted_enrollment_sha256: Option<String>,
    /// Provision a local PKCS#8 DER Ed25519 key for hosted reconciliation
    #[arg(long, requires = "hosted_enrollment")]
    hosted_authority_key: Option<PathBuf>,
    /// Use console-approved replacement credentials after losing the host
    #[arg(long, requires = "hosted_enrollment")]
    re_enroll: bool,
    #[arg(long)]
    runtime_url: Option<Url>,
    /// Override the passkey browser origin. Repeat for multiple origins.
    #[arg(long)]
    webauthn_origin: Vec<String>,
    /// Override the passkey relying party ID
    #[arg(long)]
    webauthn_rp_id: Option<String>,
    /// Install read-only access without prompting for additional operations
    #[arg(long, conflicts_with = "allow_ops")]
    read_only: bool,
    /// Grant additional operations by exact name, separated by commas
    #[arg(long, value_delimiter = ',', value_parser = parse_op)]
    allow_ops: Vec<Op>,
    /// Profile IDs allowed for create, separated by commas or repeated
    #[arg(long, requires = "allow_ops", value_delimiter = ',')]
    allow_profiles: Vec<String>,
    /// Maximum concurrent sandboxes when create is allowed
    #[arg(long, requires = "allow_ops")]
    max_sandboxes: Option<usize>,
    /// Allow passkeys without manufacturer-backed attestation
    #[arg(long)]
    allow_unattested_passkeys: bool,
}

#[cfg(target_os = "linux")]
#[derive(Args)]
pub struct BackupOptions {
    #[arg(long, required_unless_present = "disable", conflicts_with = "disable")]
    bucket: Option<String>,
    /// Disable state backup on this host
    #[arg(long)]
    disable: bool,
    #[arg(long, default_value = "paperplanes")]
    prefix: String,
    #[arg(long)]
    region: Option<String>,
    /// Optional S3-compatible origin (no credentials, query, or path)
    #[arg(long)]
    endpoint: Option<Url>,
    /// Rely on the bucket's encryption instead of requesting SSE-S3
    #[arg(long)]
    bucket_encryption: bool,
    /// Set zero to disable periodic exports
    #[arg(long, default_value_t = 300)]
    interval_seconds: u32,
    #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u16).range(1..))]
    retention_days: u16,
    #[arg(long)]
    skip_pause: bool,
    #[arg(long)]
    skip_stop: bool,
}

#[cfg(target_os = "linux")]
impl BackupOptions {
    fn environment(&self, account: &str) -> Result<String> {
        let bucket = self
            .bucket
            .as_deref()
            .ok_or(SetupError::Invalid("a backup bucket is required"))?;
        let valid_region = |region: &str| {
            !region.is_empty()
                && region.len() <= 64
                && region
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if !(3..=63).contains(&bucket.len())
            || !bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
            || self.prefix.len() > 512
            || self.prefix.split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
            || self
                .region
                .as_deref()
                .is_some_and(|region| !valid_region(region))
            || self.endpoint.as_ref().is_some_and(|url| {
                !matches!(url.scheme(), "http" | "https")
                    || url.host().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.path() != "/"
                    || url.query().is_some()
                    || url.fragment().is_some()
            })
            || account.is_empty()
            || account.len() > 128
            || !account.as_bytes()[0].is_ascii_alphanumeric()
            || !account
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        {
            return Err(SetupError::Invalid(
                "invalid backup bucket, prefix, region, endpoint, or account",
            ));
        }
        let mut lines = vec![
            format!("PP_BACKUP_HOSTED_ACCOUNT={account}"),
            format!("PP_BACKUP_BUCKET={bucket}"),
            format!("PP_BACKUP_PREFIX={}", self.prefix),
            format!("PP_BACKUP_INTERVAL_SECONDS={}", self.interval_seconds),
            format!("PP_BACKUP_RETENTION_DAYS={}", self.retention_days),
            format!("PP_BACKUP_ON_PAUSE={}", !self.skip_pause),
            format!("PP_BACKUP_ON_STOP={}", !self.skip_stop),
            format!(
                "PP_BACKUP_SSE={}",
                if self.bucket_encryption {
                    "bucket"
                } else {
                    "aes256"
                }
            ),
        ];
        if let Some(region) = &self.region {
            lines.push(format!("PP_BACKUP_REGION={region}"));
        }
        if let Some(endpoint) = &self.endpoint {
            lines.push(format!("PP_BACKUP_ENDPOINT={endpoint}"));
        }
        Ok(lines.join("\n") + "\n")
    }
}

#[cfg(target_os = "linux")]
pub fn configure_backup(options: BackupOptions) -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Err(SetupError::Invalid(
            "run configure-backup as root on the hosted runtime",
        ));
    }
    let config = Config::load(Path::new(CONFIG))?;
    if config.hosted_enrollment.is_none() {
        return Err(SetupError::Invalid(
            "configure-backup requires a hosted Pilot enrollment",
        ));
    }
    let directory = Path::new("/etc/systemd/system/paperplanes-node.service.d");
    ensure_dir(directory, 0, 0, 0o755)?;
    let drop_in = directory.join("90-pilot-backup.conf");
    let environment_file = Path::new("/etc/paperplanes/pilot-backup.env");
    let write = |path: &Path, content: &[u8]| -> Result<()> {
        let parent = path.parent().expect("systemd configuration directory");
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(content)?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|error| error.error)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    };
    let unit = if options.disable {
        "[Service]\nUnsetEnvironment=PP_BACKUP_BUCKET\n".to_owned()
    } else {
        write(
            environment_file,
            options.environment(&config.identity.account_id)?.as_bytes(),
        )?;
        format!(
            "[Service]\nEnvironmentFile={}\n",
            environment_file.display()
        )
    };
    write(&drop_in, unit.as_bytes())?;
    systemctl(&["daemon-reload"])?;
    println!(
        "Backup settings saved. Restart paperplanes-node.service during a maintenance window to apply them."
    );
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("setup could not access a local file or run a system command: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Config(#[from] pilot_guard::ConfigError),
    #[error(transparent)]
    Tls(#[from] pilot_link::TlsError),
    #[error(transparent)]
    Hosted(#[from] pilot::HostedEnrollmentError),
}

type Result<T> = std::result::Result<T, SetupError>;

pub fn install(options: Options) -> Result<()> {
    let terminal = io::stdin().is_terminal();
    validate_token_input(options.tokens_stdin, terminal)?;
    if !cfg!(target_os = "linux") || !rustix::process::geteuid().is_root() {
        return Err(SetupError::Invalid(
            "run setup as root on a Linux host with systemd",
        ));
    }
    if fs::canonicalize(BINARY).ok() != Some(std::env::current_exe()?.canonicalize()?) {
        return Err(SetupError::Invalid(
            "install this Pilot binary at /usr/local/bin/pilot and run setup from there",
        ));
    }

    let files = read_bundle(&options.bundle)?;
    let identity = pilot_link::enrollment_identity(&files[CLIENT_CERT])?;
    let bundled = bundle_config(&files, &identity)?;
    let config_path = Path::new(CONFIG);
    let installed = installed_config(config_path, &identity)?;
    let hosted = options
        .hosted_enrollment
        .as_deref()
        .zip(options.hosted_enrollment_sha256.as_deref())
        .map(|(path, pin)| Hosted::pinned_enrollment(path, &identity, pin))
        .transpose()?;
    let authority_key = options
        .hosted_authority_key
        .as_deref()
        .map(Hosted::checked_authority_key)
        .transpose()?;
    if let (Some((config, _)), Some((hosted, _))) = (&installed, &hosted)
        && config
            .hosted_enrollment
            .as_ref()
            .and_then(|path| fs::read(path).ok())
            .as_ref()
            != Some(hosted)
    {
        return Err(SetupError::Invalid(
            "apply hosted enrollment changes in the local Pilot and runtime configuration",
        ));
    }
    let mut output = io::stderr();
    let (new_config, console_ca) = if let Some((config, _)) = &installed {
        let ca = config.console.ca_cert.as_ref().map(fs::read).transpose()?;
        describe_trust(
            &mut output,
            config,
            &bundled,
            files.get(CONSOLE_CA),
            config.console.ca_cert.as_deref(),
            ca.as_deref(),
        )?;
        show_suggestion(&mut output, &bundled)?;
        describe_policy(&mut output, "Installed policy", &config.policy)?;
        (None, None)
    } else {
        let ca = options
            .console_ca
            .as_deref()
            .map(read_console_ca)
            .transpose()?;
        let mut config = enrollment_config(&options, identity.clone());
        describe_trust(
            &mut output,
            &config,
            &bundled,
            files.get(CONSOLE_CA),
            options.console_ca.as_deref(),
            ca.as_deref(),
        )?;
        show_suggestion(&mut output, &bundled)?;
        select_policy(
            &mut config.policy,
            &options,
            hosted.as_ref().map(|(_, slots)| *slots),
            terminal,
            &mut output,
            prompt,
        )?;
        config.validate()?;
        (Some(config), ca)
    };
    output.flush()?;

    let (uid, gid) = service_account()?;
    let config_dir = Path::new(CONFIG_DIR);
    let state_dir = Path::new(STATE_DIR);
    ensure_dir(config_dir, 0, gid, 0o750)?;
    ensure_dir(state_dir, uid, gid, 0o700)?;

    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(config_dir.join(".setup.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock)
        .map_err(|_| SetupError::Invalid("another Pilot setup is running"))?;

    // The plan was displayed before taking the on-disk lock.
    // Check that another setup has not changed its inputs.
    let current = installed_config(config_path, &identity)?;
    if installed.as_ref().map(|(_, bytes)| bytes) != current.as_ref().map(|(_, bytes)| bytes) {
        return Err(SetupError::Invalid(
            "Pilot configuration changed during setup. Retry the command.",
        ));
    }

    let pending = config_dir.join(".setup-in-progress");
    let marker = format!("{}\n{}\n", identity.account_id, identity.pilot_id);
    let in_progress = read_optional(&pending)?.is_some();
    if let Some((config, _)) = current {
        if in_progress {
            ensure_file(&pending, marker.as_bytes(), 0, 0, 0o600)?;
            for name in CLIENT_PEMS {
                ensure_file(&config_dir.join(name), &files[name], 0, gid, 0o640)?;
            }
        }
        ensure_tokens(&config.runtime, options.tokens_stdin, !in_progress)?;
    } else {
        if !in_progress && state_dir.read_dir()?.next().is_some() {
            return Err(SetupError::Invalid(
                "existing Pilot state requires its original config and journal",
            ));
        }
        let config = new_config.expect("setup planned a new installation");
        let rendered = toml::to_string(&config)
            .map_err(|_| SetupError::Invalid("could not prepare Pilot configuration"))?;
        let staging = tempfile::tempdir_in(config_dir)?;
        for name in CLIENT_PEMS {
            fs::write(staging.path().join(name), &files[name])?;
        }
        if let Some(ca) = &console_ca {
            fs::write(staging.path().join(CONSOLE_CA), ca)?;
        }
        if let Some((hosted, _)) = &hosted {
            fs::write(staging.path().join(HOSTED_ENROLLMENT), hosted)?;
        }
        let staged = staging.path().join(BUNDLED_CONFIG);
        fs::write(&staged, &rendered)?;
        let mut validation = Config::load(&staged)?;
        validation.console.renewed_credentials = Some(staging.path().join("unused-renewal.pem"));
        credentials(&validation)?;

        ensure_file(&pending, marker.as_bytes(), 0, 0, 0o600)?;
        for name in CLIENT_PEMS {
            ensure_file(&config_dir.join(name), &files[name], 0, gid, 0o640)?;
        }
        if let Some(ca) = &console_ca {
            ensure_file(&config_dir.join(CONSOLE_CA), ca, 0, gid, 0o640)?;
        }
        if let Some((hosted, _)) = &hosted {
            ensure_file(&config_dir.join(HOSTED_ENROLLMENT), hosted, 0, gid, 0o640)?;
        }
        ensure_tokens(&config.runtime, options.tokens_stdin, false)?;
        ensure_file(config_path, rendered.as_bytes(), 0, gid, 0o640)?;
    }

    let config = Config::load(config_path)?;
    if let Some(path) = &config.hosted_enrollment {
        if let Some(key) = &authority_key {
            ensure_file(&Hosted::authority_key_path(path), key, uid, gid, 0o600)?;
        }
        ensure_dir(&Hosted::state_identity_directory(path), uid, gid, 0o700)?;
        if pending.exists() {
            let mut args = Vec::new();
            if let Some(pin) = options.hosted_enrollment_sha256.as_deref() {
                args.extend(["--enrollment-sha256", pin]);
            }
            if options.re_enroll {
                args.push("--re-enroll");
            }
            service_cli("init-hosted-state", &args)?;
        }
    }
    service_cli("check-config", &[])?;
    match config.policy.journal_status() {
        "missing" if pending.exists() => service_cli("init-state", &[])?,
        "healthy" | "locked by another process" | "not configured" => {}
        _ => {
            return Err(SetupError::Invalid(
                "restore the existing approval journal before continuing",
            ));
        }
    }
    if pending.exists() {
        fs::remove_file(&pending)?;
        File::open(config_dir)?.sync_all()?;
    }
    ensure_file(Path::new(UNIT), UNIT_CONTENTS, 0, 0, 0o644)?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", "pilot.service"])?;
    println!("Pilot service enabled and started. Verify with sudo pilot status.");
    if config.policy.approval_key_state.is_some() {
        println!("Next, begin passkey enrollment with sudo -u pilot pilot approval-key challenge.");
    }
    Ok(())
}

fn installed_config(path: &Path, identity: &Identity) -> Result<Option<(Config, Vec<u8>)>> {
    let Some(metadata) = read_optional(path)? else {
        return Ok(None);
    };
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(SetupError::Invalid(
            "the existing Pilot config must be controlled by root",
        ));
    }
    let bytes = fs::read(path)?;
    let config = Config::load(path)?;
    if config.identity != *identity {
        return Err(SetupError::Invalid(
            "an enrollment for another Pilot is already installed",
        ));
    }
    Ok(Some((config, bytes)))
}

fn read_console_ca(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(SetupError::Invalid(
            "--console-ca requires a regular PEM file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_ARCHIVE + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_ARCHIVE {
        return Err(SetupError::Invalid(
            "empty or oversized --console-ca PEM file",
        ));
    }
    Ok(bytes)
}

fn read_bundle(path: &Path) -> Result<HashMap<String, Vec<u8>>> {
    let archive = File::open(path)?;
    let metadata = archive.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_ARCHIVE {
        return Err(SetupError::Invalid("invalid or oversized enrollment ZIP"));
    }
    let invalid = |_| SetupError::Invalid("invalid enrollment ZIP");
    let mut archive = zip::ZipArchive::new(archive).map_err(invalid)?;
    if archive.has_duplicate_names() {
        return Err(SetupError::Invalid(
            "duplicate entry names in the enrollment ZIP",
        ));
    }
    if archive.len() > CLIENT_PEMS.len() + 2 {
        return Err(SetupError::Invalid(
            "unexpected files in the enrollment ZIP",
        ));
    }
    let mut files = HashMap::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(invalid)?;
        let name = entry.name().map_err(invalid)?.into_owned();
        if !(CLIENT_PEMS.contains(&name.as_str())
            || matches!(name.as_str(), CONSOLE_CA | BUNDLED_CONFIG))
            || !entry.is_file()
            || entry.is_symlink()
            || entry.size() > MAX_ENTRY
            || files.contains_key(&name)
        {
            return Err(SetupError::Invalid(
                "unexpected or oversized file in the enrollment ZIP",
            ));
        }
        let mut content = Vec::new();
        entry.take(MAX_ENTRY + 1).read_to_end(&mut content)?;
        if content.is_empty() || content.len() as u64 > MAX_ENTRY {
            return Err(SetupError::Invalid(
                "empty or oversized file in the enrollment ZIP",
            ));
        }
        files.insert(name, content);
    }
    if CLIENT_PEMS.iter().any(|name| !files.contains_key(*name)) {
        return Err(SetupError::Invalid(
            "the enrollment ZIP is missing a certificate, CA, or key",
        ));
    }
    Ok(files)
}

fn bundle_config(files: &HashMap<String, Vec<u8>>, identity: &Identity) -> Result<toml::Table> {
    let Some(bytes) = files.get(BUNDLED_CONFIG) else {
        return Ok(toml::Table::new());
    };
    let bundled = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| toml::from_str::<toml::Table>(text).ok())
        .ok_or(SetupError::Invalid(
            "invalid pilot.toml in the enrollment ZIP",
        ))?;
    let claimed = bundled
        .get("identity")
        .cloned()
        .and_then(|value| value.try_into::<Identity>().ok());
    if claimed.as_ref() != Some(identity) {
        return Err(SetupError::Invalid(
            "bundle identity must match its certificate SAN",
        ));
    }
    Ok(bundled)
}

fn enrollment_config(options: &Options, identity: Identity) -> Config {
    let console = ConsoleConfig {
        url: options
            .console_url
            .clone()
            .unwrap_or_else(|| hosted_console::URL.parse().expect("hosted console URL")),
        ca_cert: options
            .console_ca
            .as_ref()
            .map(|_| PathBuf::from(CONSOLE_CA))
            .or_else(|| hosted_console::CA_CERT.map(Path::to_path_buf)),
        client_ca_cert: Some(CLIENT_CA.into()),
        client_cert: CLIENT_CERT.into(),
        client_key: CLIENT_KEY.into(),
        renewed_credentials: Some(Path::new(STATE_DIR).join("client-credentials.pem")),
    };
    let policy = Policy {
        allowed_ops: READ_ONLY.into_iter().collect(),
        approval_rp_id: Some(
            options
                .webauthn_rp_id
                .clone()
                .unwrap_or_else(|| hosted_console::RP_ID.into()),
        ),
        approval_origins: if options.webauthn_origin.is_empty() {
            vec![hosted_console::ORIGIN.into()]
        } else {
            options.webauthn_origin.clone()
        },
        approval_key_state: Some(Path::new(STATE_DIR).join("approval-keys.json")),
        replay_journal: Some(Path::new(STATE_DIR).join("used-approvals.log")),
        attestation_policy: if options.allow_unattested_passkeys {
            AttestationPolicy::Any
        } else {
            AttestationPolicy::Hardware
        },
        ..Policy::default()
    };
    let runtime_url = options
        .runtime_url
        .clone()
        .unwrap_or_else(|| Url::parse("http://127.0.0.1:8080").expect("default runtime URL"));
    Config {
        identity,
        console,
        runtime: RuntimeConfig {
            url: runtime_url,
            operate_token_env: OPERATE.into(),
            admin_token_env: ADMIN.into(),
        },
        policy,
        audit: None,
        hosted_enrollment: options
            .hosted_enrollment
            .as_ref()
            .map(|_| HOSTED_ENROLLMENT.into()),
    }
}

fn bundle_value<'a>(bundle: &'a toml::Table, section: &str, name: &str) -> Option<&'a toml::Value> {
    bundle.get(section)?.as_table()?.get(name)
}

fn describe_trust(
    out: &mut impl Write,
    config: &Config,
    bundle: &toml::Table,
    bundled_ca: Option<&Vec<u8>>,
    local_ca_path: Option<&Path>,
    local_ca: Option<&[u8]>,
) -> Result<()> {
    let url = &config.console.url;
    let rp_id = config.policy.approval_rp_id.as_deref().unwrap_or("");
    let origins = &config.policy.approval_origins;
    let server_trust = local_ca_path.map_or_else(
        || "WebPKI system roots".into(),
        |path| format!("local CA file {path:?}"),
    );
    writeln!(out, "Effective console URL {url}")?;
    writeln!(out, "Effective console server trust {server_trust}")?;
    writeln!(out, "Effective WebAuthn RP ID {rp_id:?}")?;
    writeln!(out, "Effective WebAuthn origins {origins:?}")?;

    if let Some(value) = bundle_value(bundle, "console", "url")
        && value
            .as_str()
            .and_then(|value| Url::parse(value).ok())
            .as_ref()
            != Some(url)
    {
        writeln!(
            out,
            "WARNING: Bundle console URL {value} differs from effective URL {url}."
        )?;
    }
    let bundled_ca_path = bundle_value(bundle, "console", "ca_cert");
    if (bundled_ca_path.is_some() || bundled_ca.is_some())
        && !(bundled_ca
            .map(Vec::as_slice)
            .is_some_and(|ca| Some(ca) == local_ca)
            && bundled_ca_path.is_none_or(|value| value.as_str() == Some(CONSOLE_CA)))
    {
        let suggested =
            bundled_ca_path.map_or_else(|| format!("{CONSOLE_CA:?}"), ToString::to_string);
        writeln!(
            out,
            "WARNING: Bundle console server CA {suggested} differs from effective trust {server_trust}."
        )?;
    }
    if let Some(value) = bundle_value(bundle, "policy", "approval_rp_id")
        && value.as_str() != Some(rp_id)
    {
        writeln!(
            out,
            "WARNING: Bundle WebAuthn RP ID {value} differs from effective RP ID {rp_id:?}."
        )?;
    }
    if let Some(value) = bundle_value(bundle, "policy", "approval_origins")
        && !value.as_array().is_some_and(|values| {
            values
                .iter()
                .map(toml::Value::as_str)
                .eq(origins.iter().map(|origin| Some(origin.as_str())))
        })
    {
        writeln!(
            out,
            "WARNING: Bundle WebAuthn origins {value} differ from effective origins {origins:?}."
        )?;
    }
    Ok(())
}

fn show_suggestion(out: &mut impl Write, bundle: &toml::Table) -> io::Result<()> {
    let fields = [
        ("allowed_ops", "operations"),
        ("allowed_profiles", "create profiles"),
        ("max_concurrent_sandboxes", "maximum concurrent sandboxes"),
        ("requests_per_minute", "requests per minute"),
    ];
    for (field, label) in fields {
        if let Some(value) = bundle_value(bundle, "policy", field) {
            writeln!(out, "Bundle suggestion only, {label} {value}")?;
        }
    }
    Ok(())
}

fn describe_policy(out: &mut impl Write, label: &str, policy: &Policy) -> io::Result<()> {
    let mut ops: Vec<_> = policy.allowed_ops.iter().map(|op| op.as_str()).collect();
    ops.sort_unstable();
    writeln!(out, "{label} operations {}", ops.join(", "))?;
    let profiles = policy.allowed_profiles();
    let profiles = if profiles.is_empty() {
        "none".into()
    } else {
        profiles.join(", ")
    };
    writeln!(out, "{label} create profiles {profiles}")?;
    writeln!(
        out,
        "{label} maximum concurrent sandboxes {}",
        policy.max_concurrent_sandboxes
    )?;
    writeln!(
        out,
        "{label} requests per minute {}",
        policy.requests_per_minute
    )
}

fn parse_op(value: &str) -> std::result::Result<Op, &'static str> {
    Op::parse(value).ok_or("unknown operation. Use its exact Pilot protocol name")
}

fn select_policy(
    policy: &mut Policy,
    options: &Options,
    hosted_slots: Option<usize>,
    terminal: bool,
    out: &mut impl Write,
    mut ask: impl FnMut(&str) -> io::Result<String>,
) -> Result<()> {
    let interactive =
        terminal && !options.tokens_stdin && !options.read_only && options.allow_ops.is_empty();
    let mut ops = options.allow_ops.clone();
    let mut profiles = options.allow_profiles.clone();
    let mut max = options.max_sandboxes;
    if interactive {
        let value = ask("Additional operations to allow (comma separated, Enter for read-only)")?;
        if !value.is_empty() {
            ops = value
                .split(',')
                .map(str::trim)
                .map(parse_op)
                .collect::<std::result::Result<_, _>>()
                .map_err(SetupError::Invalid)?;
        }
        if ops.contains(&Op::SandboxesCreate) {
            profiles = ask("Allowed create profile IDs (comma separated)")?
                .split(',')
                .map(str::trim)
                .map(str::to_owned)
                .collect();
            max = ask("Maximum concurrent sandboxes")?.parse().ok();
        }
    }

    let create = ops.contains(&Op::SandboxesCreate);
    if create
        && (profiles.is_empty()
            || !profiles
                .iter()
                .all(|profile| pilot_proto::valid_identifier(profile))
            || max.is_none_or(|max| max == 0))
    {
        return Err(SetupError::Invalid(
            "create requires valid profile IDs and a positive sandbox limit. Use --allow-profiles and --max-sandboxes with --allow-ops",
        ));
    }
    if !create && (!profiles.is_empty() || max.is_some()) {
        return Err(SetupError::Invalid(
            "--allow-profiles and --max-sandboxes require runtime.sandboxes.create in --allow-ops",
        ));
    }
    let additional = ops.iter().any(|op| !READ_ONLY.contains(op));
    if additional {
        policy.allowed_ops.extend(ops);
        policy.allowed_profiles = profiles.into_iter().collect();
        policy.max_concurrent_sandboxes = max.unwrap_or(0);
        if interactive {
            describe_policy(out, "Proposed policy", policy)?;
            out.flush()?;
            if !matches!(
                ask("Install this policy? [y/N]")?
                    .to_ascii_lowercase()
                    .as_str(),
                "y" | "yes"
            ) {
                policy.allowed_ops = READ_ONLY.into_iter().collect();
                policy.allowed_profiles.clear();
                policy.max_concurrent_sandboxes = 0;
            }
        }
    }
    if let Some(slots) = hosted_slots {
        if policy.allowed_ops.contains(&Op::SandboxesCreate)
            && policy.max_concurrent_sandboxes != slots
        {
            return Err(SetupError::Invalid(
                "local create limit must match hosted enrollment",
            ));
        }
        policy.max_concurrent_sandboxes = slots;
    }
    describe_policy(out, "Effective policy", policy)?;
    Ok(())
}

fn validate_token_input(tokens_stdin: bool, terminal: bool) -> Result<()> {
    if tokens_stdin && terminal {
        return Err(SetupError::Invalid(
            "--tokens-stdin refuses terminal input. Omit it to enter tokens at the hidden prompt",
        ));
    }
    Ok(())
}

fn prompt(label: &str) -> io::Result<String> {
    eprint!("{label} ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn ensure_tokens(runtime: &RuntimeConfig, stdin: bool, installed: bool) -> Result<()> {
    let path = Path::new(ENV);
    if read_optional(path)?.is_some() {
        check_path(path, 0, 0, 0o600, false)?;
        return Ok(());
    }
    if installed {
        return Err(SetupError::Invalid(
            "restore /etc/pilot/runtime.env before continuing",
        ));
    }
    let (operate, admin) = if stdin {
        let mut values = String::new();
        io::stdin()
            .take(MAX_TOKENS + 1)
            .read_to_string(&mut values)
            .map_err(|_| SetupError::Invalid("could not read runtime tokens from stdin"))?;
        let mut lines = values.lines();
        match (lines.next(), lines.next(), lines.next()) {
            (Some(operate), Some(admin), None) if values.len() as u64 <= MAX_TOKENS => {
                (operate.to_owned(), admin.to_owned())
            }
            _ => {
                return Err(SetupError::Invalid(
                    "provide exactly two runtime tokens on stdin, one per line",
                ));
            }
        }
    } else if io::stdin().is_terminal() {
        (
            rpassword::prompt_password("Runtime operate token: ")?,
            rpassword::prompt_password("Runtime admin token: ")?,
        )
    } else {
        return Err(SetupError::Invalid(
            "use --tokens-stdin or run setup in a terminal",
        ));
    };
    HttpRuntime::new(runtime.url.clone(), operate.clone(), admin.clone())
        .map_err(|_| SetupError::Invalid("runtime tokens must be valid and distinct"))?;
    let assignment = |name, value: &str| {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{name}=\"{escaped}\"\n")
    };
    let env = assignment(&runtime.operate_token_env, &operate)
        + &assignment(&runtime.admin_token_env, &admin);
    ensure_file(path, env.as_bytes(), 0, 0, 0o600)
}

fn service_account() -> Result<(u32, u32)> {
    if !Command::new("id")
        .args(["-u", "pilot"])
        .output()?
        .status
        .success()
        && !Command::new("useradd")
            .args([
                "--system",
                "--user-group",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "pilot",
            ])
            .status()?
            .success()
    {
        return Err(SetupError::Invalid(
            "could not create the pilot service account",
        ));
    }
    let uid = account_id("-u")?;
    let gid = account_id("-g")?;
    let group = Command::new("id").args(["-gn", "pilot"]).output()?;
    if uid == 0 || gid == 0 || !group.status.success() || group.stdout != b"pilot\n" {
        return Err(SetupError::Invalid(
            "the pilot service account must have its own non-root group",
        ));
    }
    Ok((uid, gid))
}

fn account_id(flag: &str) -> Result<u32> {
    let output = Command::new("id").args([flag, "pilot"]).output()?;
    std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|_| output.status.success())
        .ok_or(SetupError::Invalid(
            "could not resolve the pilot service account",
        ))
}

fn service_cli(command: &str, args: &[&str]) -> Result<()> {
    if !Command::new("runuser")
        .args(["-u", "pilot", "--", BINARY, command, "--config", CONFIG])
        .args(args)
        .status()?
        .success()
    {
        return Err(SetupError::Invalid(
            "Pilot could not validate its config or provision its approval journal",
        ));
    }
    Ok(())
}

fn systemctl(args: &[&str]) -> Result<()> {
    if !Command::new("systemctl").args(args).status()?.success() {
        return Err(SetupError::Invalid(
            "systemd could not install or start pilot.service",
        ));
    }
    Ok(())
}

fn read_optional(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata)),
        Ok(_) => Err(SetupError::Invalid(
            "an installation path is not a regular file",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn check_path(path: &Path, uid: u32, gid: u32, mode: u32, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if (if directory {
        !metadata.is_dir()
    } else {
        !metadata.is_file()
    }) || metadata.uid() != uid
        || metadata.gid() != gid
        || metadata.mode() & 0o7777 != mode
    {
        return Err(io::Error::other(format!(
            "unexpected type, owner or permissions for {}",
            path.display()
        ))
        .into());
    }
    Ok(())
}

fn ensure_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    use std::os::unix::fs::DirBuilderExt;
    builder.mode(mode);
    match builder.create(path) {
        Ok(()) => {
            chown(path, Some(uid), Some(gid))?;
            fs::set_permissions(path, Permissions::from_mode(mode))?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    check_path(path, uid, gid, mode, true)
}

fn ensure_file(path: &Path, bytes: &[u8], uid: u32, gid: u32, mode: u32) -> Result<()> {
    if read_optional(path)?.is_some() {
        check_path(path, uid, gid, mode, false)?;
        if fs::read(path)? != bytes {
            return Err(io::Error::other(format!(
                "existing file differs from setup input: {}",
                path.display()
            ))
            .into());
        }
        return Ok(());
    }
    let parent = path.parent().expect("installation path has a directory");
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    chown(temp.path(), Some(uid), Some(gid))?;
    temp.as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path).map_err(|error| error.error)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        setup: Options,
    }

    const TEMPLATE: &str = r#"
[identity]
account_id = "account-1"
pilot_id = "pilot-1"
[console]
url = "wss://gateway.example.test/pilot"
ca_cert = "console-ca.pem"
client_ca_cert = "/ignored/account.pem"
client_cert = "/ignored/client.pem"
client_key = "/ignored/client.key"
[runtime]
url = "https://third-party.example.test"
admin_token_env = "LD_PRELOAD"
[policy]
allowed_ops = [
    "runtime.health", "runtime.sandboxes.list", "runtime.sandboxes.get",
    "runtime.profiles.list", "pilot.info", "runtime.sandboxes.create",
    "runtime.sandboxes.pause", "runtime.sandboxes.resume", "runtime.sandboxes.delete",
]
requests_per_minute = 10
max_concurrent_sandboxes = 2
allowed_profiles = ["agent"]
approval_rp_id = "console.example.test"
approval_origins = ["https://console.example.test"]
approval_public_key_hex = "remote-key"
approval_key_state = "/ignored/approval-keys.json"
replay_journal = "/ignored/used-approvals.log"
attestation_policy = "any"
"#;

    fn options(flags: &[&str]) -> Options {
        Cli::try_parse_from(
            ["setup", "--bundle", "pilot.zip"]
                .into_iter()
                .chain(flags.iter().copied()),
        )
        .unwrap()
        .setup
    }

    fn identity() -> Identity {
        Identity {
            account_id: "account-1".into(),
            pilot_id: "pilot-1".into(),
        }
    }

    #[test]
    fn read_only_setup_records_the_hosted_ceiling_without_granting_create() {
        for slots in [7, 16] {
            let options = options(&["--tokens-stdin", "--read-only"]);
            let mut config = enrollment_config(&options, identity());
            select_policy(
                &mut config.policy,
                &options,
                Some(slots),
                false,
                &mut Vec::new(),
                |_| unreachable!(),
            )
            .unwrap();
            assert_eq!(config.policy.max_concurrent_sandboxes, slots);
            assert!(!config.policy.allowed_ops.contains(&Op::SandboxesCreate));
            let text = toml::to_string(&config).unwrap();
            let installed: Config = toml::from_str(&text).unwrap();
            assert_eq!(installed.policy.max_concurrent_sandboxes, slots);
        }

        let options = options(&[
            "--tokens-stdin",
            "--allow-ops",
            "runtime.sandboxes.create",
            "--allow-profiles",
            "agent",
            "--max-sandboxes",
            "6",
        ]);
        let mut config = enrollment_config(&options, identity());
        assert!(
            select_policy(
                &mut config.policy,
                &options,
                Some(7),
                false,
                &mut Vec::new(),
                |_| unreachable!()
            )
            .is_err()
        );
    }

    #[test]
    fn bundle_trust_and_standard_lifecycle_policy_are_only_suggestions() {
        let files = HashMap::from([
            (BUNDLED_CONFIG.into(), TEMPLATE.as_bytes().to_vec()),
            (CONSOLE_CA.into(), b"untrusted CA".to_vec()),
        ]);
        let bundle = bundle_config(&files, &identity()).unwrap();
        let options = options(&["--tokens-stdin"]);
        let mut config = enrollment_config(&options, identity());
        let mut output = Vec::new();
        describe_trust(
            &mut output,
            &config,
            &bundle,
            files.get(CONSOLE_CA),
            None,
            None,
        )
        .unwrap();
        show_suggestion(&mut output, &bundle).unwrap();
        select_policy(
            &mut config.policy,
            &options,
            None,
            false,
            &mut output,
            |_| panic!("piped setup must not prompt"),
        )
        .unwrap();
        config.validate().unwrap();

        assert_eq!(config.console.url.as_str(), "wss://pilot.paperplanes.sh/v0");
        assert!(config.console.ca_cert.is_none());
        assert_eq!(config.console.client_ca_cert, Some(CLIENT_CA.into()));
        assert_eq!(config.console.client_cert, Path::new(CLIENT_CERT));
        assert_eq!(config.console.client_key, Path::new(CLIENT_KEY));
        assert_eq!(
            config.policy.approval_rp_id.as_deref(),
            Some("console.paperplanes.sh")
        );
        assert_eq!(
            config.policy.approval_origins,
            ["https://console.paperplanes.sh"]
        );
        assert_eq!(config.policy.allowed_ops, READ_ONLY.into_iter().collect());
        assert!(config.policy.allowed_profiles.is_empty());
        assert_eq!(config.policy.max_concurrent_sandboxes, 0);
        assert_eq!(config.policy.requests_per_minute, 60);
        assert!(config.policy.approval_public_key_hex.is_none());
        assert_eq!(
            config.policy.approval_key_state,
            Some(Path::new(STATE_DIR).join("approval-keys.json"))
        );
        assert!(config.policy.attestation_policy == AttestationPolicy::Hardware);
        assert_eq!(config.runtime.url.as_str(), "http://127.0.0.1:8080/");
        assert_eq!(config.runtime.admin_token_env, ADMIN);

        let output = String::from_utf8(output).unwrap();
        for expected in [
            "Effective console URL wss://pilot.paperplanes.sh/v0",
            "WARNING: Bundle console URL \"wss://gateway.example.test/pilot\" differs from effective URL wss://pilot.paperplanes.sh/v0.",
            "WARNING: Bundle console server CA \"console-ca.pem\" differs from effective trust WebPKI system roots.",
            "WARNING: Bundle WebAuthn RP ID \"console.example.test\" differs from effective RP ID \"console.paperplanes.sh\".",
            "WARNING: Bundle WebAuthn origins [\"https://console.example.test\"] differ from effective origins [\"https://console.paperplanes.sh\"].",
            "Bundle suggestion only, create profiles [\"agent\"]",
        ] {
            assert!(output.contains(expected), "{output}");
        }

        let mut other = identity();
        other.pilot_id = "pilot-2".into();
        assert!(bundle_config(&files, &other).is_err());
    }

    #[test]
    fn explicit_local_console_and_create_policy_are_supported_with_piped_tokens() {
        let options = options(&[
            "--tokens-stdin",
            "--console-url",
            "wss://gateway.example.test/pilot",
            "--console-ca",
            "local-ca.pem",
            "--webauthn-rp-id",
            "console.example.test",
            "--webauthn-origin",
            "https://console.example.test",
            "--webauthn-origin",
            "https://preview.console.example.test",
            "--allow-ops",
            "runtime.sandboxes.create,runtime.sandboxes.exec,runtime.sandboxes.files.read",
            "--allow-profiles",
            "agent,ci",
            "--max-sandboxes",
            "3",
        ]);
        let mut config = enrollment_config(&options, identity());
        assert_eq!(
            config.console.url.as_str(),
            "wss://gateway.example.test/pilot"
        );
        assert_eq!(config.console.ca_cert, Some(CONSOLE_CA.into()));
        assert_eq!(
            config.policy.approval_rp_id.as_deref(),
            Some("console.example.test")
        );
        assert_eq!(
            config.policy.approval_origins,
            [
                "https://console.example.test",
                "https://preview.console.example.test",
            ]
        );

        let mut output = Vec::new();
        describe_trust(
            &mut output,
            &config,
            &toml::Table::new(),
            None,
            options.console_ca.as_deref(),
            None,
        )
        .unwrap();
        select_policy(
            &mut config.policy,
            &options,
            None,
            false,
            &mut output,
            |_| panic!("explicit flags must not prompt"),
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.policy.allowed_ops,
            READ_ONLY
                .into_iter()
                .chain([
                    Op::SandboxesCreate,
                    Op::SandboxesExec,
                    Op::SandboxesFilesRead,
                ])
                .collect()
        );
        assert_eq!(config.policy.allowed_profiles(), ["agent", "ci"]);
        assert_eq!(config.policy.max_concurrent_sandboxes, 3);
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("local CA file \"local-ca.pem\"")
        );

        let incomplete =
            self::options(&["--tokens-stdin", "--allow-ops", "runtime.sandboxes.create"]);
        let mut config = enrollment_config(&incomplete, identity());
        assert!(
            select_policy(
                &mut config.policy,
                &incomplete,
                None,
                false,
                &mut Vec::new(),
                |_| unreachable!()
            )
            .is_err()
        );
    }

    #[test]
    fn interactive_create_requires_affirmative_confirmation_after_policy_review() {
        for accepted in [false, true] {
            let options = options(&[]);
            let mut config = enrollment_config(&options, identity());
            let mut output = Vec::new();
            let mut responses = [
                "runtime.sandboxes.create,runtime.sandboxes.delete",
                "agent, ci",
                "3",
                if accepted { "yes" } else { "" },
            ]
            .into_iter();
            select_policy(
                &mut config.policy,
                &options,
                None,
                true,
                &mut output,
                |prompt| {
                    if prompt.starts_with("Install") {
                        assert!(prompt.contains("[y/N]"));
                    }
                    Ok(responses.next().unwrap().into())
                },
            )
            .unwrap();
            assert!(responses.next().is_none());
            let output = String::from_utf8(output).unwrap();
            assert!(output.contains("runtime.sandboxes.create, runtime.sandboxes.delete"));
            assert!(output.contains("Proposed policy create profiles agent, ci"));
            assert!(output.contains("Proposed policy maximum concurrent sandboxes 3"));
            assert!(output.contains("Proposed policy requests per minute 60"));
            assert_eq!(
                config.policy.allowed_ops.contains(&Op::SandboxesDelete),
                accepted
            );
            assert_eq!(
                config.policy.max_concurrent_sandboxes,
                if accepted { 3 } else { 0 }
            );
        }
    }

    #[test]
    fn tokens_stdin_rejects_a_terminal_and_directs_operator_to_hidden_prompt() {
        let error = validate_token_input(true, true).unwrap_err().to_string();
        assert!(error.contains("hidden prompt"));
        assert!(validate_token_input(false, true).is_ok());
        assert!(validate_token_input(true, false).is_ok());
    }

    #[test]
    fn enrollment_zip_allows_optional_entries_and_rejects_paths_and_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pilot.zip");
        for extras in [
            &[][..],
            &[CONSOLE_CA, BUNDLED_CONFIG],
            &["../pilot.toml"],
            &[CONSOLE_CA, BUNDLED_CONFIG, "other.toml"],
        ] {
            let mut archive = zip::ZipWriter::new(File::create(&path).unwrap());
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for name in CLIENT_PEMS.into_iter().chain(extras.iter().copied()) {
                archive.start_file(name, options).unwrap();
                archive.write_all(b"fixture").unwrap();
            }
            archive.finish().unwrap();
            if extras.contains(&"other.toml") {
                // The ZIP writer refuses duplicates. Rewrite the same-length name
                // in the local and central headers to simulate an untrusted bundle.
                let mut bytes = fs::read(&path).unwrap();
                for index in 0..=bytes.len() - BUNDLED_CONFIG.len() {
                    if &bytes[index..index + BUNDLED_CONFIG.len()] == b"other.toml" {
                        bytes[index..index + BUNDLED_CONFIG.len()]
                            .copy_from_slice(BUNDLED_CONFIG.as_bytes());
                    }
                }
                fs::write(&path, bytes).unwrap();
                assert!(
                    read_bundle(&path)
                        .unwrap_err()
                        .to_string()
                        .contains("duplicate entry names")
                );
            } else {
                assert_eq!(
                    read_bundle(&path).is_ok(),
                    !extras.contains(&"../pilot.toml")
                );
            }
        }
    }
}
