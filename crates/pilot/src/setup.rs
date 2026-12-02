use crate::{CONFIG, credentials};
use clap::Args;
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
const PEM_FILES: [&str; 4] = [
    "console-ca.pem",
    "pilot-client-ca.pem",
    "pilot-client.pem",
    "pilot-client.key",
];
const LIFECYCLE: [Op; 4] = [
    Op::SandboxesCreate,
    Op::SandboxesPause,
    Op::SandboxesResume,
    Op::SandboxesDelete,
];

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    bundle: PathBuf,
    /// Read the operate token and the admin token from stdin, one per line
    #[arg(long)]
    tokens_stdin: bool,
    /// Console gateway URL, required if the bundle has no pilot.toml
    #[arg(long)]
    gateway_url: Option<Url>,
    #[arg(long)]
    runtime_url: Option<Url>,
    /// Browser origin used for passkeys, for example https://console.example.com
    #[arg(long)]
    approval_origin: Vec<String>,
    #[arg(long)]
    approval_rp_id: Option<String>,
    /// Install read-only access even if the bundle enables lifecycle operations
    #[arg(long, conflicts_with = "allow_lifecycle")]
    read_only: bool,
    /// Permit create, pause, resume and human-approved delete
    #[arg(long)]
    allow_lifecycle: bool,
    /// Profile ID allowed for create. Repeat for multiple profiles.
    #[arg(long, requires = "allow_lifecycle")]
    profile: Vec<String>,
    #[arg(long, requires = "allow_lifecycle")]
    max_sandboxes: Option<usize>,
    /// Allow passkeys without manufacturer-backed attestation
    #[arg(long)]
    allow_unattested_passkeys: bool,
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
}

type Result<T> = std::result::Result<T, SetupError>;

pub fn install(options: Options) -> Result<()> {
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

    let staging = tempfile::tempdir_in(config_dir)?;
    for name in PEM_FILES {
        fs::write(staging.path().join(name), &files[name])?;
    }
    let identity = pilot_link::enrollment_identity(&staging.path().join("pilot-client.pem"))?;
    let config_path = Path::new(CONFIG);
    let pending = config_dir.join(".setup-in-progress");
    let marker = format!("{}\n{}\n", identity.account_id, identity.pilot_id);
    let in_progress = read_optional(&pending)?.is_some();
    let installed = read_optional(config_path)?.is_some();

    if installed {
        let metadata = fs::metadata(config_path)?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(SetupError::Invalid(
                "the existing Pilot config must be controlled by root",
            ));
        }
        let config = Config::load(config_path)?;
        if config.identity != identity {
            return Err(SetupError::Invalid(
                "an enrollment for another Pilot is already installed",
            ));
        }
        if in_progress {
            ensure_file(&pending, marker.as_bytes(), 0, 0, 0o600)?;
            for name in PEM_FILES {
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
        let config = enrollment_config(&options, &files, identity)?;
        let rendered = toml::to_string(&config)
            .map_err(|_| SetupError::Invalid("could not prepare Pilot configuration"))?;
        let staged = staging.path().join("pilot.toml");
        fs::write(&staged, &rendered)?;
        let mut validation = Config::load(&staged)?;
        validation.console.renewed_credentials = Some(staging.path().join("unused-renewal.pem"));
        credentials(&validation)?;
        ensure_file(&pending, marker.as_bytes(), 0, 0, 0o600)?;
        for name in PEM_FILES {
            ensure_file(&config_dir.join(name), &files[name], 0, gid, 0o640)?;
        }
        ensure_tokens(&config.runtime, options.tokens_stdin, false)?;
        ensure_file(config_path, rendered.as_bytes(), 0, gid, 0o640)?;
    }

    let config = Config::load(config_path)?;
    service_cli("check-config")?;
    match config.policy.journal_status() {
        "missing" if pending.exists() => service_cli("init-state")?,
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

fn read_bundle(path: &Path) -> Result<HashMap<String, Vec<u8>>> {
    let archive = File::open(path)?;
    let metadata = archive.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_ARCHIVE {
        return Err(SetupError::Invalid("invalid or oversized enrollment ZIP"));
    }
    let invalid = |_| SetupError::Invalid("invalid enrollment ZIP");
    let mut archive = zip::ZipArchive::new(archive).map_err(invalid)?;
    if archive.len() > PEM_FILES.len() + 1 {
        return Err(SetupError::Invalid(
            "unexpected files in the enrollment ZIP",
        ));
    }
    let mut files = HashMap::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(invalid)?;
        let name = entry.name().map_err(invalid)?.into_owned();
        if !(PEM_FILES.contains(&name.as_str()) || name == "pilot.toml")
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
    if PEM_FILES.iter().any(|name| !files.contains_key(*name)) {
        return Err(SetupError::Invalid(
            "the enrollment ZIP is missing a certificate, CA, or key",
        ));
    }
    Ok(files)
}

fn enrollment_config(
    options: &Options,
    files: &HashMap<String, Vec<u8>>,
    identity: Identity,
) -> Result<Config> {
    let interactive = !options.tokens_stdin && io::stdin().is_terminal();
    let bundled = files
        .get("pilot.toml")
        .map(|bytes| {
            std::str::from_utf8(bytes)
                .ok()
                .and_then(|text| toml::from_str::<Config>(text).ok())
                .ok_or(SetupError::Invalid(
                    "invalid pilot.toml in the enrollment ZIP",
                ))
        })
        .transpose()?;
    if let Some(config) = &bundled
        && (config.identity != identity
            || !config.policy.approval_keys.is_empty()
            || !config.policy.approval_public_keys_hex.is_empty()
            || config.policy.approval_public_key_hex.is_some())
    {
        return Err(SetupError::Invalid(
            "bundle identity must match its certificate and approval keys must be enrolled locally",
        ));
    }
    let gateway = options
        .gateway_url
        .clone()
        .or_else(|| bundled.as_ref().map(|config| config.console.url.clone()));
    let url = match gateway {
        Some(url) => url,
        None if interactive => Url::parse(&prompt("Console gateway URL")?)
            .map_err(|_| SetupError::Invalid("invalid console gateway URL"))?,
        None => {
            return Err(SetupError::Invalid(
                "provide --gateway-url for a bundle without pilot.toml",
            ));
        }
    };
    let mut policy = bundled
        .as_ref()
        .map_or_else(Policy::default, |config| Policy {
            allowed_ops: config.policy.allowed_ops.clone(),
            allowed_profiles: config.policy.allowed_profiles.clone(),
            requests_per_minute: config.policy.requests_per_minute,
            max_concurrent_sandboxes: config.policy.max_concurrent_sandboxes,
            approval_rp_id: config.policy.approval_rp_id.clone(),
            approval_origins: config.policy.approval_origins.clone(),
            ..Policy::default()
        });
    let read_ops = [
        Op::Health,
        Op::SandboxesList,
        Op::SandboxesGet,
        Op::ProfilesList,
        Op::PilotInfo,
    ];
    if bundled.is_none() {
        policy.allowed_ops.extend(read_ops);
    }
    // The published console template is an installer default. A bundle cannot
    // extend it without a host operator explicitly selecting lifecycle access.
    let use_bundled_policy = !options.read_only
        && !options.allow_lifecycle
        && policy
            .allowed_ops
            .iter()
            .all(|op| read_ops.contains(op) || LIFECYCLE.contains(op))
        && LIFECYCLE.iter().any(|op| policy.allowed_ops.contains(op))
        && policy.allowed_profiles.len() == 1
        && policy.allowed_profiles.contains("agent")
        && (1..=2).contains(&policy.max_concurrent_sandboxes)
        && (1..=60).contains(&policy.requests_per_minute);
    if !use_bundled_policy {
        policy.allowed_ops.retain(|op| read_ops.contains(op));
        policy.requests_per_minute = Policy::default().requests_per_minute;
    }

    if !options.approval_origin.is_empty() {
        policy.approval_origins.clone_from(&options.approval_origin);
        policy.approval_rp_id = None;
    }
    if policy.approval_origins.is_empty() {
        if !interactive {
            return Err(SetupError::Invalid(
                "provide --approval-origin with the browser origin used for passkeys",
            ));
        }
        policy
            .approval_origins
            .push(prompt("Browser origin for passkeys")?);
    }
    policy.approval_rp_id = options
        .approval_rp_id
        .clone()
        .or(policy.approval_rp_id)
        .or_else(|| {
            Url::parse(&policy.approval_origins[0])
                .ok()?
                .host_str()
                .map(str::to_owned)
        });
    policy.approval_key_state = Some(Path::new(STATE_DIR).join("approval-keys.json"));
    policy.replay_journal = Some(Path::new(STATE_DIR).join("used-approvals.log"));
    if options.allow_unattested_passkeys {
        policy.attestation_policy = AttestationPolicy::Any;
    }

    let choose_lifecycle = !use_bundled_policy
        && !options.read_only
        && (options.allow_lifecycle
            || (interactive
                && matches!(
                    prompt(
                        "Permit sandbox create, pause, resume and human-approved delete? [y/N]"
                    )?
                    .as_str(),
                    "y" | "Y" | "yes"
                )));
    if choose_lifecycle {
        policy.allowed_ops.extend(LIFECYCLE);
        let profiles = if !options.profile.is_empty() {
            options.profile.clone()
        } else if interactive {
            let suggested = policy.allowed_profiles().join(", ");
            let value = if suggested.is_empty() {
                prompt("Allowed runtime profile IDs (comma separated)")?
            } else {
                prompt(&format!("Allowed runtime profile IDs [{suggested}]"))?
            };
            let value = if value.is_empty() { suggested } else { value };
            value
                .split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .collect()
        } else {
            return Err(SetupError::Invalid(
                "provide --profile for each allowed create profile",
            ));
        };
        policy.allowed_profiles = profiles.into_iter().collect();
        policy.max_concurrent_sandboxes = options.max_sandboxes.unwrap_or(2);
        if policy.allowed_profiles.is_empty() || policy.max_concurrent_sandboxes == 0 {
            return Err(SetupError::Invalid(
                "lifecycle requires at least one allowed profile and a positive sandbox limit",
            ));
        }
    } else if !use_bundled_policy {
        policy.allowed_profiles.clear();
        policy.max_concurrent_sandboxes = 0;
    }

    let runtime_url = options
        .runtime_url
        .clone()
        .unwrap_or_else(|| Url::parse("http://127.0.0.1:8080").expect("default runtime URL"));
    Ok(Config {
        identity,
        console: ConsoleConfig {
            url,
            ca_cert: PEM_FILES[0].into(),
            client_ca_cert: Some(PEM_FILES[1].into()),
            client_cert: PEM_FILES[2].into(),
            client_key: PEM_FILES[3].into(),
            renewed_credentials: Some(Path::new(STATE_DIR).join("client-credentials.pem")),
        },
        runtime: RuntimeConfig {
            url: runtime_url,
            operate_token_env: OPERATE.into(),
            admin_token_env: ADMIN.into(),
        },
        policy,
        audit: None,
    })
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

fn service_cli(command: &str) -> Result<()> {
    if !Command::new("runuser")
        .args(["-u", "pilot", "--", BINARY, command, "--config", CONFIG])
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

    fn options() -> Options {
        Options {
            bundle: "pilot.zip".into(),
            tokens_stdin: true,
            gateway_url: Some("wss://console.example.com/pilot".parse().unwrap()),
            runtime_url: None,
            approval_origin: vec!["https://console.example.com".into()],
            approval_rp_id: None,
            read_only: false,
            allow_lifecycle: false,
            profile: Vec::new(),
            max_sandboxes: None,
            allow_unattested_passkeys: false,
        }
    }

    fn identity() -> Identity {
        Identity {
            account_id: "account-1".into(),
            pilot_id: "pilot-1".into(),
        }
    }

    #[test]
    fn setup_requires_local_choices_for_runtime_origin_and_lifecycle() {
        let options = options();
        let config = enrollment_config(&options, &HashMap::new(), identity()).unwrap();
        assert!(config.policy.allowed_ops.contains(&Op::Health));
        assert_eq!(
            config.policy.approval_rp_id.as_deref(),
            Some("console.example.com")
        );

        let mut supplied = config;
        supplied.runtime.url = "https://third-party.example.com".parse().unwrap();
        supplied.runtime.admin_token_env = "LD_PRELOAD".into();
        supplied.policy.allowed_ops.extend(LIFECYCLE);
        supplied.policy.allowed_ops.insert(Op::SandboxesExec);
        supplied.policy.allowed_profiles.insert("agent".into());
        supplied.policy.max_concurrent_sandboxes = 30;
        supplied.policy.attestation_policy = AttestationPolicy::Any;
        let mut files = HashMap::from([(
            "pilot.toml".into(),
            toml::to_string(&supplied).unwrap().into_bytes(),
        )]);
        let mut config = enrollment_config(&options, &files, identity()).unwrap();
        assert_eq!(config.runtime.url.as_str(), "http://127.0.0.1:8080/");
        assert_eq!(config.runtime.admin_token_env, ADMIN);
        assert!(config.policy.allowed_profiles.is_empty());
        assert!(!config.policy.allowed_ops.contains(&Op::SandboxesExec));
        assert!(!config.policy.allowed_ops.contains(&Op::SandboxesDelete));
        assert!(config.policy.attestation_policy == AttestationPolicy::Hardware);

        let mut selected = options;
        selected.allow_lifecycle = true;
        selected.profile = vec!["agent".into()];
        config = enrollment_config(&selected, &files, identity()).unwrap();
        assert!(config.policy.allowed_ops.contains(&Op::SandboxesDelete));
        assert_eq!(config.policy.allowed_profiles(), ["agent"]);
        assert_eq!(config.policy.max_concurrent_sandboxes, 2);

        supplied.policy.approval_public_key_hex = Some("remote-key".into());
        files.insert(
            "pilot.toml".into(),
            toml::to_string(&supplied).unwrap().into_bytes(),
        );
        assert!(enrollment_config(&selected, &files, identity()).is_err());
    }

    #[test]
    fn current_console_template_needs_no_policy_flags() {
        let mut options = options();
        options.gateway_url = None;
        options.approval_origin.clear();
        let template = r#"
[identity]
account_id = "account-1"
pilot_id = "pilot-1"
[console]
url = "wss://gateway.example.com/pilot"
ca_cert = "console-ca.pem"
client_ca_cert = "pilot-client-ca.pem"
renewed_credentials = "/var/lib/pilot/client-credentials.pem"
client_cert = "pilot-client.pem"
client_key = "pilot-client.key"
[runtime]
url = "http://127.0.0.1:8080"
operate_token_env = "PILOT_RUNTIME_OPERATE_TOKEN"
admin_token_env = "PILOT_RUNTIME_ADMIN_TOKEN"
[policy]
allowed_ops = [
    "runtime.health", "runtime.sandboxes.list", "runtime.sandboxes.get",
    "runtime.profiles.list", "pilot.info", "runtime.sandboxes.create",
    "runtime.sandboxes.pause", "runtime.sandboxes.resume", "runtime.sandboxes.delete",
]
requests_per_minute = 60
max_concurrent_sandboxes = 2
allowed_profiles = ["agent"]
approval_rp_id = "console.example.com"
approval_origins = ["https://console.example.com"]
approval_key_state = "/var/lib/pilot/approval-keys.json"
replay_journal = "/var/lib/pilot/used-approvals.log"
attestation_policy = "hardware"
"#;
        let expected: Config = toml::from_str(template).unwrap();
        let files = HashMap::from([("pilot.toml".into(), template.as_bytes().to_vec())]);
        let actual = enrollment_config(&options, &files, identity()).unwrap();
        assert_eq!(actual.policy.allowed_ops, expected.policy.allowed_ops);
        assert_eq!(
            actual.policy.allowed_profiles,
            expected.policy.allowed_profiles
        );
        assert_eq!(actual.policy.max_concurrent_sandboxes, 2);
        assert_eq!(actual.policy.requests_per_minute, 60);
        assert_eq!(actual.console.url, expected.console.url);
        assert_eq!(
            actual.policy.approval_origins,
            expected.policy.approval_origins
        );

        options.read_only = true;
        let read_only = enrollment_config(&options, &files, identity()).unwrap();
        assert!(read_only.policy.allowed_ops.contains(&Op::ProfilesList));
        assert!(
            read_only
                .policy
                .allowed_ops
                .is_disjoint(&LIFECYCLE.into_iter().collect())
        );
        assert!(read_only.policy.allowed_profiles.is_empty());
    }

    #[test]
    fn enrollment_zip_accepts_missing_config_and_rejects_unexpected_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pilot.zip");
        for extra in [None, Some("pilot.toml"), Some("../pilot.toml")] {
            let mut archive = zip::ZipWriter::new(File::create(&path).unwrap());
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for name in PEM_FILES.into_iter().chain(extra) {
                archive.start_file(name, options).unwrap();
                archive.write_all(b"fixture").unwrap();
            }
            archive.finish().unwrap();
            assert_eq!(read_bundle(&path).is_ok(), extra != Some("../pilot.toml"));
        }
    }
}
