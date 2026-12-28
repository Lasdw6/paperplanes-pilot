mod install;

use crate::assessment::{self, REPORT_BYTES};
use clap::Args;
use pilot_audit::IngressCounts;
use pilot_link::{Cancellation, Handler, HandlerError, Link, Received};
use pilot_proto::{ErrorCode, Identity, Op, Outcome, Params, Request, Response, unix_ms};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519, PublicKeyData};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, BufRead, IsTerminal, Read, Write},
    os::unix::{fs::FileExt, io::AsRawFd, process::CommandExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, net::UnixStream, sync::Mutex, time::timeout};
use url::Url;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const APPROVAL_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
const CLAIM_LIMIT: usize = 16 * 1024;
const CLAIM_RESULT_LIMIT: usize = 64 * 1024;
const CA_LIMIT: usize = 64 * 1024;
const BIP39: &str = include_str!("../../../contracts/bip39-english.txt");
const WORDS_SHA256: &str = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
const DISALLOWED_OPERATION: Outcome = Outcome::Error {
    code: ErrorCode::UnsupportedOp,
};
const ALLOWED_OPS: [Op; 2] = [Op::PilotInfo, Op::HostAssess];

#[derive(Args)]
pub(crate) struct Connect {
    /// HTTPS origin displayed in the Console command.
    #[arg(long, default_value = "https://console.paperplanes.sh")]
    console: Url,
    /// PEM certificate authority for a private Console.
    #[arg(long)]
    console_ca: Option<PathBuf>,
    /// Temporary pairing code. Prefer --code-stdin to keep it out of shell history.
    #[arg(long, conflicts_with = "code_stdin")]
    code: Option<String>,
    /// Read the pairing code from standard input.
    #[arg(long)]
    code_stdin: bool,
    /// Approve this report without an interactive prompt.
    #[arg(long)]
    yes: bool,
    /// Replace image names with stable labels on this server.
    #[arg(long)]
    hide_image_names: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    schema: String,
    pilot_id: String,
    account_id: String,
    site: String,
    mode: String,
    certificate_pem: String,
    client_ca_pem: String,
    gateway_url: Url,
    confirm_phrase: String,
}

impl Enrollment {
    fn identity(&self) -> Identity {
        Identity {
            pilot_id: self.pilot_id.clone(),
            account_id: self.account_id.clone(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    console: Url,
    gateway: Url,
    identity: Identity,
    hide_image_names: bool,
    approved_at: u64,
    report_sha256: String,
    private_console: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    approved_at: u64,
    code_sha256: String,
    key_pem: String,
    console: Url,
    console_ca: Option<String>,
    first_report: Box<RawValue>,
    machine_key: Option<String>,
    hostname: String,
    hide_image_names: bool,
    enrollment: Option<Enrollment>,
    install_started: bool,
    installed: bool,
}

#[derive(Serialize)]
struct Claim<'a> {
    schema: &'static str,
    code: &'a str,
    csr_pem: &'a str,
    hostname: &'a str,
    pilot_version: &'static str,
    machine_key: Option<&'a str>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Message(&'static str),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Tls(#[from] pilot_link::TlsError),
    #[error(transparent)]
    Handler(#[from] HandlerError),
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid assessment or enrollment data.",
    )
}

fn json_bytes<T: Serialize>(data: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(data).map_err(|_| invalid())
}

fn read_json<T: serde::de::DeserializeOwned>(path: impl AsRef<Path>, max: usize) -> io::Result<T> {
    serde_json::from_str(&assessment::read(path, max)?).map_err(|_| invalid())
}

fn console_url(url: &Url) -> bool {
    valid_url(url, "https") && url.path() == "/" && url.query().is_none()
}

fn valid_url(url: &Url, scheme: &str) -> bool {
    url.scheme() == scheme
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn terminal(prompt: &str, password: bool) -> io::Result<String> {
    if password {
        return rpassword::prompt_password(prompt);
    }
    let mut tty = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    read_line(tty)
}

fn read_line(input: impl Read) -> io::Result<String> {
    let mut buffer = String::new();
    io::BufReader::new(input.take(258)).read_line(&mut buffer)?;
    Ok(buffer.trim().to_owned())
}

fn code(options: &mut Connect) -> Result<String, Error> {
    if let Some(code) = options.code.take() {
        wipe_own_code_argument(&code);
        Ok(code)
    } else if options.code_stdin || !io::stdin().is_terminal() {
        Ok(read_line(io::stdin().lock())?)
    } else {
        Ok(terminal("Enter the pairing code: ", true)?)
    }
}

fn wipe_own_code_argument(code: &str) {
    // Linux exposes our own writable argv span through /proc. This cannot
    // remove the original argument from the parent shell or sudo's audit log.
    let Some((start, end)) = assessment::read("/proc/self/stat", 4096)
        .ok()
        .and_then(|stat| {
            let (_, fields) = stat.rsplit_once(')')?;
            let mut fields = fields.split_ascii_whitespace();
            Some((
                fields.nth(45)?.parse::<u64>().ok()?,
                fields.next()?.parse::<u64>().ok()?,
            ))
        })
    else {
        return;
    };
    if end <= start || end - start > 64 * 1024 || code.len() > 256 {
        return;
    }
    let Ok(memory) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/proc/self/mem")
    else {
        return;
    };
    let mut arguments = vec![0; (end - start) as usize];
    if memory.read_exact_at(&mut arguments, start).is_err() {
        return;
    }
    let mut offset = start;
    let mut is_value = false;
    for argument in arguments.split(|byte| *byte == 0) {
        let prefix = b"--code=";
        if is_value && argument == code.as_bytes() {
            let _ = memory.write_all_at(&vec![b'*'; code.len()], offset);
        } else if argument.strip_prefix(prefix) == Some(code.as_bytes()) {
            let _ = memory.write_all_at(&vec![b'*'; code.len()], offset + prefix.len() as u64);
        }
        is_value = argument == b"--code";
        offset += argument.len() as u64 + 1;
    }
}

pub(crate) async fn connect(mut options: Connect) -> Result<(), Error> {
    install::root()?;
    let _lock = install::lock()?;
    install::refuse_normal_install()?;
    let code = code(&mut options)?;
    if !(22..=256).contains(&code.len())
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(Error::Message(
            "Enter the pairing code shown in the Console.",
        ));
    }
    if !console_url(&options.console) {
        return Err(Error::Message(
            "Use an HTTPS Console origin without a path or credentials.",
        ));
    }
    let ca = options
        .console_ca
        .as_ref()
        .map(|path| assessment::read(path, CA_LIMIT))
        .transpose()?;
    let code_sha256 = hex::encode(Sha256::digest(code.as_bytes()));
    let old: Option<Pending> = install::load_pending()?;
    let mut pending = if let Some(pending) = old {
        if pending.code_sha256 != code_sha256
            || pending.console != options.console
            || pending.console_ca != ca
            || pending.hide_image_names != options.hide_image_names
        {
            return Err(Error::Message(
                "A connection already exists or is unfinished. Retry with the original code and options, or run sudo pilot disconnect --remove.",
            ));
        }
        if pending.installed {
            show_enrollment(pending.enrollment.as_ref().ok_or_else(invalid)?);
            return Ok(());
        }
        pending
    } else {
        install::check_empty()?;
        if !options.yes
            && fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .is_err()
        {
            return Err(Error::Message(
                "Run from a terminal or use --yes to approve this report.",
            ));
        }
        let local = timeout(
            Duration::from_secs(55),
            assessment::local(options.hide_image_names),
        )
        .await
        .map_err(|_| Error::Message("Local assessment timed out."))?;
        let report = unprivileged_probe(local, &options.console, ca.as_deref()).await?;
        let hostname = assessment::hostname()
            .ok_or(Error::Message("Set a readable hostname before connecting."))?;
        let machine_key = assessment::machine_id().as_deref().map(machine_key);
        let value: Value = serde_json::from_str(report.get()).map_err(|_| invalid())?;
        assessment::print(&value);
        println!("Paperplanes can repeat this same check until you disconnect.");
        println!(
            "The claim sends the pairing code, this host name ({hostname}), the Pilot version ({VERSION}), a machine label if available, and a certificate request containing the public key."
        );
        println!("This is the assessment that will be sent.");
        println!("{}", report.get());
        io::stdout().flush()?;
        if !options.yes
            && !matches!(
                terminal("Connect this server? [y/N] ", false)?
                    .to_ascii_lowercase()
                    .as_str(),
                "y" | "yes"
            )
        {
            println!("Connection cancelled.");
            return Ok(());
        }
        let key = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|_| Error::Message("Could not create a local key."))?;
        let pending = Pending {
            approved_at: unix_ms(),
            code_sha256,
            key_pem: key.serialize_pem(),
            console: options.console,
            console_ca: ca,
            first_report: report,
            machine_key,
            hostname,
            hide_image_names: options.hide_image_names,
            enrollment: None,
            install_started: false,
            installed: false,
        };
        install::save_pending(&pending)?;
        pending
    };

    if pending.enrollment.is_none() {
        let key = KeyPair::from_pem(&pending.key_pem).map_err(|_| invalid())?;
        match claim(&pending, &code, &key).await? {
            Some(enrollment) => {
                pending.enrollment = Some(enrollment);
                install::save_pending(&pending)?;
            }
            None => {
                install::discard_pending()?;
                return Err(Error::Message(
                    "The Console refused this code. Ask the owner for a new code.",
                ));
            }
        }
    }

    if !pending.install_started {
        install::check_empty()?;
    }
    let enrollment = pending.enrollment.clone().ok_or_else(invalid)?;
    let settings = Settings {
        console: pending.console.clone(),
        gateway: enrollment.gateway_url.clone(),
        identity: enrollment.identity(),
        hide_image_names: pending.hide_image_names,
        approved_at: pending.approved_at,
        report_sha256: hex::encode(Sha256::digest(pending.first_report.get().as_bytes())),
        private_console: pending.console_ca.is_some(),
    };

    // Validate the signed identity, key match and renewal trust before systemd
    // can use the enrollment. The verification files stay in root-only staging.
    install::verify_enrollment(&pending, &settings, &enrollment)?;
    pending.install_started = true;
    install::save_pending(&pending)?;
    install::install(&pending, &settings, &enrollment)?;
    pending.installed = true;
    pending.key_pem.clear();
    install::save_pending(&pending)?;
    show_enrollment(&enrollment);
    Ok(())
}

fn show_enrollment(enrollment: &Enrollment) {
    println!("Pilot is installed in read-only mode.");
    println!("Confirm these six words in the Console.");
    println!("{}", enrollment.confirm_phrase);
}

async fn claim(pending: &Pending, code: &str, key: &KeyPair) -> Result<Option<Enrollment>, Error> {
    let csr = CertificateParams::new(Vec::<String>::new())
        .map_err(|_| invalid())?
        .serialize_request(key)
        .map_err(|_| invalid())?
        .pem()
        .map_err(|_| invalid())?;
    let claim = Claim {
        schema: "paperplanes.connect-claim.v1",
        code,
        csr_pem: &csr,
        hostname: &pending.hostname,
        pilot_version: VERSION,
        machine_key: pending.machine_key.as_deref(),
    };
    let input = json_bytes(&claim)?;
    if input.len() > CLAIM_LIMIT {
        return Err(invalid().into());
    }
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15));
    if let Some(ca) = &pending.console_ca {
        for root in reqwest::Certificate::from_pem_bundle(ca.as_bytes()).map_err(|_| invalid())? {
            builder = builder.add_root_certificate(root);
        }
    }
    let mut url = pending.console.clone();
    url.set_path("/api/connect/v1/claim");
    let mut response = builder
        .build()
        .map_err(|_| invalid())?
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(input)
        .send()
        .await
        .map_err(|_| {
            Error::Message("The claim was interrupted. Retry with the same code and options.")
        })?;
    match response.status() {
        reqwest::StatusCode::FORBIDDEN => return Ok(None),
        reqwest::StatusCode::CREATED => {}
        _ => {
            return Err(Error::Message(
                "The Console did not confirm the claim. Retry with the same code and options.",
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        Error::Message("The claim response was interrupted. Retry with the same code and options.")
    })? {
        if body.len() + chunk.len() > CLAIM_RESULT_LIMIT {
            return Err(invalid().into());
        }
        body.extend_from_slice(&chunk);
    }
    let result: Enrollment = serde_json::from_slice(&body).map_err(|_| invalid())?;
    if result.schema != "paperplanes.connect-claim-result.v1"
        || result.mode != "assess"
        || !result.identity().valid()
        || !valid_url(&result.gateway_url, "wss")
        || result.gateway_url.query().is_some()
        || confirm_phrase(&key.subject_public_key_info())? != result.confirm_phrase
    {
        return Err(Error::Message(
            "The Console returned an invalid enrollment. Check the Console origin and retry with the same code.",
        ));
    }
    Ok(Some(result))
}

fn machine_key(machine_id: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"paperplanes.machine-key.v1\0");
    hash.update(machine_id.as_bytes());
    hex::encode(hash.finalize())
}

fn confirm_phrase(spki: &[u8]) -> io::Result<String> {
    if hex::encode(Sha256::digest(BIP39.as_bytes())) != WORDS_SHA256 {
        return Err(invalid());
    }
    let words: Vec<_> = BIP39.lines().collect();
    if words.len() != 2048 {
        return Err(invalid());
    }
    let mut hash = Sha256::new();
    hash.update(b"paperplanes.connect-confirm.v1\0");
    hash.update(Sha256::digest(spki));
    let digest = hash.finalize();
    let mut phrase = Vec::with_capacity(6);
    for word in 0..6 {
        let mut index = 0;
        for bit in word * 11..(word + 1) * 11 {
            index = (index << 1) | usize::from((digest[bit / 8] >> (7 - bit % 8)) & 1);
        }
        phrase.push(words[index]);
    }
    Ok(phrase.join(" "))
}

#[derive(Deserialize, Serialize)]
struct Probe {
    report: Value,
    console: Url,
    ca: Option<String>,
}

async fn unprivileged_probe(
    report: Value,
    console: &Url,
    ca: Option<&str>,
) -> Result<Box<RawValue>, Error> {
    use tokio::io::AsyncWriteExt;
    // Open our archive binary before dropping privileges. An unpack directory
    // created with mktemp is not searchable by the unprivileged helper.
    let binary = File::open("/proc/self/exe")?;
    // SAFETY: F_DUPFD returns an independently owned descriptor which may
    // survive exec. Keeping the original descriptor unchanged avoids a race
    // with unrelated children inheriting a previously close-on-exec descriptor.
    let fd = unsafe { libc::fcntl(binary.as_raw_fd(), libc::F_DUPFD, 3) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    use std::os::fd::FromRawFd;
    let binary = unsafe { File::from_raw_fd(fd) };
    let mut command = std::process::Command::new(format!("/proc/self/fd/{}", binary.as_raw_fd()));
    command
        .arg("assess-network-internal")
        .uid(65534)
        .gid(65534)
        .env_clear()
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()?;
    drop(binary);
    let probe = Probe {
        report,
        console: console.clone(),
        ca: ca.map(str::to_owned),
    };
    let data = json_bytes(&probe)?;
    let mut input = child.stdin.take().expect("piped input");
    let output = child.stdout.take().expect("piped output");
    let mut body = Vec::new();
    timeout(Duration::from_secs(12), async {
        input.write_all(&data).await?;
        drop(input);
        output
            .take(REPORT_BYTES as u64 + 1)
            .read_to_end(&mut body)
            .await?;
        if body.len() > REPORT_BYTES || !child.wait().await?.success() {
            return Err(invalid());
        }
        Ok::<_, io::Error>(())
    })
    .await
    .map_err(|_| Error::Message("The network assessment did not finish."))??;
    serde_json::from_slice(&body).map_err(|_| invalid().into())
}

pub(crate) async fn network_helper() -> Result<(), Error> {
    if rustix::process::geteuid().is_root() {
        return Err(Error::Message(
            "The network check runs without root privileges.",
        ));
    }
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take((REPORT_BYTES * 3 + CA_LIMIT) as u64)
        .read_to_end(&mut input)?;
    let mut probe: Probe = serde_json::from_slice(&input).map_err(|_| invalid())?;
    if !console_url(&probe.console) {
        return Err(invalid().into());
    }
    assessment::connected(
        &mut probe.report,
        &probe.console,
        None,
        probe.ca.as_deref().map(str::as_bytes),
    )
    .await?;
    let raw = assessment::encode(probe.report)?;
    io::stdout().write_all(raw.get().as_bytes())?;
    Ok(())
}

pub(crate) async fn run() -> Result<(), Error> {
    if rustix::process::geteuid().is_root() {
        return Err(Error::Message(
            "Run the assessment link through its unprivileged service.",
        ));
    }
    let settings: Settings = read_json(install::config_path("settings.json"), CLAIM_RESULT_LIMIT)?;
    if !console_url(&settings.console)
        || !valid_url(&settings.gateway, "wss")
        || !settings.identity.valid()
    {
        return Err(invalid().into());
    }
    let ca = settings
        .private_console
        .then(|| install::config_path("console-ca.pem"));
    let (tls, renewal) = install::credentials(
        ca.as_deref(),
        &install::config_path("client.pem"),
        &install::config_path("client.key"),
        &install::config_path("client-ca.pem"),
        &install::state_path("renewed.pem"),
        &settings.identity,
    )?;
    let ca_bytes = ca
        .as_ref()
        .map(|path| assessment::read(path, CA_LIMIT))
        .transpose()?;
    let link = Link {
        url: settings.gateway.clone(),
        tls,
        renewal: Some(renewal),
        identity: settings.identity.clone(),
        capabilities: ALLOWED_OPS.to_vec(),
        allowed_profiles: Vec::new(),
        pilot_version: VERSION,
    };
    let handler = AssessHandler {
        settings,
        ca_bytes,
        last: Mutex::new(None),
    };
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        crate::shutdown_signal().await;
        let _ = stop.send(true);
    });
    let result = link.run(&handler, shutdown).await;
    task.abort();
    Ok(result?)
}

struct AssessHandler {
    settings: Settings,
    ca_bytes: Option<String>,
    last: Mutex<Option<Instant>>,
}

fn request(received: Received) -> Result<(Request, Op), Response> {
    let make_error = |id, code| Response {
        id,
        outcome: Outcome::Error { code },
    };
    let request: Request = serde_json::from_str(received.request.get())
        .map_err(|_| make_error(None, ErrorCode::InvalidRequest))?;
    if !pilot_proto::valid_identifier(&request.id) {
        return Err(make_error(None, ErrorCode::InvalidRequest));
    }
    let Some(op) = Op::parse(&request.op).filter(|op| ALLOWED_OPS.contains(op)) else {
        return Err(Response {
            id: Some(request.id),
            outcome: DISALLOWED_OPERATION,
        });
    };
    if request.deadline_ms <= received.unix_ms
        || request.deadline_ms > pilot_proto::MAX_SAFE_JSON_INTEGER
    {
        return Err(make_error(Some(request.id), ErrorCode::DeadlineExceeded));
    }
    if Params::parse(op, &request.params).is_err() || request.approval.is_some() {
        return Err(make_error(Some(request.id), ErrorCode::InvalidParams));
    }
    Ok((request, op))
}

#[async_trait::async_trait]
impl Handler for AssessHandler {
    async fn handle(&self, received: Received, _: &Cancellation) -> Result<Response, HandlerError> {
        let (request, op) = match request(received) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        let result = match op {
            Op::PilotInfo => Ok(Outcome::Ok {
                result: json!({"version":VERSION}),
            }),
            Op::HostAssess => self.assess(request.deadline_ms).await,
            _ => unreachable!("operation was checked against the allowlist"),
        };
        Ok(Response {
            id: Some(request.id),
            outcome: result.unwrap_or_else(|code| Outcome::Error { code }),
        })
    }

    fn busy(&self, received: Received) -> Response {
        match request(received) {
            Ok((request, _)) => Response {
                id: Some(request.id),
                outcome: Outcome::Error {
                    code: ErrorCode::Busy,
                },
            },
            Err(response) => response,
        }
    }

    fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
        Ok(())
    }

    fn approved_report_delivered(&self) -> Result<(), HandlerError> {
        install::mark_report_delivered().map_err(|_| HandlerError)
    }
}

impl AssessHandler {
    async fn assess(&self, deadline_ms: u64) -> Result<Outcome, ErrorCode> {
        // The same handler is reused across sessions. Reconnect cannot reset
        // the rate limit, and the collector also limits its own local trigger.
        let mut last = self.last.try_lock().map_err(|_| ErrorCode::Busy)?;
        if !install::state_path("delivered").exists()
            && unix_ms().saturating_sub(self.settings.approved_at) < APPROVAL_MAX_AGE_MS
        {
            let data = assessment::read(install::config_path("first.json"), REPORT_BYTES)
                .map_err(|_| ErrorCode::ResultUnavailable)?;
            if hex::encode(Sha256::digest(data.as_bytes())) != self.settings.report_sha256 {
                return Err(ErrorCode::ResultUnavailable);
            }
            let result = RawValue::from_string(data).map_err(|_| ErrorCode::ResultUnavailable)?;
            return Ok(Outcome::ApprovedReport { result });
        }
        if last.is_some_and(|previous| previous.elapsed() < Duration::from_secs(60)) {
            return Err(ErrorCode::RateLimited);
        }
        *last = Some(Instant::now());
        let deadline = Duration::from_millis(deadline_ms.saturating_sub(unix_ms()))
            .min(Duration::from_secs(65));
        let result = timeout(deadline, self.fresh())
            .await
            .map_err(|_| ErrorCode::DeadlineExceeded)?
            .map_err(|_| ErrorCode::ResultUnavailable)?;
        Ok(Outcome::Ok { result })
    }

    async fn fresh(&self) -> Result<Value, Error> {
        let mut socket = UnixStream::connect(install::SOCKET).await?;
        let mut complete = [0];
        socket.read_exact(&mut complete).await?;
        if complete != [1] {
            return Err(invalid().into());
        }
        let mut report: Value = read_json(install::config_path("collector.json"), REPORT_BYTES)?;
        assessment::connected(
            &mut report,
            &self.settings.console,
            Some(&self.settings.gateway),
            self.ca_bytes.as_deref().map(str::as_bytes),
        )
        .await?;
        let report = assessment::encode(report)?;
        serde_json::from_str(report.get()).map_err(|_| invalid().into())
    }
}

pub(crate) fn disconnect() -> Result<(), Error> {
    install::root()?;
    let _lock = install::lock()?;
    install::refuse_normal_install()?;
    let Some(pending) = install::load_pending()? else {
        return Err(Error::Message(
            "No data center Pilot installation was found.",
        ));
    };
    if pending.install_started {
        install::remove()?;
    }
    install::discard_pending()?;
    println!("Read-only Pilot removed.");
    Ok(())
}

pub(crate) async fn collector() -> Result<(), Error> {
    install::root()?;
    // systemd supplies the connected activation socket on stdin and stdout.
    // Its permissions are the authorization. The collector takes no input.
    let settings: Settings = read_json(install::config_path("settings.json"), CLAIM_RESULT_LIMIT)?;
    let path = install::config_path("collector.json");
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    fs2::FileExt::lock_exclusive(&file)?;
    let metadata = file.metadata()?;
    let fresh = metadata.len() != 0
        && metadata
            .modified()?
            .elapsed()
            .is_ok_and(|age| age < Duration::from_secs(60));
    if !fresh {
        let report = timeout(
            Duration::from_secs(55),
            assessment::local(settings.hide_image_names),
        )
        .await
        .map_err(|_| Error::Message("Local assessment timed out."))?;
        let report = assessment::encode(report)?;
        file.set_len(0)?;
        file.write_all(report.get().as_bytes())?;
        file.sync_all()?;
    }
    io::stdout().write_all(&[1])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_pairing_vectors() {
        let data: Value = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/connect-vectors.json"
        ))
        .unwrap();
        assert_eq!(data["word_list_sha256"], WORDS_SHA256);
        for item in data["confirm"].as_array().unwrap() {
            let spki = hex::decode(item["spki_der_hex"].as_str().unwrap()).unwrap();
            assert_eq!(item["fingerprint"], hex::encode(Sha256::digest(&spki)));
            assert_eq!(item["phrase"], confirm_phrase(&spki).unwrap());
        }
        for item in data["machine_key"].as_array().unwrap() {
            assert_eq!(
                item["machine_key"],
                machine_key(item["machine_id"].as_str().unwrap())
            );
        }
    }

    #[test]
    fn only_two_ops_and_empty_params() {
        for op in Op::ALL {
            let raw =
                json!({"id":"request","op":op.as_str(),"params":{},"deadline_ms":unix_ms()+1000});
            let received = Received {
                request: RawValue::from_string(raw.to_string()).unwrap(),
                unix_ms: unix_ms(),
                instant: Instant::now(),
            };
            assert_eq!(
                request(received).is_ok(),
                ALLOWED_OPS.contains(&op),
                "{op:?}"
            );
        }
        let raw = json!({"id":"request","op":"pilot.host.assess","params":{"extra":true},"deadline_ms":unix_ms()+1000});
        let received = Received {
            request: RawValue::from_string(raw.to_string()).unwrap(),
            unix_ms: unix_ms(),
            instant: Instant::now(),
        };
        assert!(matches!(
            request(received).unwrap_err().outcome,
            Outcome::Error {
                code: ErrorCode::InvalidParams
            }
        ));
    }

    #[test]
    fn approved_report_bytes_survive_the_envelope() {
        let approved = r#"{"z" : 1, "a": "approved"}"#;
        let frame = pilot_proto::FromPilot::Response {
            response: Response {
                id: Some("request".into()),
                outcome: Outcome::ApprovedReport {
                    result: RawValue::from_string(approved.into()).unwrap(),
                },
            },
        };
        let json = serde_json::to_string(&frame).unwrap();
        assert!(json.contains(approved));
        assert_eq!(
            serde_json::from_str::<Value>(&json).unwrap()["response"]["status"],
            "ok"
        );
    }
}
