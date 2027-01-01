mod install;
mod managed_install;

use crate::assessment::{self, LabelKey, REPORT_BYTES};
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
    /// Exact WSS gateway URL approved by the operator for a separate gateway.
    #[arg(long)]
    gateway: Option<Url>,
    /// Temporary pairing code. Prefer --code-stdin to keep it out of shell history.
    #[arg(long, conflicts_with = "code_stdin", allow_hyphen_values = true)]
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
    /// Pair without granting any install authority.
    #[arg(long, conflicts_with = "allow_install")]
    assess_only: bool,
    /// Ask interactively for permission to accept a later passkey-approved install.
    #[arg(long, requires = "install_pin_sha256")]
    allow_install: bool,
    /// SHA-256 of the exact install pin supplied by the Console command.
    #[arg(long, requires = "allow_install")]
    install_pin_sha256: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    install_pin: Option<String>,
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
    label_key: LabelKey,
    console: Url,
    gateway: Url,
    identity: Identity,
    hide_image_names: bool,
    approved_at: u64,
    report_sha256: String,
    private_console: bool,
    #[serde(default)]
    gateway_override: Option<Url>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    install_pin_sha256: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    label_key: LabelKey,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    install_pin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requested_install_pin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pin_verified_at: Option<u64>,
    #[serde(default)]
    gateway_override: Option<Url>,
    #[serde(default)]
    binary_sha256: Option<String>,
    #[serde(default)]
    created_wants_dirs: [bool; 2],
    install_started: bool,
    installed: bool,
    /// A new code is taking this connection away. Saved first, so that a power cut cannot leave
    /// a connection that is neither whole nor replaceable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    replacing: bool,
}

#[derive(Serialize)]
struct Claim<'a> {
    schema: &'static str,
    code: &'a str,
    csr_pem: &'a str,
    hostname: &'a str,
    pilot_version: &'static str,
    machine_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    install_pin_sha256: Option<&'a str>,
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

fn valid_gateway(console: &Url, gateway: &Url, configured: Option<&Url>) -> bool {
    if !valid_url(gateway, "wss") || gateway.query().is_some() {
        return false;
    }
    if let Some(approved) = configured {
        return gateway == approved;
    }
    gateway.domain().is_some_and(|domain| {
        domain != "localhost" && !domain.ends_with(".localhost") && console.domain() == Some(domain)
    })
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
    install::refuse_normal_install()?;
    if options
        .install_pin_sha256
        .as_deref()
        .is_some_and(|pin| !managed_install::is_sha256(pin))
    {
        return Err(Error::Message(
            "Use the exact install pin from the Console command.",
        ));
    }
    let code = code(&mut options)?;
    let lock = install::lock()?;
    install::refuse_normal_install()?;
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
    if let Some(gateway) = &options.gateway
        && !valid_gateway(&options.console, gateway, Some(gateway))
    {
        return Err(Error::Message(
            "Use an exact WSS gateway URL without credentials, a query or a fragment.",
        ));
    }
    let ca = options
        .console_ca
        .as_ref()
        .map(|path| assessment::read(path, CA_LIMIT))
        .transpose()?;
    let code_sha256 = hex::encode(Sha256::digest(code.as_bytes()));
    let previous = install::load_pending()?;
    let previous_state = previous.as_ref().map(json_bytes).transpose()?;
    // A new code replaces the connection of an install that the Console knows is gone.
    let replaces = match &previous {
        Some(old) => replaceable(old, &code_sha256, managed_install::finished)?,
        None => false,
    };
    let old = pending_for_code(previous, &code_sha256).filter(|_| !replaces);
    let (mut pending, _lock) = if let Some(mut pending) = old {
        if resume_pending(&mut pending, &code_sha256, &options, ca.as_deref())? {
            install::save_pending(&pending)?;
        }
        if pending.installed {
            show_enrollment(pending.enrollment.as_ref().ok_or_else(invalid)?);
            return Ok(());
        }
        (pending, lock)
    } else {
        if !replaces {
            install::check_empty()?;
        }
        drop(lock);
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
        let label_key = LabelKey::generate()?;
        let local = timeout(
            Duration::from_secs(55),
            assessment::local_for_connection(options.hide_image_names, &label_key),
        )
        .await
        .map_err(|_| Error::Message("Local assessment timed out."))?;
        let report = unprivileged_probe(local, &options.console, ca.as_deref()).await?;
        let machine_key = assessment::machine_id().as_deref().map(machine_key);
        let value: Value = serde_json::from_str(report.get()).map_err(|_| invalid())?;
        let hostname = value["system"]["hostname"]
            .as_str()
            .ok_or_else(invalid)?
            .to_owned();
        assessment::print(&value);
        println!("Paperplanes can repeat this same check until you disconnect.");
        println!(
            "The claim sends the pairing code, this server label ({hostname}), the Pilot version ({VERSION}), a machine label if available, and a certificate request containing the public key."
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
        let install_pin_sha256 = if options.allow_install
            && !options.assess_only
            && matches!(
                terminal(
                    "Allow this server to accept a Paperplanes installation you approve with your passkey? [y/N] ",
                    false,
                )?.to_ascii_lowercase().as_str(),
                "y" | "yes"
            )
        {
            if !replaces {
                install::check_managed_empty()?;
            }
            options.install_pin_sha256.clone()
        } else {
            None
        };
        let key = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|_| Error::Message("Could not create a local key."))?;
        let pending = Pending {
            label_key,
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
            install_pin_sha256,
            requested_install_pin_sha256: options.install_pin_sha256,
            pin_verified_at: None,
            gateway_override: options.gateway,
            binary_sha256: None,
            created_wants_dirs: [false; 2],
            install_started: false,
            installed: false,
            replacing: false,
        };
        let lock = install::lock()?;
        let saved = install::load_pending()?;
        if saved.as_ref().map(json_bytes).transpose()? != previous_state {
            return Err(Error::Message(
                "Another connect command changed this host. Run the command again.",
            ));
        }
        if let Some(mut old) = saved.filter(|_| replaces) {
            old.replacing = true;
            install::save_pending(&old)?;
            remove_connection(&old)?;
            println!("The finished connection of this server was replaced.");
        }
        install::refuse_normal_install()?;
        install::check_empty()?;
        if replaces && pending.install_pin_sha256.is_some() {
            install::check_managed_empty()?;
        }
        install::save_pending(&pending)?;
        (pending, lock)
    };

    if pending.enrollment.is_none() {
        let key = KeyPair::from_pem(&pending.key_pem).map_err(|_| invalid())?;
        match claim(&pending, &code, &key).await? {
            Some(enrollment) => {
                pending.pin_verified_at = pending.install_pin_sha256.as_ref().map(|_| unix_ms());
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
        label_key: pending.label_key.clone(),
        console: pending.console.clone(),
        gateway: enrollment.gateway_url.clone(),
        identity: enrollment.identity(),
        hide_image_names: pending.hide_image_names,
        approved_at: pending.approved_at,
        report_sha256: hex::encode(Sha256::digest(pending.first_report.get().as_bytes())),
        private_console: pending.console_ca.is_some(),
        gateway_override: pending.gateway_override.clone(),
        install_pin_sha256: pending.install_pin_sha256.clone(),
    };

    // Validate the signed identity, key match and renewal trust before systemd
    // can use the enrollment. The verification files stay in root-only staging.
    install::verify_enrollment(&pending, &settings, &enrollment)?;
    if pending.binary_sha256.is_none() {
        pending.binary_sha256 = Some(install::binary_digest(Path::new("/proc/self/exe"))?);
    }
    if !pending.install_started && pending.install_pin_sha256.is_some() {
        install::check_managed_empty()?;
    }
    if !pending.install_started {
        pending.created_wants_dirs = install::absent_wants_dirs()?;
    }
    pending.install_started = true;
    install::save_pending(&pending)?;
    install::install(&pending, &settings, &enrollment)?;
    pending.installed = true;
    pending.key_pem.clear();
    install::save_pending(&pending)?;
    show_enrollment(&enrollment);
    Ok(())
}

fn replaceable(
    old: &Pending,
    code: &str,
    finished: impl FnOnce() -> io::Result<bool>,
) -> io::Result<bool> {
    Ok(old.replacing || (old.installed && old.code_sha256 != code && finished()?))
}

fn pending_for_code(old: Option<Pending>, code: &str) -> Option<Pending> {
    old.filter(|pending| {
        pending.code_sha256 == code
            || pending.enrollment.is_some()
            || pending.install_started
            || pending.installed
    })
}

fn resume_pending(
    pending: &mut Pending,
    code_sha256: &str,
    options: &Connect,
    ca: Option<&str>,
) -> Result<bool, Error> {
    let gateway_changed = pending.gateway_override != options.gateway;
    if pending.code_sha256 != code_sha256
        || pending.console != options.console
        || pending.console_ca.as_deref() != ca
        || pending.hide_image_names != options.hide_image_names
        || pending.requested_install_pin_sha256 != options.install_pin_sha256
        || (gateway_changed
            && (options.gateway.is_none()
                || pending.enrollment.is_some()
                || pending.install_started
                || pending.installed))
    {
        return Err(Error::Message(
            "A connection already exists or is unfinished. Retry with the original code and options, or run sudo pilot disconnect --remove.",
        ));
    }
    if gateway_changed {
        pending.gateway_override = options.gateway.clone();
    }
    Ok(gateway_changed)
}

fn show_enrollment(enrollment: &Enrollment) {
    if enrollment.install_pin.is_some() {
        println!("Pilot is connected. Installation requires your passkey approval.");
    } else {
        println!("Pilot is installed in read-only mode.");
    }
    println!("Confirm these six words in the Console.");
    println!("{}", enrollment.confirm_phrase);
}

fn claim_input(pending: &Pending, code: &str, key: &KeyPair) -> Result<Vec<u8>, Error> {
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
        install_pin_sha256: pending.install_pin_sha256.as_deref(),
    };
    let input = json_bytes(&claim)?;
    if input.len() > CLAIM_LIMIT {
        return Err(invalid().into());
    }
    Ok(input)
}

async fn claim(pending: &Pending, code: &str, key: &KeyPair) -> Result<Option<Enrollment>, Error> {
    let input = claim_input(pending, code, key)?;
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
    let status = response.status();
    let json_content = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
        });
    match status {
        reqwest::StatusCode::FORBIDDEN | reqwest::StatusCode::CREATED => {}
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
    if status == reqwest::StatusCode::FORBIDDEN {
        return if recognized_refusal(json_content, &body) {
            Ok(None)
        } else {
            Err(Error::Message(
                "The claim was blocked before the Console confirmed it. Retry with the same code and options.",
            ))
        };
    }
    let result: Enrollment = serde_json::from_slice(&body).map_err(|_| invalid())?;
    validate_enrollment(pending, &key.subject_public_key_info(), &result)?;
    Ok(Some(result))
}

fn recognized_refusal(json_content: bool, body: &[u8]) -> bool {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Refusal {
        error: String,
    }
    json_content
        && serde_json::from_slice::<Refusal>(body)
            .is_ok_and(|body| body.error == "Connection code was not accepted.")
}

fn validate_enrollment(pending: &Pending, spki: &[u8], result: &Enrollment) -> Result<(), Error> {
    if result.schema != "paperplanes.connect-claim-result.v1"
        || result.mode != "assess"
        || !result.identity().valid()
        || confirm_phrase(spki)? != result.confirm_phrase
    {
        return Err(Error::Message(
            "The Console returned an invalid enrollment. Check the Console origin and confirmation phrase before retrying.",
        ));
    }
    if !valid_gateway(
        &pending.console,
        &result.gateway_url,
        pending.gateway_override.as_ref(),
    ) {
        return Err(Error::Message(
            "The Console returned a gateway that this command did not approve. Check the gateway with your Console owner. If it is correct, retry the same code and options with its exact WSS URL in --gateway.",
        ));
    }
    match (&pending.install_pin_sha256, &result.install_pin) {
        (Some(expected), Some(pin)) => {
            managed_install::Pin::read(
                pin,
                expected,
                &result.identity(),
                &pending.console,
                Some(unix_ms()),
            )
            .map_err(|_| {
                Error::Message("The Console install pin did not match the pairing command.")
            })?;
        }
        (None, None) => {}
        _ => {
            return Err(Error::Message(
                "The Console install opt-in did not match this connection.",
            ));
        }
    }
    Ok(())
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
        || !valid_gateway(
            &settings.console,
            &settings.gateway,
            settings.gateway_override.as_ref(),
        )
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
    let gateway_probe_tls = renewal.server_probe_tls()?;
    let mut capabilities = ALLOWED_OPS.to_vec();
    if settings.install_pin_sha256.is_some() && managed_install::available() {
        capabilities.push(Op::HostInstall);
        if managed_install::managed_address_available() {
            capabilities.push(Op::HostInstallManaged);
        }
    }
    let link = Link {
        url: settings.gateway.clone(),
        tls,
        renewal: Some(renewal),
        identity: settings.identity.clone(),
        capabilities: capabilities.clone(),
        allowed_profiles: Vec::new(),
        pilot_version: VERSION,
    };
    let handler = AssessHandler {
        allowed: capabilities,
        settings,
        ca_bytes,
        gateway_probe_tls,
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
    allowed: Vec<Op>,
    settings: Settings,
    ca_bytes: Option<String>,
    gateway_probe_tls: rustls::ClientConfig,
    last: Mutex<Option<Instant>>,
}

fn request(received: Received, allowed: &[Op]) -> Result<(Request, Op), Response> {
    let make_error = |id, code| Response {
        id,
        outcome: Outcome::Error { code },
    };
    let request: Request = serde_json::from_str(received.request.get())
        .map_err(|_| make_error(None, ErrorCode::InvalidRequest))?;
    if !pilot_proto::valid_identifier(&request.id) {
        return Err(make_error(None, ErrorCode::InvalidRequest));
    }
    let Some(op) = Op::parse(&request.op).filter(|op| allowed.contains(op)) else {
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
    let valid = if matches!(op, Op::HostInstall | Op::HostInstallManaged) {
        pilot::strict_json(received.request.get().as_bytes())
            .and_then(|value| {
                value.as_object().map(|fields| {
                    fields.len() == 4
                        && ["id", "op", "params", "deadline_ms"]
                            .iter()
                            .all(|field| fields.contains_key(*field))
                })
            })
            .unwrap_or(false)
            && managed_install::accepts(op, request.params.get().as_bytes())
    } else {
        Params::parse(op, &request.params).is_ok()
    };
    if !valid || request.approval.is_some() {
        return Err(make_error(Some(request.id), ErrorCode::InvalidParams));
    }
    Ok((request, op))
}

#[async_trait::async_trait]
impl Handler for AssessHandler {
    async fn handle(&self, received: Received, _: &Cancellation) -> Result<Response, HandlerError> {
        let received_at = received.unix_ms;
        let (request, op) = match request(received, &self.allowed) {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
        let result = match op {
            Op::PilotInfo => Ok(Outcome::Ok {
                result: json!({"version":VERSION}),
            }),
            Op::HostAssess => self.assess(request.deadline_ms, received_at).await,
            Op::HostInstall => managed_install::relay(request.params.get(), request.deadline_ms)
                .await
                .map(|result| Outcome::Ok { result })
                .map_err(|refusal| refusal.code),
            Op::HostInstallManaged => {
                managed_install::relay_v2(&request.id, request.params.get(), request.deadline_ms)
                    .await
                    .map(|result| Outcome::Ok { result })
                    .or_else(managed_install::Refusal::outcome)
            }
            _ => unreachable!("operation was checked against the allowlist"),
        };
        Ok(Response {
            id: Some(request.id),
            outcome: result.unwrap_or_else(|code| Outcome::Error { code }),
        })
    }

    fn busy(&self, received: Received) -> Response {
        match request(received, &self.allowed) {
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

    fn restrict_gateway_addresses(&self) -> bool {
        self.settings.gateway_override.is_none()
    }

    fn approved_report_delivered(&self) -> Result<(), HandlerError> {
        install::mark_report_delivered().map_err(|_| HandlerError)
    }
}

fn approved_report(data: String, expected: &str) -> Result<Box<RawValue>, ErrorCode> {
    if hex::encode(Sha256::digest(data.as_bytes())) != expected {
        return Err(ErrorCode::ResultUnavailable);
    }
    RawValue::from_string(data).map_err(|_| ErrorCode::ResultUnavailable)
}

fn start_fresh(last: &mut Option<Instant>, now: Instant) -> Result<(), ErrorCode> {
    if last
        .is_some_and(|previous| now.saturating_duration_since(previous) < Duration::from_secs(60))
    {
        return Err(ErrorCode::RateLimited);
    }
    *last = Some(now);
    Ok(())
}

fn is_fresh_report(report: &Value, received_at: u64) -> bool {
    report["started_at_ms"]
        .as_u64()
        .is_some_and(|started| started >= received_at)
}

impl AssessHandler {
    async fn assess(&self, deadline_ms: u64, received_at: u64) -> Result<Outcome, ErrorCode> {
        // The same handler is reused across sessions. Reconnect cannot reset
        // the rate limit, and the collector also limits its own local trigger.
        let mut last = self.last.try_lock().map_err(|_| ErrorCode::Busy)?;
        if !install::state_path("delivered").exists()
            && unix_ms().saturating_sub(self.settings.approved_at) < APPROVAL_MAX_AGE_MS
        {
            let data = assessment::read(install::config_path("first.json"), REPORT_BYTES)
                .map_err(|_| ErrorCode::ResultUnavailable)?;
            let result = approved_report(data, &self.settings.report_sha256)?;
            return Ok(Outcome::ApprovedReport { result });
        }
        start_fresh(&mut last, Instant::now())?;
        let deadline = Duration::from_millis(deadline_ms.saturating_sub(unix_ms()))
            .min(Duration::from_secs(65));
        let result = timeout(deadline, self.fresh(received_at))
            .await
            .map_err(|_| ErrorCode::DeadlineExceeded)?
            .map_err(|_| ErrorCode::ResultUnavailable)?;
        Ok(Outcome::Ok { result })
    }

    async fn fresh(&self, received_at: u64) -> Result<Value, Error> {
        let mut socket = UnixStream::connect(install::SOCKET).await?;
        let mut complete = [0];
        socket.read_exact(&mut complete).await?;
        if complete != [1] {
            return Err(invalid().into());
        }
        let mut report: Value = read_json(install::config_path("collector.json"), REPORT_BYTES)?;
        if !is_fresh_report(&report, received_at) {
            return Err(invalid().into());
        }
        assessment::connected(
            &mut report,
            &self.settings.console,
            Some((
                &self.settings.gateway,
                self.restrict_gateway_addresses(),
                &self.gateway_probe_tls,
            )),
            self.ca_bytes.as_deref().map(str::as_bytes),
        )
        .await?;
        let report = assessment::encode(report)?;
        serde_json::from_str(report.get()).map_err(|_| invalid().into())
    }
}

pub(crate) async fn install_worker() -> Result<(), Error> {
    managed_install::serve().await
}

pub(crate) async fn check_disk() -> Result<(), Error> {
    install::root()?;
    managed_install::check_before_mount().await?;
    Ok(())
}

pub(crate) async fn remove_install(plan_sha256: &str, disk_lost: bool) -> Result<(), Error> {
    install::root()?;
    managed_install::remove_locally(plan_sha256, disk_lost).await
}

/// What the owner should know about a server that Paperplanes installed. Only root can see it.
pub(crate) fn notice() -> Option<&'static str> {
    managed_install::notice()
}

pub(crate) fn disconnect() -> Result<(), Error> {
    install::root()?;
    let _lock = install::lock()?;
    let Some(pending) = install::load_pending()? else {
        return Err(Error::Message(
            "No data center Pilot installation was found.",
        ));
    };
    remove_connection(&pending)?;
    println!("Read-only Pilot removed.");
    Ok(())
}

/// The caller holds the install lock.
fn remove_connection(pending: &Pending) -> Result<(), Error> {
    if pending.install_started && pending.install_pin_sha256.is_some() {
        install::remove_managed()?;
    }
    if pending.install_started {
        install::remove(pending.binary_sha256.as_deref(), pending.created_wants_dirs)?;
    }
    install::discard_pending()?;
    Ok(())
}

fn collector_rate_limited(report: &Value, now: u64) -> bool {
    report["started_at_ms"]
        .as_u64()
        .is_some_and(|started| started <= now && now - started < 60_000)
}

pub(crate) async fn collector() -> Result<(), Error> {
    install::root()?;
    // systemd supplies the connected activation socket on stdin and stdout.
    // Its permissions are the authorization. The collector takes no input.
    let settings: Settings = read_json(install::config_path("settings.json"), CLAIM_RESULT_LIMIT)?;
    let path = install::config_path("collector.json");
    let mut file = fs::OpenOptions::new().read(true).write(true).open(&path)?;
    fs2::FileExt::lock_exclusive(&file)?;
    // Refuse a repeated local trigger within a minute. Check again must
    // never return cached data, even after a service restart.
    if let Ok(previous) = read_json::<Value>(&path, REPORT_BYTES)
        && collector_rate_limited(&previous, unix_ms())
    {
        io::stdout().write_all(&[0])?;
        return Ok(());
    }
    let report = timeout(
        Duration::from_secs(55),
        assessment::local_for_connection(settings.hide_image_names, &settings.label_key),
    )
    .await
    .map_err(|_| Error::Message("Local assessment timed out."))?;
    let report = assessment::encode(report)?;
    file.set_len(0)?;
    file.write_all(report.get().as_bytes())?;
    file.sync_all()?;
    io::stdout().write_all(&[1])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> Pending {
        Pending {
            label_key: LabelKey::generate().unwrap(),
            approved_at: 0,
            code_sha256: "same".into(),
            key_pem: "test key".into(),
            console: Url::parse("https://console.example.invalid").unwrap(),
            console_ca: None,
            first_report: RawValue::NULL.to_owned(),
            machine_key: None,
            hostname: "fixture".into(),
            hide_image_names: false,
            enrollment: None,
            install_pin_sha256: None,
            requested_install_pin_sha256: None,
            pin_verified_at: None,
            gateway_override: None,
            binary_sha256: None,
            created_wants_dirs: [false; 2],
            install_started: false,
            installed: false,
            replacing: false,
        }
    }

    fn enrollment() -> Enrollment {
        Enrollment {
            schema: "paperplanes.connect-claim-result.v1".into(),
            pilot_id: "fixture".into(),
            account_id: "example".into(),
            site: "Test".into(),
            mode: "assess".into(),
            certificate_pem: String::new(),
            client_ca_pem: String::new(),
            gateway_url: Url::parse("wss://console.example.invalid/link").unwrap(),
            confirm_phrase: String::new(),
            install_pin: None,
        }
    }

    #[test]
    fn confirm_phrase_must_match_the_presented_key() {
        let pending = pending();
        let mut result = enrollment();
        let key = KeyPair::generate_for(&PKCS_ED25519)
            .unwrap()
            .subject_public_key_info();
        result.confirm_phrase = confirm_phrase(&key).unwrap();
        assert!(validate_enrollment(&pending, &key, &result).is_ok());
        result.confirm_phrase.push_str(" word");
        assert!(validate_enrollment(&pending, &key, &result).is_err());
    }

    #[test]
    fn ambiguous_claim_allows_retry_or_explicit_replacement() {
        assert_eq!(
            pending_for_code(Some(pending()), "same").unwrap().key_pem,
            "test key"
        );
        assert!(pending_for_code(Some(pending()), "different").is_none());
        let mut claimed = pending();
        claimed.enrollment = Some(enrollment());
        assert!(pending_for_code(Some(claimed), "different").is_some());
        assert!(recognized_refusal(
            true,
            br#"{"error":"Connection code was not accepted."}"#
        ));
        assert!(!recognized_refusal(
            false,
            br#"{"error":"Connection code was not accepted."}"#
        ));
        assert!(!recognized_refusal(true, b"<html>Access denied</html>"));
        assert!(!recognized_refusal(
            true,
            br#"{"error":"Connection code was not accepted.","proxy":true}"#
        ));
    }

    #[test]
    fn an_interrupted_replacement_goes_on_without_its_journal() {
        let mut old = pending();
        assert!(!replaceable(&old, "different", || Ok(true)).unwrap());
        old.installed = true;
        assert!(replaceable(&old, "different", || Ok(true)).unwrap());
        assert!(!replaceable(&old, "same", || Ok(true)).unwrap());
        assert!(!replaceable(&old, "different", || Ok(false)).unwrap());
        old.replacing = true;
        let saved: Pending = serde_json::from_slice(&json_bytes(&old).unwrap()).unwrap();
        assert!(replaceable(&saved, "different", || Ok(false)).unwrap());
    }

    #[test]
    fn gateway_mismatch_can_retry_with_the_same_key_and_report() {
        let mut pending = pending();
        let mut options = Connect {
            console: pending.console.clone(),
            console_ca: None,
            code: None,
            code_stdin: false,
            yes: true,
            hide_image_names: false,
            assess_only: false,
            allow_install: false,
            install_pin_sha256: None,
            gateway: None,
        };
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let spki = key.subject_public_key_info();
        pending.key_pem = key.serialize_pem();
        pending.first_report = RawValue::from_string(r#"{"approved":true}"#.into()).unwrap();
        let mut result = enrollment();
        result.gateway_url = Url::parse("wss://gateway.example.invalid/link").unwrap();
        result.confirm_phrase = confirm_phrase(&spki).unwrap();

        assert!(validate_enrollment(&pending, &spki, &result).is_err());
        options.gateway = Some(result.gateway_url.clone());
        assert!(resume_pending(&mut pending, "different", &options, None).is_err());
        assert!(resume_pending(&mut pending, "same", &options, None).unwrap());
        assert_eq!(
            KeyPair::from_pem(&pending.key_pem)
                .unwrap()
                .subject_public_key_info(),
            spki
        );
        assert_eq!(pending.first_report.get(), r#"{"approved":true}"#);
        validate_enrollment(&pending, &spki, &result).unwrap();
        assert!(!resume_pending(&mut pending, "same", &options, None).unwrap());
        let approved_gateway = pending.gateway_override.clone();
        pending.enrollment = Some(result);
        options.gateway = Some(Url::parse("wss://other.example.invalid/link").unwrap());
        assert!(resume_pending(&mut pending, "same", &options, None).is_err());
        assert_eq!(pending.gateway_override, approved_gateway);
    }

    #[test]
    fn collector_limit_ignores_reports_from_before_a_clock_rollback() {
        let report = serde_json::json!({"started_at_ms":100_000});
        assert!(!collector_rate_limited(&report, 99_999));
        assert!(collector_rate_limited(&report, 100_000));
        assert!(collector_rate_limited(&report, 159_999));
        assert!(!collector_rate_limited(&report, 160_000));
        assert!(!collector_rate_limited(&serde_json::json!({}), 160_000));
    }

    #[test]
    fn assessment_only_link_restricts_gateway_addresses_by_default() {
        let result = enrollment();
        let mut handler = AssessHandler {
            allowed: ALLOWED_OPS.to_vec(),
            settings: Settings {
                label_key: LabelKey::generate().unwrap(),
                console: pending().console,
                gateway: result.gateway_url.clone(),
                identity: result.identity(),
                hide_image_names: false,
                approved_at: 0,
                report_sha256: String::new(),
                private_console: false,
                gateway_override: None,
                install_pin_sha256: None,
            },
            ca_bytes: None,
            gateway_probe_tls: rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
            last: Mutex::new(None),
        };
        assert!(handler.restrict_gateway_addresses());
        handler.settings.gateway_override = Some(result.gateway_url);
        assert!(!handler.restrict_gateway_addresses());
    }

    #[test]
    fn approved_report_must_match_hash() {
        let bytes = r#"{"original":true}"#;
        let digest = hex::encode(Sha256::digest(bytes));
        assert_eq!(approved_report(bytes.into(), &digest).unwrap().get(), bytes);
        assert_eq!(
            approved_report(r#"{"original":false}"#.into(), &digest).unwrap_err(),
            ErrorCode::ResultUnavailable
        );
    }

    #[test]
    fn fresh_report_rate_and_start_time() {
        let mut last = None;
        let start = Instant::now();
        assert!(start_fresh(&mut last, start).is_ok());
        assert_eq!(
            start_fresh(&mut last, start + Duration::from_secs(59)),
            Err(ErrorCode::RateLimited)
        );
        assert!(start_fresh(&mut last, start + Duration::from_secs(60)).is_ok());
        let earlier = json!({"started_at_ms":34,"collected_at_ms":45});
        assert!(!is_fresh_report(&earlier, 35));
        assert!(is_fresh_report(&earlier, 34));
        assert!(!is_fresh_report(&json!({"collected_at_ms":55}), 35));
    }

    #[test]
    fn gateway_must_match_console_or_exact_override() {
        let console = Url::parse("https://console.example.invalid").unwrap();
        let same = Url::parse("wss://console.example.invalid/gateway").unwrap();
        let other = Url::parse("wss://gateway.example.invalid/gateway").unwrap();
        let local = Url::parse("wss://[::1]/gateway").unwrap();
        assert!(valid_gateway(&console, &same, None));
        assert!(!valid_gateway(&console, &other, None));
        assert!(!valid_gateway(&console, &local, None));
        assert!(!valid_gateway(&console, &local, Some(&other)));
        assert!(valid_gateway(&console, &other, Some(&other)));
    }

    #[test]
    fn both_cli_forms_accept_leading_hyphen() {
        use clap::Parser;
        for args in [
            vec!["pilot", "connect", "--code", "-example-code"],
            vec!["pilot", "connect", "--code=-example-code"],
        ] {
            let crate::Command::Connect(options) =
                crate::Cli::try_parse_from(args).unwrap().command
            else {
                panic!("connect");
            };
            assert_eq!(options.code.as_deref(), Some("-example-code"));
        }
    }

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
                request(received, &ALLOWED_OPS).is_ok(),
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
            request(received, &ALLOWED_OPS).unwrap_err().outcome,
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
