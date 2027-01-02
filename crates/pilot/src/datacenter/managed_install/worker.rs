use super::{
    Wire, certificate,
    change::{self, Endpoint},
    endpoint::{self, Managed, Stage},
    executor,
};
use crate::datacenter::{Error, install, invalid};
use pilot_proto::{ErrorCode, MAX_MESSAGE_BYTES, Outcome, unix_ms};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Read, Write},
    os::{
        fd::FromRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

pub(in crate::datacenter) const SOCKET: &str = "/run/pilot-datacenter-install.sock";
const JOURNAL: &str = "/var/lib/pilot-assess-install/managed-install.json";
const JOURNAL_BYTES: usize = 768 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    result: Result<Value, ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    filesystem_uuid: Option<String>,
}

/// Why a request was refused, with more detail than the code where the owner can act on it.
#[derive(Debug)]
pub(in crate::datacenter) struct Refusal {
    pub(in crate::datacenter) code: ErrorCode,
    pub(in crate::datacenter) reason: Option<String>,
    pub(in crate::datacenter) filesystem_uuid: Option<String>,
}

impl Refusal {
    pub(super) fn new(code: ErrorCode, reason: &str) -> Self {
        Self {
            reason: Some(reason.to_owned()),
            ..code.into()
        }
    }

    pub(in crate::datacenter) fn outcome(self) -> Result<Outcome, ErrorCode> {
        let Some(reason) = self.reason else {
            return Err(self.code);
        };
        Ok(Outcome::Refused {
            code: self.code,
            reason,
            filesystem_uuid: self.filesystem_uuid,
        })
    }
}

impl From<ErrorCode> for Refusal {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            reason: None,
            filesystem_uuid: None,
        }
    }
}

/// The durable record of one install. Every status answer comes from here.
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Operation {
    pub(super) operation_id: String,
    seq: u64,
    pub(super) phase: Phase,
    pub(super) step: Step,
    pub(super) prep: Value,
    pub(super) keys: Option<super::prepare::Keys>,
    pub(super) plan: Option<Value>,
    pub(super) plan_sha256: Option<String>,
    pub(super) enrollment: Option<Value>,
    removal_sha256: Option<String>,
    footprint_sha256: Option<String>,
    stop_at_boundary: bool,
    pub(super) format_handoff_recorded: bool,
    pub(super) packages_started: bool,
    /// The profile set that was installed. Route changes only pause its access.
    pub(super) internet_profile: Option<bool>,
    internet_enabled: Option<bool>,
    internet_off_reason: Option<String>,
    pub(super) canary_attempt: u32,
    pub(super) completion: Option<String>,
    error_code: Option<String>,
    pub(super) active_sandboxes: Option<u64>,
    /// Changed files and folders that removal left in place.
    #[serde(default)]
    pub(super) kept: Vec<String>,
    /// The hosted Pilot's settings file as setup wrote it.
    #[serde(default)]
    pub(super) pilot_settings_sha256: Option<String>,
    challenge: Option<Value>,
    activation: Option<Value>,
    pub(super) cutover_done: bool,
    /// Removal started on the server, so no receipt will arrive from the Console.
    local_removal: bool,
    /// The owner said on the server that the sandbox disk is gone. Older Pilots never see this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) disk_lost: bool,
    removed_at_ms: Option<u64>,
    receipt_at_ms: Option<u64>,
    /// How long the hosted Pilot could report so far. A receipt starts it again.
    #[serde(default)]
    waited_ms: u64,
    #[serde(default)]
    waited_at: Option<BootTime>,
    pilot_removed: bool,
    /// Present only with a Paperplanes address. Other records keep the bytes they always had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) managed: Option<Managed>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    #[default]
    Prepared,
    Accepted,
    Staging,
    Formatting,
    Mounted,
    Installing,
    Verifying,
    LocalComplete,
    Ready,
    Stopping,
    Stopped,
    Retryable,
    OperatorRecovery,
    Cancelled,
    Removing,
    Removed,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Step {
    #[default]
    Prepare,
    Accept,
    CheckingAddress,
    StageArtifacts,
    InstallPackages,
    PublishingDns,
    IssuingCertificate,
    CheckingHttps,
    CheckDisk,
    FormatDisk,
    MountDisk,
    InstallRuntime,
    ConfigureGuard,
    ConfigureHttps,
    RunCanary,
    EnrollManaged,
    Activate,
    Drain,
    ClearDisk,
    RemoveRuntime,
    HandBackDisk,
    ClearFiles,
    Complete,
}

impl Step {
    /// The Console knows fewer removal steps than this server has to save.
    fn shown(self) -> Self {
        match self {
            Self::ClearDisk => Self::RemoveRuntime,
            Self::ClearFiles => Self::HandBackDisk,
            step => step,
        }
    }
}

impl Operation {
    pub(super) fn wire(&self) -> Wire {
        if self.managed.is_some() {
            Wire::V2
        } else {
            Wire::V1
        }
    }

    /// The address in use and the approval behind it. Only installs with a Paperplanes
    /// address have one.
    pub(super) fn endpoint(&self) -> Option<Endpoint> {
        let managed = self.managed.as_ref()?;
        managed.current.clone().or_else(|| {
            Some(Endpoint::first(
                self.plan.as_ref()?,
                self.plan_sha256.as_ref()?,
            ))
        })
    }

    fn status(&self) -> Value {
        let mut status = json!({
            "operation_id": self.operation_id,
            "seq": self.seq,
            "phase": self.phase,
            "step": self.step.shown(),
            "plan_sha256": self.plan_sha256,
        });
        if let Some(digest) = &self.footprint_sha256 {
            status["footprint_sha256"] = json!(digest);
        }
        if let Some(digest) = &self.removal_sha256 {
            status["remove_sha256"] = json!(digest);
        }
        if let Some(code) = &self.error_code {
            status["error_code"] = json!(code);
        }
        if let Some(completion) = &self.completion {
            let (bytes, digest) = executor::encode_completion(completion);
            status["completion_bytes"] = json!(bytes);
            status["completion_sha256"] = json!(digest);
        }
        if let Some(managed) = &self.managed
            && let Some(digest) = &self.plan_sha256
        {
            let (revision, digest) = managed
                .current
                .as_ref()
                .map_or((1, digest), |current| (current.revision, &current.sha256));
            status["endpoint_revision"] = json!(revision);
            status["endpoint_sha256"] = json!(digest);
            if let Some(at) = managed.retry_at_ms {
                status["retry_at_ms"] = json!(at);
            }
            if let Some(certificate) = &managed.certificate {
                status["certificate"] = json!(certificate);
            }
            if let Some(confirmed) = &managed.proofs.confirmed {
                status["https_proof_sha256"] = json!(confirmed.proof_sha256);
            }
        }
        if let Some(enabled) = self.internet_enabled {
            status["internet_enabled"] = json!(enabled);
        }
        if let Some(reason) = &self.internet_off_reason {
            status["internet_off_reason"] = json!(reason);
        }
        if let Some(plan) = &self.plan {
            status["counts"] = json!({
                "installed_packages": plan["packages"].as_array().map_or(0, Vec::len),
            });
            if let Some(active) = self.active_sandboxes {
                status["counts"]["active_sandboxes"] = json!(active.min(65_535));
            }
        }
        status
    }

    /// Choose the installed profile set once. A failed guest check can still close it.
    pub(super) fn set_internet(&mut self, enabled: bool, reason: Option<&str>) {
        self.internet_profile = Some(enabled);
        self.observe_internet(enabled, reason);
    }

    fn observe_internet(&mut self, enabled: bool, reason: Option<&str>) {
        self.internet_enabled = Some(enabled);
        self.internet_off_reason = reason.map(str::to_owned);
    }

    /// Why sandboxes have no internet access although the owner chose it.
    fn internet_hint(&self, ufw_blocks: impl FnOnce() -> bool) -> Option<&'static str> {
        if self.phase != Phase::Ready || self.internet_profile != Some(true) {
            return None;
        }
        if self.internet_off_reason.as_deref() == Some("route_scope_changed") {
            return Some(ROUTES_CHANGED);
        }
        ufw_blocks().then_some(UFW_BLOCKS)
    }

    /// A step can run again after an interruption, so an item may be named twice.
    pub(super) fn keep(&mut self, items: Vec<String>) {
        self.kept.extend(items);
        self.kept.sort_unstable();
        self.kept.dedup();
    }

    fn remove(&mut self, digest: Option<String>) -> Result<(), ErrorCode> {
        match self.phase {
            Phase::Stopped
            | Phase::Retryable
            | Phase::OperatorRecovery
            | Phase::LocalComplete
            | Phase::Ready => {}
            // A step is running. Stop it first so removal never races it.
            _ => return Err(ErrorCode::Busy),
        }
        self.local_removal = digest.is_none();
        self.removal_sha256 = digest;
        self.phase = Phase::Removing;
        self.step = Step::Drain;
        self.error_code = None;
        self.stop_at_boundary = false;
        if let Some(change) = self
            .managed
            .as_mut()
            .and_then(|managed| managed.change.as_mut())
        {
            change.cancel();
        }
        self.seq += 1;
        Ok(())
    }

    fn cancel(&mut self) -> bool {
        if self.phase != Phase::Prepared || self.plan_sha256.is_some() {
            return false;
        }
        self.phase = Phase::Cancelled;
        self.step = Step::Complete;
        if let Some(managed) = &mut self.managed {
            managed.keys = None;
        }
        self.seq += 1;
        true
    }

    fn wait_until(&mut self, at_ms: Option<u64>) {
        if let Some(managed) = &mut self.managed {
            managed.retry_at_ms = at_ms;
        }
    }

    /// Whether the running step waits for something outside this server. A clock that was
    /// set back cannot make this longer than the longest wait there is.
    fn waits(&self, now: u64) -> bool {
        self.managed
            .as_ref()
            .and_then(|managed| managed.retry_at_ms)
            .is_some_and(|at| at > now && at - now <= certificate::LONGEST_WAIT_MS)
    }

    fn stop(&mut self, plan_sha256: &Value) -> Result<bool, ErrorCode> {
        self.require_plan(plan_sha256)?;
        if self.stop_at_boundary || self.phase == Phase::Stopped {
            return Ok(false);
        }
        if !matches!(
            self.phase,
            Phase::Accepted
                | Phase::Staging
                | Phase::Formatting
                | Phase::Mounted
                | Phase::Installing
                | Phase::Verifying
                | Phase::Retryable
        ) {
            return Err(ErrorCode::Forbidden);
        }
        self.stop_at_boundary = true;
        self.phase = Phase::Stopping;
        self.seq += 1;
        Ok(true)
    }

    fn resume(&mut self, plan_sha256: &Value) -> Result<bool, ErrorCode> {
        self.require_plan(plan_sha256)?;
        if matches!(
            self.phase,
            Phase::Accepted
                | Phase::Staging
                | Phase::Formatting
                | Phase::Mounted
                | Phase::Installing
                | Phase::Verifying
        ) {
            return Ok(false);
        }
        if !matches!(self.phase, Phase::Stopped | Phase::Retryable) {
            return Err(ErrorCode::Forbidden);
        }
        self.stop_at_boundary = false;
        self.error_code = None;
        self.wait_until(None);
        self.phase = match self.step {
            Step::Prepare | Step::Accept => Phase::Accepted,
            Step::CheckingAddress
            | Step::StageArtifacts
            | Step::InstallPackages
            | Step::PublishingDns
            | Step::IssuingCertificate
            | Step::CheckingHttps
            | Step::CheckDisk
            | Step::FormatDisk => Phase::Staging,
            Step::MountDisk => Phase::Mounted,
            Step::InstallRuntime | Step::ConfigureGuard | Step::ConfigureHttps => Phase::Installing,
            Step::RunCanary | Step::EnrollManaged | Step::Activate => Phase::Verifying,
            _ => return Err(ErrorCode::Forbidden),
        };
        self.seq += 1;
        Ok(true)
    }

    /// Which key an address proof is about now, and whether there is one at all.
    fn proof_stage(&self) -> Result<Stage, ErrorCode> {
        let managed = self.managed.as_ref().ok_or(ErrorCode::NotFound)?;
        match (self.phase, self.step) {
            (Phase::Prepared, _) => Ok(Stage::Prepared),
            (
                Phase::Accepted
                | Phase::Staging
                | Phase::Stopping
                | Phase::Stopped
                | Phase::Retryable,
                step,
            ) => match step {
                Step::Accept
                | Step::CheckingAddress
                | Step::StageArtifacts
                | Step::InstallPackages
                | Step::PublishingDns
                    if managed.account_url.is_some() =>
                {
                    Ok(Stage::Accepted)
                }
                Step::CheckingHttps
                    if self.error_code.is_none() && managed.certificate.is_some() =>
                {
                    Ok(Stage::Issued)
                }
                Step::Accept
                | Step::CheckingAddress
                | Step::IssuingCertificate
                | Step::CheckingHttps => Err(ErrorCode::Busy),
                _ => Err(ErrorCode::Forbidden),
            },
            _ => Err(ErrorCode::Forbidden),
        }
    }

    /// The first connection carries the result, so the hosted one can go right away.
    pub(super) fn reports_itself(&self) -> bool {
        self.activation.is_none() || self.local_removal
    }

    /// Everything is removed except the hosted Pilot, which still has to tell the Console.
    fn waits_for_receipt(&self) -> bool {
        self.phase == Phase::Removed && !self.pilot_removed
    }

    fn require_plan(&self, digest: &Value) -> Result<(), ErrorCode> {
        if self
            .plan_sha256
            .as_deref()
            .is_none_or(|stored| *digest != stored)
        {
            return Err(ErrorCode::ApprovalInvalid);
        }
        Ok(())
    }
}

fn read_operation(path: &Path) -> io::Result<Option<Operation>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o600 {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(JOURNAL_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > JOURNAL_BYTES {
        return Err(invalid());
    }
    let value = pilot::strict_json(&bytes).ok_or_else(invalid)?;
    Ok(Some(serde_json::from_value(value).map_err(|_| invalid())?))
}

fn save_operation(path: &Path, operation: &Operation) -> io::Result<()> {
    let parent = path.parent().ok_or_else(invalid)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(temp.as_file_mut(), operation).map_err(io::Error::other)?;
    temp.as_file_mut().flush()?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|error| error.error)?;
    fs::File::open(parent)?.sync_all()
}

pub(super) fn current() -> io::Result<Option<Operation>> {
    read_operation(Path::new(JOURNAL))
}

/// Whether the saved record still says that this install is finished. The caller holds the lock.
pub(super) fn still_ready(operation: &Operation) -> io::Result<bool> {
    Ok(read_operation(Path::new(JOURNAL))?.is_some_and(|saved| {
        saved.operation_id == operation.operation_id && saved.phase == Phase::Ready
    }))
}

/// Change the saved operation under the install lock. A change the Console can
/// see always gets a new sequence number, and nothing else does.
pub(super) fn update(change: impl FnOnce(&mut Operation)) -> io::Result<()> {
    let _lock = install::lock()?;
    let journal = Path::new(JOURNAL);
    let mut operation = read_operation(journal)?.ok_or_else(invalid)?;
    let (before, seq) = (operation.status(), operation.seq);
    let saved = serde_json::to_vec(&operation).map_err(io::Error::other)?;
    change(&mut operation);
    if serde_json::to_vec(&operation).map_err(io::Error::other)? == saved {
        return Ok(());
    }
    if operation.seq == seq && operation.status() != before {
        operation.seq += 1;
    }
    save_operation(journal, &operation)
}

/// The owner disconnects this server while its hosted Pilot still waits for the Console. The
/// caller holds the install lock, so a receipt either came before this or finds no install.
/// Returns the files that stay.
pub(in crate::datacenter) fn end_receipt_wait() -> io::Result<Vec<String>> {
    let journal = Path::new(JOURNAL);
    let Some(mut operation) = read_operation(journal)?.filter(Operation::waits_for_receipt) else {
        return Ok(Vec::new());
    };
    let kept = executor::delete_managed_pilot(&operation)?;
    operation.keep(kept.clone());
    operation.pilot_removed = true;
    save_operation(journal, &operation)?;
    Ok(kept)
}

/// Whether a removal goes on by itself. One that stopped needs the owner.
pub(in crate::datacenter) fn cleaning() -> io::Result<bool> {
    Ok(
        current()?
            .is_some_and(|saved| saved.phase == Phase::Removing && saved.error_code.is_none()),
    )
}

/// Whether nothing is left of an install and the Console confirmed that it knows.
pub(in crate::datacenter) fn finished() -> io::Result<bool> {
    Ok(current()?.is_some_and(|saved| {
        saved.phase == Phase::Removed && saved.pilot_removed && saved.receipt_at_ms.is_some()
    }))
}

const ROUTES_CHANGED: &str = "\
Sandboxes have no internet access because this server's network changed after setup, for example \
because Docker was installed. Undo the change, for example by removing Docker and its network, and \
restart the server if needed. Access then returns by itself.";
const UFW_BLOCKS: &str = "\
The ufw firewall on this server blocks internet access for sandboxes. To allow it, run: \
sudo ufw route allow in on ppv+";

/// Setup refuses a server with a firewall, so this finds one that was turned on later. Pilot
/// never changes it. Only root can read these files.
fn ufw_blocks() -> bool {
    let read = |path| fs::read_to_string(path).unwrap_or_default();
    ufw_drops_sandboxes(
        &read("/etc/ufw/ufw.conf"),
        &read("/etc/default/ufw"),
        &read("/etc/ufw/user.rules"),
    )
}

fn ufw_drops_sandboxes(config: &str, defaults: &str, rules: &str) -> bool {
    let is = |text: &str, name: &str, value: &str| {
        text.lines()
            .filter_map(|line| line.trim().strip_prefix(name)?.strip_prefix('='))
            .next_back()
            .is_some_and(|found| {
                found
                    .trim_matches(['"', '\'', ' '])
                    .eq_ignore_ascii_case(value)
            })
    };
    // ufw saves a rule as: action protocol port destination port source interfaces
    let allowed = rules
        .lines()
        .filter_map(|line| line.strip_prefix("### tuple ### route:allow"))
        .any(|rule| {
            let words: Vec<_> = rule.split_ascii_whitespace().collect();
            words.iter().filter(|word| **word == "0.0.0.0/0").count() == 2
                && words
                    .iter()
                    .find_map(|word| word.strip_prefix("in_"))
                    .is_none_or(|interface| interface.starts_with("ppv"))
        });
    is(config, "ENABLED", "yes") && !is(defaults, "DEFAULT_FORWARD_POLICY", "ACCEPT") && !allowed
}

/// Log a new reason once, not every few seconds.
fn log_internet_hint() {
    static LAST: std::sync::Mutex<Option<&str>> = std::sync::Mutex::new(None);
    let hint = current()
        .ok()
        .flatten()
        .and_then(|saved| saved.internet_hint(ufw_blocks));
    if let Ok(mut last) = LAST.lock()
        && std::mem::replace(&mut *last, hint) != hint
        && let Some(hint) = hint
    {
        tracing::warn!("{hint}");
    }
}

pub(in crate::datacenter) fn can_unpair() -> io::Result<bool> {
    let path = Path::new(JOURNAL);
    let Some(operation) = read_operation(path)? else {
        return Ok(true);
    };
    if operation.plan_sha256.is_some()
        && !(operation.phase == Phase::Removed && operation.pilot_removed)
    {
        return Ok(false);
    }
    fs::remove_file(path)?;
    fs::File::open(path.parent().ok_or_else(invalid)?)?.sync_all()?;
    Ok(true)
}

pub(in crate::datacenter) fn available() -> bool {
    fs::symlink_metadata(SOCKET).is_ok_and(|meta| {
        meta.file_type().is_socket() && meta.uid() == 0 && meta.mode() & 0o777 == 0o660
    })
}

/// Version 2 requests carry the ID of their envelope, because an address proof signs it.
pub(in crate::datacenter) async fn relay_v2(
    request_id: &str,
    params: &str,
    deadline_ms: u64,
) -> Result<Value, Refusal> {
    let request_id = json!(request_id);
    let raw = format!(r#"{{"verb":"v2","request_id":{request_id},"params":{params}}}"#);
    relay(&raw, deadline_ms).await
}

pub(in crate::datacenter) async fn relay(raw: &str, deadline_ms: u64) -> Result<Value, Refusal> {
    let remaining =
        Duration::from_millis(deadline_ms.saturating_sub(unix_ms())).min(Duration::from_secs(90));
    timeout(remaining, async {
        let mut stream = UnixStream::connect(SOCKET)
            .await
            .map_err(|_| ErrorCode::RuntimeUnavailable)?;
        stream
            .write_all(raw.as_bytes())
            .await
            .map_err(|_| ErrorCode::RuntimeUnavailable)?;
        stream
            .shutdown()
            .await
            .map_err(|_| ErrorCode::RuntimeUnavailable)?;
        let mut bytes = Vec::new();
        stream
            .take(MAX_MESSAGE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| ErrorCode::RuntimeUnavailable)?;
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(ErrorCode::ResultUnavailable.into());
        }
        let reply: Reply =
            serde_json::from_slice(&bytes).map_err(|_| ErrorCode::ResultUnavailable)?;
        reply.result.map_err(|code| Refusal {
            code,
            reason: reply.reason,
            filesystem_uuid: reply.filesystem_uuid,
        })
    })
    .await
    .map_err(|_| ErrorCode::DeadlineExceeded)?
}

fn listener() -> io::Result<UnixListener> {
    let pid = std::process::id().to_string();
    if env::var("LISTEN_PID").as_deref() != Ok(pid.as_str())
        || env::var("LISTEN_FDS").as_deref() != Ok("1")
    {
        return Err(invalid());
    }
    // systemd passes exactly one open listening Unix socket, with fd 3 owned by this worker.
    let socket = unsafe { std::os::unix::net::UnixListener::from_raw_fd(3) };
    if socket.local_addr()?.as_pathname() != Some(Path::new(SOCKET)) {
        return Err(invalid());
    }
    socket.set_nonblocking(true)?;
    UnixListener::from_std(socket)
}

pub(in crate::datacenter) async fn serve() -> Result<(), Error> {
    install::root()?;
    let listener = listener()?;
    tokio::spawn(drive());
    loop {
        let (mut stream, _) = listener.accept().await?;
        let reply = match receive(&mut stream).await {
            Ok(value) => Reply {
                result: Ok(value),
                reason: None,
                filesystem_uuid: None,
            },
            Err(refusal) => {
                tracing::warn!(code = ?refusal.code, reason = refusal.reason, "data center request refused");
                Reply {
                    result: Err(refusal.code),
                    reason: refusal.reason,
                    filesystem_uuid: refusal.filesystem_uuid,
                }
            }
        };
        if let Ok(bytes) = serde_json::to_vec(&reply)
            && bytes.len() <= MAX_MESSAGE_BYTES
        {
            let _ = timeout(Duration::from_secs(5), stream.write_all(&bytes)).await;
        }
    }
}

/// Work through the saved operation. Steps run without the install lock, so the
/// Console can read progress and ask for a stop while a long step is running.
async fn drive() {
    let mut idle = 0_u32;
    loop {
        match advance(idle.is_multiple_of(5)).await {
            Ok(true) => {
                idle = 0;
                continue;
            }
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "data center install worker"),
        }
        idle = idle.wrapping_add(1);
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// Everything a finished step wrote reaches the disk before the journal says that it is finished.
/// A power cut would otherwise leave a saved step with empty files, and nothing repeats that step.
/// A failed or interrupted step needs no flush. It runs again from its start, and replaces or
/// refuses what the earlier attempt left.
async fn flush(finished: bool) -> io::Result<()> {
    if finished {
        tokio::task::spawn_blocking(rustix::fs::sync).await?;
    }
    Ok(())
}

/// Returns true when the next step can start right away.
async fn advance(check: bool) -> io::Result<bool> {
    let Some(operation) = current()? else {
        return Ok(false);
    };
    match operation.phase {
        Phase::Stopping => {
            update(|saved| {
                saved.phase = Phase::Stopped;
                saved.stop_at_boundary = false;
            })?;
        }
        Phase::Accepted
        | Phase::Staging
        | Phase::Formatting
        | Phase::Mounted
        | Phase::Installing
        | Phase::Verifying => {
            if operation.waits(unix_ms()) {
                return Ok(false);
            }
            let pending = install::load_pending()?.ok_or_else(invalid)?;
            let result = executor::step(&operation, &pending).await;
            if let Err(failure) = &result {
                executor::log(failure, &json!(operation.step));
            }
            // This step repeats until the Console confirmed its outside check.
            let next = match &result {
                Ok((_, step)) => *step != Step::CheckingHttps || operation.step != *step,
                Err(_) => false,
            };
            flush(next).await?;
            update(|saved| {
                saved.footprint_sha256 = executor::footprint(saved)
                    .ok()
                    .or(saved.footprint_sha256.take());
                match result {
                    Ok((phase, step)) => {
                        if saved.managed.is_some() {
                            saved.error_code = None;
                            saved.wait_until(None);
                        }
                        saved.step = step;
                        saved.phase = if saved.stop_at_boundary {
                            Phase::Stopped
                        } else {
                            phase
                        };
                    }
                    Err(failure) => {
                        saved.error_code = Some(failure.code.into());
                        saved.wait_until(failure.retry_at_ms);
                        saved.phase = if failure.retry_at_ms.is_some() {
                            if saved.stop_at_boundary {
                                Phase::Stopped
                            } else {
                                saved.phase
                            }
                        } else if failure.recovery {
                            Phase::OperatorRecovery
                        } else {
                            Phase::Retryable
                        };
                    }
                }
                saved.stop_at_boundary = false;
            })?;
            return Ok(next);
        }
        Phase::LocalComplete | Phase::Ready => {
            if check {
                watch(&operation).await?;
            }
            if operation.phase == Phase::Ready {
                change::advance(&operation).await?;
            }
        }
        Phase::Removing if check => {
            let result = executor::removal_step(&operation).await;
            flush(result.is_ok()).await?;
            if let Err(failure) = &result {
                executor::log(failure, &json!(operation.step));
            }
            let next = result.is_ok();
            update(|saved| match result {
                Ok((phase, step)) => {
                    saved.phase = phase;
                    saved.step = step;
                    saved.error_code = None;
                    if phase == Phase::Removed {
                        saved.active_sandboxes = Some(0);
                        saved.removed_at_ms = Some(unix_ms());
                        saved.waited_at = BootTime::now().ok();
                        saved.pilot_removed = saved.reports_itself();
                        if saved.waits_for_receipt() {
                            tracing::info!("{WAITS_FOR_CONSOLE}");
                        }
                        // Nothing may use these again.
                        saved.keys = None;
                        saved.enrollment = None;
                        if let Some(managed) = &mut saved.managed {
                            managed.keys = None;
                        }
                    }
                }
                Err(failure) => saved.error_code = Some(failure.code.into()),
            })?;
            return Ok(next);
        }
        Phase::Removed if check && operation.waits_for_receipt() => {
            // The receipt can be lost. The Console revokes this connection either way.
            let receipt = operation.receipt_at_ms.is_some();
            let now = BootTime::now()?;
            let waited = operation.waited_ms + now.since(operation.waited_at.as_ref());
            update(|saved| {
                if saved.receipt_at_ms.is_some() == receipt {
                    saved.waited_ms = waited;
                    saved.waited_at = Some(now);
                }
            })?;
            let wait = if receipt {
                RECEIPT_REPLY_MS
            } else {
                RECEIPT_WAIT_MS
            };
            if waited >= wait {
                match executor::remove_managed_pilot(&operation).await {
                    Ok(()) => update(|saved| saved.pilot_removed = true)?,
                    Err(failure) => executor::log(&failure, &json!("remove_pilot")),
                }
            }
        }
        _ => {}
    }
    Ok(false)
}

/// A moment on the clock that starts at boot. Setting the date does not move it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootTime {
    boot_id: String,
    ms: u64,
}

impl BootTime {
    fn now() -> io::Result<Self> {
        let uptime = fs::read_to_string("/proc/uptime")?;
        let seconds: f64 = uptime
            .split(' ')
            .next()
            .and_then(|seconds| seconds.parse().ok())
            .ok_or_else(invalid)?;
        Ok(Self {
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim_end()
                .to_owned(),
            ms: (seconds * 1000.0) as u64,
        })
    }

    /// Time with the server off cannot be measured and does not count.
    fn since(&self, earlier: Option<&Self>) -> u64 {
        earlier
            .filter(|earlier| earlier.boot_id == self.boot_id)
            .map_or(0, |earlier| self.ms.saturating_sub(earlier.ms))
    }
}

/// Long enough for an outage of the network or the Console. The owner can end it earlier.
const RECEIPT_WAIT_MS: u64 = 24 * 60 * 60 * 1000;
/// Long enough for the Console to ask again when the signed answer was lost.
const RECEIPT_REPLY_MS: u64 = 60 * 1000;

/// Keep a finished install safe: recheck the disk, guard and routes, and close
/// customer creates as soon as one of them can no longer be proven.
async fn watch(operation: &Operation) -> io::Result<()> {
    let ready = operation.phase == Phase::Ready;
    executor::retry_boot_mount().await;
    let opened = if ready {
        executor::open_admission(operation).await
    } else {
        executor::renew_guard(operation).await
    };
    if let Err(failure) = &opened {
        executor::log(failure, &json!(operation.step));
    }
    let certificate = executor::renew_certificate(operation).await;
    if let Err(failure) = &certificate {
        executor::log(failure, &json!("certificate"));
    }
    let cutover = ready && !operation.cutover_done && opened.is_ok() && {
        let done = executor::finish_cutover(operation).await;
        if let Err(failure) = &done {
            executor::log(failure, &json!("cutover"));
        }
        done.is_ok()
    };
    let active = executor::active_sandboxes().await.ok();
    update(|saved| {
        // A removal may have been accepted while these checks ran.
        if saved.phase != operation.phase {
            return;
        }
        // Retiring the probe only takes something away. The digest stays as reported at
        // completion, or an approval based on that status would be refused.
        saved.cutover_done |= cutover;
        saved.active_sandboxes = active.or(saved.active_sandboxes);
        match opened {
            Ok(internet) => {
                saved.error_code = certificate.err().map(|failure| failure.code.into());
                if internet {
                    saved.observe_internet(true, None);
                } else if saved.internet_profile == Some(true) {
                    saved.observe_internet(false, Some("route_scope_changed"));
                }
            }
            Err(failure) => saved.error_code = Some(failure.code.into()),
        }
    })?;
    log_internet_hint();
    Ok(())
}

async fn receive(stream: &mut UnixStream) -> Result<Value, Refusal> {
    let mut bytes = Vec::new();
    timeout(
        Duration::from_secs(5),
        stream
            .take(MAX_MESSAGE_BYTES as u64 + 1)
            .read_to_end(&mut bytes),
    )
    .await
    .map_err(|_| ErrorCode::DeadlineExceeded)?
    .map_err(|_| ErrorCode::InvalidRequest)?;
    let envelope = pilot::strict_json(&bytes).unwrap_or_default();
    if envelope["verb"] == "managed" && envelope["action"] == "install" {
        return tokio::task::spawn_blocking(move || about_install(&envelope["params"]))
            .await
            .map_err(|_| ErrorCode::Internal)?;
    }
    if envelope["verb"] == "managed" {
        let answer = tokio::task::spawn_blocking(move || managed_request(&envelope)).await;
        return Ok(answer.map_err(|_| ErrorCode::Internal)??);
    }
    let (wire, request_id, input) = if envelope["verb"] == "v2" {
        super::check(Wire::V2, &envelope["params"])?;
        let id = super::text(&envelope["request_id"])?.to_owned();
        (Wire::V2, id, envelope["params"].clone())
    } else {
        (Wire::V1, String::new(), super::request(&bytes)?)
    };
    let journal = PathBuf::from(JOURNAL);
    tokio::task::spawn_blocking(move || dispatch(wire, &request_id, &input, journal))
        .await
        .map_err(|_| ErrorCode::Internal)?
}

/// A question about this install, or its removal, that the hosted Pilot passes on. The Console
/// doesn't say which version of the contract it uses, so the saved install decides that.
fn about_install(input: &Value) -> Result<Value, Refusal> {
    if !matches!(input["verb"].as_str(), Some("status" | "remove")) {
        return Err(ErrorCode::InvalidParams.into());
    }
    let journal = PathBuf::from(JOURNAL);
    let wire = read_operation(&journal)
        .map_err(|_| ErrorCode::Internal)?
        .ok_or(ErrorCode::NotFound)?
        .wire();
    super::check(wire, input)?;
    dispatch(wire, "", input, journal)
}

/// The owner's key, as this server saved it when it was paired.
fn owner_pin(pending: &crate::datacenter::Pending) -> Result<super::Pin, ErrorCode> {
    let enrollment = pending.enrollment.as_ref().ok_or(ErrorCode::Forbidden)?;
    super::Pin::read(
        enrollment
            .install_pin
            .as_deref()
            .ok_or(ErrorCode::Forbidden)?,
        pending
            .install_pin_sha256
            .as_deref()
            .ok_or(ErrorCode::Forbidden)?,
        &enrollment.identity(),
        &pending.console,
        Some(pending.pin_verified_at.ok_or(ErrorCode::Forbidden)?),
    )
}

fn dispatch(
    wire: Wire,
    request_id: &str,
    input: &Value,
    journal: PathBuf,
) -> Result<Value, Refusal> {
    use super::{Context, Preparation, sha256, verify_install, verify_remove};

    let lock = install::lock().map_err(|_| ErrorCode::Internal)?;
    let pending = install::load_pending()
        .map_err(|_| ErrorCode::Internal)?
        .ok_or(ErrorCode::Forbidden)?;
    let enrollment = pending.enrollment.as_ref().ok_or(ErrorCode::Forbidden)?;
    let identity = enrollment.identity();
    let pin = owner_pin(&pending)?;
    let verb = input["verb"].as_str().ok_or(ErrorCode::InvalidParams)?;
    if verb == "address-candidates" {
        drop(lock);
        return Ok(install::wait(endpoint::candidates())?);
    }
    let previous = read_operation(&journal).map_err(|_| ErrorCode::Internal)?;
    if verb == "prepare"
        && previous.as_ref().is_none_or(|existing| {
            input["operation_id"] != existing.operation_id
                && matches!(existing.phase, Phase::Cancelled | Phase::Removed)
        })
    {
        // The record of a removal has to outlive the Pilot it still has to delete.
        if previous
            .as_ref()
            .is_some_and(|existing| existing.phase == Phase::Removed && !existing.pilot_removed)
        {
            return Err(ErrorCode::Busy.into());
        }
        let spki = assessment_spki()?;
        let before = record(&pending, previous.as_ref())?;
        drop(lock);
        let collected = install::wait(async {
            // An earlier address check may still hold the port that this looks at.
            endpoint::close().await;
            timeout(
                Duration::from_secs(85),
                super::prepare::collect(wire, input, &pending, enrollment, &spki),
            )
            .await
            .map_err(|_| ErrorCode::DeadlineExceeded)?
        });
        let _lock = install::lock().map_err(|_| ErrorCode::Internal)?;
        // Another command may have changed this server while the checks ran.
        let pending = install::load_pending()
            .map_err(|_| ErrorCode::Internal)?
            .ok_or(ErrorCode::Forbidden)?;
        let saved = read_operation(&journal).map_err(|_| ErrorCode::Internal)?;
        if record(&pending, saved.as_ref())? != before {
            return Err(ErrorCode::Busy.into());
        }
        let (prep, keys, managed) = collected?;
        let operation = Operation {
            operation_id: input["operation_id"]
                .as_str()
                .ok_or(ErrorCode::InvalidParams)?
                .to_owned(),
            seq: 1,
            phase: Phase::Prepared,
            step: Step::Prepare,
            prep,
            keys: Some(keys),
            managed,
            ..Operation::default()
        };
        save_operation(&journal, &operation).map_err(|_| ErrorCode::Internal)?;
        return Ok(operation.prep);
    }
    if verb == "cancel"
        && let Some((mut unsaved, save)) =
            cancel_unsaved(super::text(&input["operation_id"])?, previous.as_ref())
    {
        unsaved.managed = (wire == Wire::V2).then(Managed::default);
        if save {
            save_operation(&journal, &unsaved).map_err(|_| ErrorCode::Internal)?;
        }
        return Ok(unsaved.status());
    }
    let mut operation = previous.ok_or(ErrorCode::NotFound)?;
    if input["operation_id"] != operation.operation_id || operation.wire() != wire {
        return Err(ErrorCode::NotFound.into());
    }
    let update = match verb {
        "prepare" if operation.phase == Phase::Prepared => {
            let prep = Preparation::from_response(wire, &operation.prep)?;
            // The hostname and addresses are absent on both sides in version 1.
            if ["catalog_sha256", "data_mode", "hostname", "addresses"]
                .into_iter()
                .any(|field| input[field] != prep.value[field])
            {
                return Err(ErrorCode::RuntimeConflict.into());
            }
            return Ok(operation.prep);
        }
        "status" => false,
        "endpoint-proof" => {
            return Ok(prove_address(lock, operation, input, request_id, &journal)?);
        }
        "endpoint-published" => confirm_records(&mut operation, input)?,
        "endpoint-confirm" => return Ok(confirm_address(lock, operation, input, &journal)?),
        "cancel" => operation.cancel(),
        "stop" => operation.stop(&input["plan_sha256"])?,
        "resume" => operation.resume(&input["plan_sha256"])?,
        "apply" => {
            let raw = input["manifest"].as_str().ok_or(ErrorCode::InvalidParams)?;
            let digest = sha256(raw);
            if let Some(accepted) = &operation.plan_sha256 {
                if *accepted != digest {
                    return Err(ErrorCode::ApprovalReplayed.into());
                }
                return Ok(operation.status());
            }
            if operation.phase != Phase::Prepared {
                return Err(ErrorCode::Forbidden.into());
            }
            let prep = Preparation::from_response(wire, &operation.prep)?;
            let spki = assessment_spki()?;
            let context = Context {
                pin: &pin,
                assessment: &identity,
                spki: &spki,
                console: &pending.console,
                gateway_override: pending.gateway_override.as_ref(),
            };
            let verified = verify_install(wire, input, &prep, &context, unix_ms())?;
            // The plan has to rest on an address check that this server took part in.
            if operation.managed.as_ref().is_some_and(|managed| {
                !managed
                    .proofs
                    .signed(&verified["data"]["reachability_sha256"])
            }) {
                return Err(ErrorCode::ApprovalInvalid.into());
            }
            super::prepare::verify_managed_credentials(
                input,
                operation.keys.as_ref().ok_or(ErrorCode::NotFound)?,
                &verified,
                &pending,
            )?;
            operation.plan = Some(verified);
            operation.plan_sha256 = Some(digest);
            operation.enrollment = Some(input["enrollment"].clone());
            operation.active_sandboxes = Some(0);
            operation.footprint_sha256 = executor::footprint(&operation).ok();
            operation.phase = Phase::Accepted;
            operation.step = Step::Accept;
            operation.seq += 1;
            true
        }
        "remove" => {
            let manifest = input["manifest"].as_str().ok_or(ErrorCode::InvalidParams)?;
            let digest = sha256(manifest);
            if let Some(previous) = &operation.removal_sha256 {
                if *previous != digest {
                    return Err(ErrorCode::ApprovalReplayed.into());
                }
                return Ok(operation.status());
            }
            let endpoint = operation.endpoint();
            let approved = verify_remove(
                input,
                operation.plan.as_ref().ok_or(ErrorCode::NotFound)?,
                operation
                    .plan_sha256
                    .as_deref()
                    .ok_or(ErrorCode::NotFound)?,
                operation
                    .footprint_sha256
                    .as_deref()
                    .ok_or(ErrorCode::NotFound)?,
                endpoint.as_ref(),
                &pin,
                unix_ms(),
            )?;
            // Clearing the filesystem needs its own approval, which this release does not offer.
            if approved["storage"] != "keep_xfs" {
                return Err(ErrorCode::UnsupportedOp.into());
            }
            operation.remove(Some(digest))?;
            executor::close_admission();
            true
        }
        _ => return Err(ErrorCode::Forbidden.into()),
    };
    if update {
        save_operation(&journal, &operation).map_err(|_| ErrorCode::Internal)?;
    }
    drop(lock);
    if update && verb == "cancel" {
        install::wait(endpoint::close());
    }
    Ok(operation.status())
}

/// Sign what port 443 of this server serves for the prepared address.
fn prove_address(
    lock: install::InstallLock,
    mut operation: Operation,
    input: &Value,
    request_id: &str,
    journal: &Path,
) -> Result<Value, ErrorCode> {
    fresh_id(request_id)?;
    let stage = operation.proof_stage()?;
    let managed = operation.managed.as_mut().ok_or(ErrorCode::NotFound)?;
    managed.begin(input, unix_ms())?;
    save_operation(journal, &operation).map_err(|_| ErrorCode::Internal)?;
    drop(lock);
    let prep = super::Preparation::from_response(Wire::V2, &operation.prep)?;
    let managed = operation.managed.as_ref().ok_or(ErrorCode::NotFound)?;
    let keys = operation.keys.as_ref().ok_or(ErrorCode::NotFound)?;
    let none = Value::Null;
    let subject = endpoint::Subject {
        stage,
        host_id: operation
            .plan
            .as_ref()
            .map_or(&none, |plan| &plan["host_id"]),
        account_id: &prep.value["account_id"],
        revision: 1,
        pilot_id: &prep.value["assessment_id"],
        digest: operation
            .plan_sha256
            .clone()
            .unwrap_or_else(|| super::sha256(&prep.raw)),
        data: &prep.value,
        session_nonce: &none,
        proof_spki: (stage != Stage::Issued).then_some(&prep.value["tls_proof_spki_sha256"]),
        authority_der: &keys.authority_der,
    };
    let answer = prove_within(managed, input, request_id, &subject)?;
    let (_lock, mut saved) = read_again(journal, &operation)?;
    if saved.proof_stage() != Ok(stage) {
        return Err(ErrorCode::Busy);
    }
    let managed = saved.managed.as_mut().ok_or(ErrorCode::NotFound)?;
    managed.proofs.record(stage, &answer)?;
    save_operation(journal, &saved).map_err(|_| ErrorCode::Internal)?;
    Ok(answer)
}

fn fresh_id(request_id: &str) -> Result<(), ErrorCode> {
    uuid::Uuid::parse_str(request_id)
        .ok()
        .filter(|id| id.get_version_num() == 4 && id.to_string() == request_id)
        .map(drop)
        .ok_or(ErrorCode::InvalidParams)
}

fn prove_within(
    managed: &Managed,
    input: &Value,
    request_id: &str,
    subject: &endpoint::Subject<'_>,
) -> Result<Value, ErrorCode> {
    install::wait(async {
        timeout(
            Duration::from_secs(25),
            endpoint::prove(managed, input, request_id, subject),
        )
        .await
        .map_err(|_| ErrorCode::DeadlineExceeded)?
    })
}

/// Take the lock again after a wait without it. The record may have changed in the meantime, so
/// only this newer one may be saved.
fn read_again(
    journal: &Path,
    before: &Operation,
) -> Result<(install::InstallLock, Operation), ErrorCode> {
    let lock = install::lock().map_err(|_| ErrorCode::Internal)?;
    let saved = read_operation(journal)
        .map_err(|_| ErrorCode::Internal)?
        .filter(|saved| saved.operation_id == before.operation_id)
        .ok_or(ErrorCode::Busy)?;
    Ok((lock, saved))
}

/// Everything saved about this server, to notice a change by another command.
fn record(
    pending: &crate::datacenter::Pending,
    operation: Option<&Operation>,
) -> Result<Vec<u8>, ErrorCode> {
    serde_json::to_vec(&(pending, operation)).map_err(|_| ErrorCode::Internal)
}

/// Sign what the proxy serves, for the address in use or for a saved change. The hosted Pilot
/// asks, so the proof names it and its session.
fn prove_running_address(
    lock: install::InstallLock,
    mut operation: Operation,
    input: &Value,
    request_id: &str,
    session_nonce: &Value,
    journal: &Path,
) -> Result<Value, ErrorCode> {
    fresh_id(request_id)?;
    super::text(session_nonce)?;
    let managed = operation.managed.as_mut().ok_or(ErrorCode::NotFound)?;
    managed.begin(input, unix_ms())?;
    save_operation(journal, &operation).map_err(|_| ErrorCode::Internal)?;
    drop(lock);
    let current = operation.endpoint().ok_or(ErrorCode::NotFound)?;
    let managed = operation.managed.as_ref().ok_or(ErrorCode::NotFound)?;
    let (stage, digest, revision, data, of_change) =
        if input["operation_id"] == current.operation_id {
            let Endpoint {
                revision,
                sha256,
                data,
                ..
            } = current;
            (Stage::Active, sha256, revision, data, false)
        } else {
            let change = managed
                .change
                .as_ref()
                .filter(|change| input["operation_id"] == change.operation_id)
                .filter(|_| operation.phase == Phase::Ready)
                .ok_or(ErrorCode::NotFound)?;
            let (stage, digest) = change.proof_stage()?;
            (stage, digest, change.revision, change.data.clone(), true)
        };
    let plan = operation.plan.as_ref().ok_or(ErrorCode::NotFound)?;
    let subject = endpoint::Subject {
        stage,
        revision,
        account_id: &plan["account_id"],
        host_id: &plan["host_id"],
        pilot_id: &plan["managed_pilot_id"],
        digest: digest.clone(),
        data: &data,
        session_nonce,
        proof_spki: None,
        authority_der: &operation
            .keys
            .as_ref()
            .ok_or(ErrorCode::NotFound)?
            .authority_der,
    };
    let answer = prove_within(managed, input, request_id, &subject)?;
    if of_change {
        let (_lock, mut saved) = read_again(journal, &operation)?;
        let ready = saved.phase == Phase::Ready;
        let change = saved
            .managed
            .as_mut()
            .and_then(|managed| managed.change.as_mut())
            .filter(|change| ready && input["operation_id"] == change.operation_id)
            .filter(|change| change.proof_stage() == Ok((stage, digest)))
            .ok_or(ErrorCode::Busy)?;
        change.proofs.record(stage, &answer)?;
        save_operation(journal, &saved).map_err(|_| ErrorCode::Internal)?;
    }
    Ok(answer)
}

/// Requests about the address of a finished install, sent on by the hosted Pilot.
fn address_request(
    lock: install::InstallLock,
    mut operation: Operation,
    input: &Value,
    journal: &Path,
) -> Result<Value, ErrorCode> {
    let params = &input["params"];
    let kind = super::text(&input["kind"])?;
    if operation.wire() != Wire::V2 {
        return Err(ErrorCode::NotFound);
    }
    super::schema_in(Wire::V2, &format!("endpoint-{kind}"), params)?;
    if !matches!(operation.phase, Phase::LocalComplete | Phase::Ready) {
        return Err(ErrorCode::Forbidden);
    }
    let save =
        |operation: &Operation| save_operation(journal, operation).map_err(|_| ErrorCode::Internal);
    if matches!(kind, "prepare" | "apply") && operation.phase != Phase::Ready {
        return Err(ErrorCode::Forbidden);
    }
    match kind {
        "proof" => {
            let id = super::text(&input["request_id"])?;
            let session = &input["session_nonce"];
            prove_running_address(lock, operation, params, id, session, journal)
        }
        "confirm" => confirm_address(lock, operation, params, journal),
        "prepare" => {
            drop(lock);
            let current = operation.endpoint().ok_or(ErrorCode::NotFound)?;
            let managed = operation.managed.as_ref().ok_or(ErrorCode::NotFound)?;
            let served = install::wait(async {
                let found = certificate::served(&current.data, managed);
                match timeout(Duration::from_secs(8), found).await {
                    Ok(found) => found
                        .ok()
                        .filter(|found| found.trusted)
                        .ok_or(ErrorCode::RuntimeConflict),
                    Err(_) => Err(ErrorCode::DeadlineExceeded),
                }
            });
            let (lock, mut saved) = read_again(journal, &operation)?;
            if saved.phase != Phase::Ready {
                return Err(ErrorCode::Busy);
            }
            let answer = change::prepare(&mut saved, params, served)?;
            save(&saved)?;
            drop(lock);
            // The check of the new address needs the proxy on it. A failure shows up there.
            let loaded = install::wait(certificate::load(&saved, !saved.cutover_done));
            if let Err(failure) = loaded {
                executor::log(&failure, &json!("prepare_address"));
                return Err(ErrorCode::RuntimeUnavailable);
            }
            Ok(answer)
        }
        "apply" => {
            let pending = install::load_pending()
                .map_err(|_| ErrorCode::Internal)?
                .ok_or(ErrorCode::Forbidden)?;
            if change::apply(&mut operation, params, &owner_pin(&pending)?, unix_ms())? {
                save(&operation)?;
            }
            Ok(change::find(&operation, &params["operation_id"])?.status())
        }
        "status" => Ok(change::find(&operation, &params["operation_id"])?.status()),
        _ => Err(ErrorCode::InvalidParams),
    }
}

/// The Console saw the approved records on every name server of the address. This server alone
/// only knows what its own resolver answers.
fn confirm_records(operation: &mut Operation, input: &Value) -> Result<bool, ErrorCode> {
    let plan = operation.plan.as_ref().ok_or(ErrorCode::Forbidden)?;
    let claims = pilot::Hosted::endpoint_claims(
        "pp-datacenter-dns+jwt",
        &plan["endpoint_verifier"],
        super::text(&input["authorization"])?,
        unix_ms(),
    )?;
    super::schema_in(Wire::V2, "endpoint-published-claims", &claims)?;
    if ["account_id", "host_id", "managed_pilot_id", "operation_id"]
        .into_iter()
        .any(|field| claims[field] != plan[field])
        || ["hostname", "addresses"]
            .into_iter()
            .any(|field| claims[field] != plan["data"][field])
        || claims["endpoint_revision"] != 1
        || claims["endpoint_sha256"] != json!(operation.plan_sha256)
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let managed = operation.managed.as_ref().ok_or(ErrorCode::NotFound)?;
    if managed.published {
        return Ok(false);
    }
    // Before that there is no account that the records could name.
    if operation.proof_stage()? != Stage::Accepted {
        return Err(ErrorCode::Forbidden);
    }
    if claims["acme_account_url"] != json!(managed.account_url) {
        return Err(ErrorCode::ApprovalInvalid);
    }
    if operation.step == Step::PublishingDns {
        operation.error_code = None;
        operation.wait_until(None);
    }
    let managed = operation.managed.as_mut().ok_or(ErrorCode::NotFound)?;
    managed.published = true;
    operation.seq += 1;
    Ok(true)
}

/// The Console checked the address from outside.
fn confirm_address(
    lock: install::InstallLock,
    operation: Operation,
    input: &Value,
    journal: &Path,
) -> Result<Value, ErrorCode> {
    let (_, target) = confirmed(&operation, input)?;
    drop(lock);
    let managed = operation.managed.as_ref().ok_or(ErrorCode::NotFound)?;
    let served = install::wait(certificate::served(&target.data, managed))
        .ok()
        .filter(|found| found.trusted);
    let (_lock, mut saved) = read_again(journal, &operation)?;
    let (claims, _) = confirmed(&saved, input)?;
    let managed = saved.managed.as_mut().ok_or(ErrorCode::NotFound)?;
    let key = served.as_ref().map(|found| found.spki.as_str());
    let mut change = managed
        .change
        .as_mut()
        .filter(|change| input["operation_id"] == change.operation_id);
    let proofs = match &mut change {
        Some(change) => &mut change.proofs,
        None => &mut managed.proofs,
    };
    if proofs.confirm(&claims, key, unix_ms())? {
        if let Some(change) = change {
            managed.proofs = change.proofs.settled();
            managed.current = change.commit();
        }
        saved.seq += 1;
        save_operation(journal, &saved).map_err(|_| ErrorCode::Internal)?;
    }
    Ok(saved.status())
}

/// What the Console signed about that check, and the address it is about. The key was approved
/// by the owner, because the next step touches the disk.
fn confirmed(operation: &Operation, input: &Value) -> Result<(Value, Endpoint), ErrorCode> {
    let plan = operation.plan.as_ref().ok_or(ErrorCode::Forbidden)?;
    let current = operation.endpoint().ok_or(ErrorCode::NotFound)?;
    let managed = operation.managed.as_ref().ok_or(ErrorCode::NotFound)?;
    // A confirmation repeated after the change took effect still finds that change.
    let change = managed
        .change
        .as_ref()
        .filter(|change| input["operation_id"] == change.operation_id);
    let (target, verifier, ready) = match &change {
        Some(change) => (
            change.endpoint().ok_or(ErrorCode::Forbidden)?,
            change.verifier.clone(),
            change.confirmable(),
        ),
        None if input["operation_id"] == operation.operation_id && current.revision == 1 => {
            let waiting =
                operation.step == Step::CheckingHttps && operation.phase != Phase::Removing;
            let ready = waiting || managed.proofs.confirmed.is_some();
            (current, plan["endpoint_verifier"].clone(), ready)
        }
        None => return Err(ErrorCode::NotFound),
    };
    let claims = pilot::Hosted::endpoint_claims(
        "pp-datacenter-endpoint+jwt",
        &verifier,
        super::text(&input["authorization"])?,
        unix_ms(),
    )?;
    super::schema_in(Wire::V2, "endpoint-confirm-claims", &claims)?;
    if ["account_id", "host_id", "managed_pilot_id"]
        .into_iter()
        .any(|field| claims[field] != plan[field])
        || claims["operation_id"] != target.operation_id
        || claims["endpoint_revision"] != target.revision
        || claims["endpoint_sha256"] != target.sha256
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    if !ready {
        return Err(ErrorCode::Forbidden);
    }
    Ok((claims, target))
}

/// Preparation can fail before anything is saved, and the owner can still cancel it.
/// Returns that cancelled operation and whether it may take the place of the saved record.
/// The record of a removal stays, because it still guards the disconnect.
fn cancel_unsaved(id: &str, saved: Option<&Operation>) -> Option<(Operation, bool)> {
    if saved.is_some_and(|existing| {
        existing.operation_id == id || !matches!(existing.phase, Phase::Cancelled | Phase::Removed)
    }) {
        return None;
    }
    let mut unsaved = Operation {
        operation_id: id.to_owned(),
        ..Operation::default()
    };
    unsaved.cancel();
    let save = saved.is_none_or(|existing| existing.phase != Phase::Removed);
    Some((unsaved, save))
}

/// Requests from the hosted Pilot on this server. The socket admits only its group.
fn managed_request(input: &Value) -> Result<Value, ErrorCode> {
    let lock = install::lock().map_err(|_| ErrorCode::Internal)?;
    let journal = Path::new(JOURNAL);
    let mut operation = read_operation(journal)
        .map_err(|_| ErrorCode::Internal)?
        .ok_or(ErrorCode::NotFound)?;
    let now = unix_ms();
    match input["action"].as_str() {
        Some("prove") => {
            let evidence = pilot::strict_json(super::text(&input["body"])?.as_bytes())
                .ok_or(ErrorCode::InvalidParams)?;
            super::schema_in(operation.wire(), "activation-evidence", &evidence)?;
            operation.prove(&evidence, &input["request_id"], now)?;
            save_operation(journal, &operation).map_err(|_| ErrorCode::Internal)?;
            Ok(json!({"accepted": true}))
        }
        Some("activate") => {
            let plan = operation.plan.as_ref().ok_or(ErrorCode::NotFound)?;
            let enrollment = operation.enrollment.as_ref().ok_or(ErrorCode::NotFound)?;
            let trust = super::decode(super::text(&enrollment["hosted_trust_bytes"])?, 96 * 1024)?;
            let identity = pilot_proto::Identity {
                account_id: super::text(&plan["account_id"])?.to_owned(),
                pilot_id: super::text(&plan["managed_pilot_id"])?.to_owned(),
            };
            let claims = pilot::Hosted::activation_claims(
                &trust,
                &identity,
                super::text(&input["signed_set"])?,
                super::text(&input["authorization"])?,
            )
            .ok_or(ErrorCode::ApprovalInvalid)?;
            super::schema_in(operation.wire(), "activation-ack-claims", &claims)?;
            operation.activate(&claims, &input["session_epoch"], &input["session_nonce"])?;
            // Record activation before anything opens.
            save_operation(journal, &operation).map_err(|_| ErrorCode::Internal)?;
            drop(lock);
            install::wait(executor::open_admission(&operation)).map_err(|failure| {
                executor::log(&failure, &json!("activate"));
                ErrorCode::RuntimeUnavailable
            })?;
            Ok(operation.status())
        }
        Some("address") => address_request(lock, operation, input, journal),
        Some("receipt") => {
            let receipt = &input["receipt"];
            super::schema("hosted-cleanup-receipt", receipt)?;
            if operation.phase != Phase::Removed
                || receipt["operation_id"] != operation.operation_id
                || receipt["plan_sha256"] != json!(operation.plan_sha256)
                || receipt["remove_sha256"] != json!(operation.removal_sha256)
                || receipt["seq"] != operation.seq
            {
                return Err(ErrorCode::RuntimeConflict);
            }
            if operation.receipt_at_ms.is_none() {
                operation.receipt_at_ms = Some(now);
                operation.waited_ms = 0;
                operation.waited_at = BootTime::now().ok();
            }
            save_operation(journal, &operation).map_err(|_| ErrorCode::Internal)?;
            Ok(json!({"accepted": true}))
        }
        _ => Err(ErrorCode::InvalidParams),
    }
}

impl Operation {
    /// Remember one activation challenge, only if it names exactly this finished install.
    /// An activation has to rest on the one outside check that the Console confirmed.
    fn names_endpoint(&self, document: &Value) -> bool {
        self.managed.as_ref().is_none_or(|managed| {
            managed.proofs.confirmed.as_ref().is_some_and(|confirmed| {
                self.endpoint().is_some_and(|current| {
                    document["https_proof_sha256"] == confirmed.proof_sha256
                        && document["endpoint_revision"] == current.revision
                        && document["endpoint_sha256"] == current.sha256
                })
            })
        })
    }

    fn prove(&mut self, evidence: &Value, request: &Value, now: u64) -> Result<(), ErrorCode> {
        let plan = self.plan.as_ref().ok_or(ErrorCode::NotFound)?;
        let completion = self
            .completion
            .as_deref()
            .filter(|_| matches!(self.phase, Phase::LocalComplete | Phase::Ready))
            .ok_or(ErrorCode::Forbidden)?;
        let expires = evidence["expires_at_ms"].as_u64().unwrap_or(0);
        if ["account_id", "host_id", "managed_pilot_id", "operation_id"]
            .into_iter()
            .any(|field| evidence[field] != plan[field])
            || evidence["plan_sha256"] != json!(self.plan_sha256)
            || evidence["completion_bytes"] != executor::encode_completion(completion).0
            || !self.names_endpoint(evidence)
        {
            return Err(ErrorCode::ApprovalInvalid);
        }
        if expires <= now || expires > now + 35_000 {
            return Err(ErrorCode::ApprovalExpired);
        }
        self.challenge = Some(json!({
            "proof_request_id": request,
            "session_epoch": evidence["session_epoch"],
            "session_nonce": evidence["session_nonce"],
        }));
        Ok(())
    }

    /// Accept the signed answer to that one challenge on that one session.
    fn activate(&mut self, claims: &Value, epoch: &Value, nonce: &Value) -> Result<(), ErrorCode> {
        let plan = self.plan.as_ref().ok_or(ErrorCode::NotFound)?;
        let completion = self
            .completion
            .as_deref()
            .filter(|_| matches!(self.phase, Phase::LocalComplete | Phase::Ready))
            .ok_or(ErrorCode::Forbidden)?;
        let bound = json!({
            "proof_request_id": claims["proof_request_id"],
            "session_epoch": epoch,
            "session_nonce": nonce,
        });
        if ["account_id", "host_id", "managed_pilot_id", "operation_id"]
            .into_iter()
            .any(|field| claims[field] != plan[field])
            || claims["plan_sha256"] != json!(self.plan_sha256)
            || claims["completion_sha256"] != executor::encode_completion(completion).1
            || claims["session_epoch"] != *epoch
            || claims["session_nonce"] != *nonce
            || !self.names_endpoint(claims)
        {
            return Err(ErrorCode::ApprovalInvalid);
        }
        // The Console repeats an acknowledgment until it sees our answer.
        if self.activation.as_ref() == Some(&bound) {
            return Ok(());
        }
        if self.challenge.take().as_ref() != Some(&bound) {
            return Err(ErrorCode::ApprovalReplayed);
        }
        self.activation = Some(bound);
        if self.phase != Phase::Ready {
            self.phase = Phase::Ready;
            self.step = Step::Complete;
            self.seq += 1;
        }
        Ok(())
    }
}

/// What the owner should know about this server when they ask for its status.
pub(in crate::datacenter) fn notice() -> Option<&'static str> {
    let operation = current().ok()??;
    if operation.waits_for_receipt() {
        return Some(WAITS_FOR_CONSOLE);
    }
    match super::disk::ways() {
        Ok(super::disk::Ways::Several) => Some(SECOND_CONTROLLER),
        Ok(super::disk::Ways::Combined) => Some(COMBINED_DRIVE),
        Ok(super::disk::Ways::One) | Err(_) => operation.internet_hint(ufw_blocks),
    }
}

const SECOND_CONTROLLER: &str = "\
The sandbox drive is now connected through more than one controller. Sandboxes keep working. \
Make sure that no other server uses this drive, because that would destroy the data on it.";

const COMBINED_DRIVE: &str = "\
multipathd made its own device from the sandbox drive, because the drive was connected through more \
than one controller. Sandboxes can't start on that device. Their data is still there. \
Add the drive to the blacklist in /etc/multipath.conf, then restart this server. \
Make sure that no other server uses this drive, because that would destroy the data on it.";

const WAITS_FOR_CONSOLE: &str = "\
Waiting to tell the Paperplanes Console that this server was removed. Until then the server stays \
connected, for up to 24 hours that it is on.
To end this now, run: sudo pilot disconnect --remove";

/// Remove an install from the server itself when the Console cannot approve it.
pub(in crate::datacenter) async fn remove_locally(
    plan_sha256: &str,
    disk_lost: bool,
) -> Result<(), Error> {
    let saved = current()?
        .filter(|operation| operation.plan_sha256.as_deref() == Some(plan_sha256))
        .ok_or(Error::Message(
            "No accepted install on this server has that plan digest.",
        ))?;
    if disk_lost {
        if !executor::disk_is_lost(&saved).await? {
            return Err(Error::Message(
                "The sandbox disk works. Run this command again without --disk-lost.",
            ));
        }
        if let Ok(count @ 1..) = executor::active_sandboxes().await {
            println!("{count} sandboxes were on the lost disk. Their records are removed too.");
        }
        update(|operation| operation.disk_lost = true)?;
    }
    if !matches!(saved.phase, Phase::Removing | Phase::Removed) {
        let mut refused = Ok(());
        update(|operation| refused = operation.remove(None))?;
        if refused.is_err() {
            return Err(Error::Message(
                "A setup step is still running. Stop it in the Console, or wait and try again.",
            ));
        }
        executor::close_admission();
    } else if saved.phase == Phase::Removing {
        // Show the result of a new attempt, not the reason the last one waited.
        update(|operation| operation.error_code = None)?;
    }
    let mut shown = None;
    loop {
        let operation = current()?.ok_or_else(invalid)?;
        let state = (operation.step, operation.error_code.clone());
        if shown.as_ref() != Some(&state) {
            println!(
                "{} {}",
                json!(state.0).as_str().unwrap_or_default(),
                state.1.as_deref().unwrap_or_default()
            );
            if operation.step == Step::Drain
                && operation.error_code.as_deref() == Some("cleanup_unconfirmed")
            {
                println!(
                    "A virtual machine or sandbox files are left. The next try normally clears them. \
                     If this message stays, restart the server. Removal then continues by itself."
                );
            }
            // The runtime may not start with such a folder. Then nobody can delete its sandbox.
            if operation.step == Step::Drain && operation.error_code.is_some() {
                for folder in executor::damaged_sandboxes() {
                    println!(
                        "This sandbox folder is damaged: {}\n\
                         Restart the server, then move the folder to another disk or delete it. \
                         After that you can delete its sandbox.",
                        folder.display()
                    );
                }
            }
            if matches!(operation.step, Step::Drain | Step::ClearDisk)
                && !disk_lost
                && (operation.error_code.as_deref() == Some("disk_mount_failed")
                    || executor::disk_is_missing(&operation))
            {
                println!(
                    "The sandbox disk cannot be opened. Connect it again and removal continues by \
                     itself. If the disk is gone for good, stop this command and run it again with \
                     --disk-lost."
                );
            }
            shown = Some(state);
        }
        if operation.phase == Phase::Removed {
            if !operation.kept.is_empty() {
                println!("Kept because they were changed or hold other files:");
                for item in &operation.kept {
                    println!("  {item}");
                }
                println!("Move or delete them before you install again or disconnect this server.");
            }
            if operation.waits_for_receipt() {
                println!("{WAITS_FOR_CONSOLE}");
            }
            break;
        }
        if operation.error_code.as_deref() == Some("workloads_active") {
            return Err(Error::Message(
                "Delete the remaining sandboxes, then run this command again.",
            ));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    println!(
        "Removed. Packages, your certificate files and {} were kept.",
        if disk_lost {
            "everything on the lost disk"
        } else {
            "the empty filesystem"
        }
    );
    Ok(())
}

fn assessment_spki() -> Result<Vec<u8>, ErrorCode> {
    use rcgen::PublicKeyData;

    let pem = crate::assessment::read(install::config_path("client.key"), 8192)
        .map_err(|_| ErrorCode::Internal)?;
    let key = rcgen::KeyPair::from_pem(&pem).map_err(|_| ErrorCode::Internal)?;
    Ok(key.subject_public_key_info())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn operation(phase: Phase) -> Operation {
        Operation {
            phase,
            operation_id: "fixture".into(),
            seq: 1,
            step: Step::StageArtifacts,
            plan_sha256: (phase != Phase::Prepared).then(|| "plan".into()),
            ..Operation::default()
        }
    }

    #[test]
    fn a_firewall_that_blocks_sandboxes_is_explained_and_nothing_else_is() {
        let on = "# comment\nENABLED=yes\nLOGLEVEL=low\n";
        let drop = "IPV6=yes\nDEFAULT_FORWARD_POLICY=\"DROP\"\n";
        let rule = |tuple: &str| format!("*filter\n\n### tuple ### {tuple}\n-A x -j ACCEPT\n");
        let any = "any any 0.0.0.0/0 any 0.0.0.0/0";
        assert!(ufw_drops_sandboxes(on, drop, ""));
        assert!(ufw_drops_sandboxes(
            on,
            "",
            &rule("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in")
        ));
        assert!(ufw_drops_sandboxes(
            on,
            drop,
            &rule(&format!("route:allow {any} in_docker0"))
        ));
        assert!(ufw_drops_sandboxes(
            on,
            drop,
            &rule(&format!("route:deny {any} in_ppv+"))
        ));
        assert!(!ufw_drops_sandboxes(
            on,
            drop,
            &rule(&format!("route:allow {any} in_ppv+"))
        ));
        assert!(!ufw_drops_sandboxes(
            on,
            drop,
            &rule(&format!(
                "route:allow_log {any} in_ppv+!out_eth0 comment=61"
            ))
        ));
        assert!(!ufw_drops_sandboxes(
            on,
            "DEFAULT_FORWARD_POLICY=\"ACCEPT\"",
            ""
        ));
        assert!(!ufw_drops_sandboxes("ENABLED=no\n", drop, ""));
        assert!(!ufw_drops_sandboxes("", "", ""));

        let mut operation = Operation {
            phase: Phase::Ready,
            ..Operation::default()
        };
        operation.set_internet(true, None);
        assert_eq!(operation.internet_hint(|| false), None);
        assert_eq!(operation.internet_hint(|| true), Some(UFW_BLOCKS));
        operation.observe_internet(false, Some("route_scope_changed"));
        assert_eq!(operation.internet_hint(|| true), Some(ROUTES_CHANGED));
        operation.set_internet(false, Some("owner_selected_off"));
        assert_eq!(operation.internet_hint(|| true), None);
    }

    #[test]
    fn records_with_the_owners_certificate_keep_their_bytes() {
        let mut state = finished();
        let saved = serde_json::to_string(&state).unwrap();
        assert!(!saved.contains("\"managed\":"));
        assert_eq!(state.wire(), Wire::V1);
        let read: Operation = serde_json::from_str(&saved).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), saved);
        state.managed = Some(Managed::default());
        let saved = serde_json::to_string(&state).unwrap();
        let read: Operation = serde_json::from_str(&saved).unwrap();
        assert_eq!(read.wire(), Wire::V2);
    }

    #[test]
    fn cancel_cannot_win_after_acceptance() {
        let mut prepared = operation(Phase::Prepared);
        assert!(prepared.cancel());
        assert_eq!(prepared.phase, Phase::Cancelled);
        assert!(!prepared.cancel());
        assert_eq!(prepared.seq, 2);
        assert!(!operation(Phase::Accepted).cancel());
        // A preparation that failed before it was saved starts at zero.
        let mut unsaved = Operation::default();
        assert!(unsaved.cancel());
        assert_eq!(unsaved.seq, 1);
    }

    #[test]
    fn cancelling_an_unknown_operation_never_replaces_a_removal_record() {
        assert!(cancel_unsaved("new", None).unwrap().1);
        assert!(
            cancel_unsaved("new", Some(&operation(Phase::Cancelled)))
                .unwrap()
                .1
        );
        let (answer, save) = cancel_unsaved("new", Some(&operation(Phase::Removed))).unwrap();
        assert!(!save);
        assert_eq!((answer.phase, answer.seq), (Phase::Cancelled, 1));
        assert!(cancel_unsaved("new", Some(&operation(Phase::Ready))).is_none());
        assert!(cancel_unsaved("fixture", Some(&operation(Phase::Removed))).is_none());
    }

    #[test]
    fn removal_steps_are_saved_exactly_but_shown_under_shared_names() {
        let mut state = operation(Phase::Removing);
        for (step, saved, shown) in [
            (Step::ClearDisk, "clear_disk", "remove_runtime"),
            (Step::ClearFiles, "clear_files", "hand_back_disk"),
        ] {
            state.step = step;
            assert_eq!(json!(state)["step"], saved);
            assert_eq!(state.status()["step"], shown);
        }
        state.keep(vec!["/b".into(), "/a".into()]);
        state.keep(vec!["/a".into()]);
        assert_eq!(state.kept, ["/a", "/b"]);
    }

    #[test]
    fn stop_and_resume_require_the_same_plan() {
        let mut state = operation(Phase::Staging);
        assert_eq!(state.stop(&json!("other")), Err(ErrorCode::ApprovalInvalid));
        assert_eq!(state.stop(&json!("plan")), Ok(true));
        assert_eq!(state.stop(&json!("plan")), Ok(false));
        assert_eq!(state.resume(&json!("plan")), Err(ErrorCode::Forbidden));
        state.phase = Phase::Stopped;
        assert_eq!(state.resume(&json!("plan")), Ok(true));
        assert_eq!(state.resume(&json!("plan")), Ok(false));
        assert_eq!(state.seq, 3);
    }

    fn finished() -> Operation {
        let mut state = operation(Phase::LocalComplete);
        state.plan = Some(json!({"account_id": "a", "host_id": "h",
            "managed_pilot_id": "m", "operation_id": "fixture", "packages": []}));
        state.completion = Some("done".into());
        state
    }

    fn evidence(state: &Operation) -> Value {
        json!({"account_id": "a", "host_id": "h", "managed_pilot_id": "m",
            "operation_id": "fixture", "plan_sha256": "plan", "session_epoch": 4,
            "session_nonce": "n", "expires_at_ms": 20_000,
            "completion_bytes": state.status()["completion_bytes"]})
    }

    fn claims(state: &Operation) -> Value {
        json!({"account_id": "a", "host_id": "h", "managed_pilot_id": "m",
            "operation_id": "fixture", "plan_sha256": "plan", "session_epoch": 4,
            "session_nonce": "n", "proof_request_id": "r",
            "completion_sha256": state.status()["completion_sha256"]})
    }

    #[test]
    fn activation_names_the_one_confirmed_outside_check() {
        let digest = "d".repeat(64);
        let mut state = finished();
        let mut managed = serde_json::to_value(Managed::default()).unwrap();
        let issued = |proof: &str| json!({"proof_sha256": proof, "spki": "k", "request_id": "q", "at_ms": 1});
        managed["proofs"]["issued"] = json!([issued("another"), issued(&digest)]);
        state.managed = Some(serde_json::from_value(managed.clone()).unwrap());
        let endpoint = |mut document: Value, proof: &str| {
            document["endpoint_revision"] = json!(1);
            document["endpoint_sha256"] = json!("plan");
            document["https_proof_sha256"] = json!(proof);
            document
        };
        // A proof this server signed is not enough. The Console has to have confirmed it.
        let good = endpoint(evidence(&state), &digest);
        assert_eq!(
            state.prove(&good, &json!("r"), 1),
            Err(ErrorCode::ApprovalInvalid)
        );
        managed["proofs"]["confirmed"] = issued(&digest);
        state.managed = Some(serde_json::from_value(managed).unwrap());
        for bad in [evidence(&state), endpoint(evidence(&state), "another")] {
            assert_eq!(
                state.prove(&bad, &json!("r"), 1),
                Err(ErrorCode::ApprovalInvalid)
            );
        }
        state.prove(&good, &json!("r"), 1).unwrap();
        let (epoch, nonce) = (json!(4), json!("n"));
        let bad = endpoint(claims(&state), "another");
        assert_eq!(
            state.activate(&bad, &epoch, &nonce),
            Err(ErrorCode::ApprovalInvalid)
        );
        let good = endpoint(claims(&state), &digest);
        state.activate(&good, &epoch, &nonce).unwrap();
        assert_eq!(state.status()["https_proof_sha256"], json!(digest));
    }

    #[test]
    fn a_waiting_step_goes_on_by_itself_and_a_changed_clock_cannot_hold_it() {
        let mut state = finished();
        state.managed = Some(Managed::default());
        state.phase = Phase::Staging;
        state.step = Step::PublishingDns;
        state.wait_until(Some(10_000));
        assert!(state.waits(9_999) && !state.waits(10_000));
        state.wait_until(Some(certificate::LONGEST_WAIT_MS + 2));
        assert!(!state.waits(1));
        assert_eq!(
            state.status()["retry_at_ms"],
            certificate::LONGEST_WAIT_MS + 2
        );
        assert!(state.stop(&json!("plan")).unwrap());
        state.phase = Phase::Stopped;
        assert!(state.resume(&json!("plan")).unwrap());
        assert!(state.phase == Phase::Staging && state.status().get("retry_at_ms").is_none());
    }

    #[test]
    fn activation_needs_the_exact_challenge_on_the_same_session() {
        let mut state = finished();
        let ack = claims(&state);
        let (epoch, nonce) = (json!(4), json!("n"));
        assert_eq!(
            state.activate(&ack, &epoch, &nonce),
            Err(ErrorCode::ApprovalReplayed)
        );
        state.prove(&evidence(&state), &json!("r"), 1).unwrap();
        for (field, value) in [
            ("completion_sha256", json!("other")),
            ("host_id", json!("other")),
            ("session_epoch", json!(5)),
            ("session_nonce", json!("other")),
            ("plan_sha256", json!("other")),
        ] {
            let mut wrong = ack.clone();
            wrong[field] = value;
            assert_eq!(
                state.activate(&wrong, &epoch, &nonce),
                Err(ErrorCode::ApprovalInvalid),
                "{field}"
            );
        }
        assert_eq!(state.phase, Phase::LocalComplete);
        state.activate(&ack, &epoch, &nonce).unwrap();
        assert_eq!((state.phase, state.seq), (Phase::Ready, 2));
        // The Console may repeat the acknowledgment it already sent.
        state.activate(&ack, &epoch, &nonce).unwrap();
        assert_eq!(state.seq, 2);
        // It cannot be used on a later session.
        let mut later = ack.clone();
        later["session_epoch"] = json!(5);
        assert_eq!(
            state.activate(&later, &json!(5), &nonce),
            Err(ErrorCode::ApprovalReplayed)
        );
    }

    #[test]
    fn activation_proof_refuses_unfinished_or_stale_evidence() {
        let mut state = finished();
        let good = evidence(&state);
        assert_eq!(
            state.prove(&good, &json!("r"), 20_000),
            Err(ErrorCode::ApprovalExpired)
        );
        let mut wrong = good.clone();
        wrong["completion_bytes"] = json!("b3RoZXI");
        assert_eq!(
            state.prove(&wrong, &json!("r"), 1),
            Err(ErrorCode::ApprovalInvalid)
        );
        state.phase = Phase::Verifying;
        assert_eq!(
            state.prove(&good, &json!("r"), 1),
            Err(ErrorCode::Forbidden)
        );
        assert!(state.challenge.is_none());
    }

    #[test]
    fn removal_waits_for_a_running_step_and_drops_the_stop_request() {
        let mut state = operation(Phase::Installing);
        assert_eq!(state.remove(Some("digest".into())), Err(ErrorCode::Busy));
        assert_eq!(state.phase, Phase::Installing);
        state.phase = Phase::Retryable;
        state.error_code = Some("canary_failed".into());
        state.remove(Some("digest".into())).unwrap();
        assert_eq!((state.phase, state.step), (Phase::Removing, Step::Drain));
        assert_eq!(state.status()["remove_sha256"], "digest");
        assert!(state.status().get("error_code").is_none());
    }

    #[test]
    fn every_status_matches_the_shared_schema() {
        let mut state = finished();
        state.operation_id = "19c962ff-1780-43ce-a8ee-dc591a1386fb".into();
        state.plan_sha256 = Some("a".repeat(64));
        state.footprint_sha256 = Some("b".repeat(64));
        state.set_internet(false, Some("guard_unverified"));
        state.active_sandboxes = Some(3);
        state.error_code = Some("workloads_active".into());
        super::super::schema("status-result", &state.status()).unwrap();
        let mut prepared = operation(Phase::Prepared);
        prepared.operation_id = state.operation_id.clone();
        super::super::schema("status-result", &prepared.status()).unwrap();
    }

    #[test]
    fn a_healthy_disk_can_continue_after_an_interrupted_format() {
        let mut state = operation(Phase::Stopped);
        state.step = Step::FormatDisk;
        state.format_handoff_recorded = true;
        // With the handoff saved, this step only checks the disk.
        assert_eq!(state.resume(&json!("plan")), Ok(true));
        assert!(state.format_handoff_recorded);
        state.phase = Phase::OperatorRecovery;
        assert_eq!(state.resume(&json!("plan")), Err(ErrorCode::Forbidden));
    }
}
