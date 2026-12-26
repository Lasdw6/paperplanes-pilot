//! Controller transport for the separately owned fleet approval gate.
use pilot_guard::FleetAssertion;
use pilot_proto::Identity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use uuid::Uuid;

const STATE: &str = "/var/lib/paperplanes-fleet-ops";
const ENABLED: &str = "/etc/pilot/fleet-enabled";
const DOCUMENT_LIMIT: usize = 120 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(rename = "type")]
    message_type: String,
    account_id: String,
    pilot_id: String,
    operation_id: Uuid,
    revision_sha256: String,
    command: Command,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Prepare {
        action: Action,
        revision: u32,
        revision_json: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        recovery: bool,
    },
    Execute {
        manifest: String,
        assertion: FleetAssertion,
    },
    CancelRemoval {
        manifest_sha256: String,
    },
    Reconcile {
        check_id: Uuid,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        durable_result: bool,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Apply,
    Teardown,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Preparing,
    Prepared,
    WaitingForConfirmation,
    Applying,
    Verifying,
    Destroying,
    Quarantined,
    Verified,
    Empty,
    RecoveryRequired,
    ExecutionNotStarted,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    operation_id: Uuid,
    revision_sha256: String,
    sequence: u32,
    phase: Phase,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    check_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reconcile_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<RecoveryReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nodes: Option<Vec<NodeProgress>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NodeProgress {
    node_id: String,
    sequence: u32,
    phase: NodePhase,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum NodePhase {
    Launching,
    Enrolling,
    Replacing,
    Failed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OnboardingTiming {
    operation_id: Uuid,
    revision_sha256: String,
    generation: u32,
    sequence: u32,
    timings: std::collections::BTreeMap<String, u64>,
}

fn progress_frame(
    kind: &str,
    progress: Progress,
    preparation: Option<&Progress>,
    timing: Option<&OnboardingTiming>,
) -> Value {
    let preparation = preparation.filter(|preparation| {
        matches!(preparation.phase, Phase::Preparing)
            && preparation.operation_id == progress.operation_id
            && preparation.revision_sha256 == progress.revision_sha256
            && preparation.sequence <= progress.sequence
    });
    let timing = timing.filter(|timing| {
        timing.operation_id == progress.operation_id
            && timing.revision_sha256 == progress.revision_sha256
            && timing.sequence == progress.sequence
            && timing.generation > 0
            && timing.generation <= progress.sequence
            && preparation.is_none_or(|preparation| timing.generation == preparation.sequence)
    });
    let mut frame = json!({ "type": kind, "progress": progress });
    if let Some(preparation) = preparation {
        frame["progress"]["preparation_sequence"] = json!(preparation.sequence);
    }
    if let Some(timing) = timing {
        frame["progress"]["timing_generation"] = json!(timing.generation);
        frame["progress"]["timings"] = json!(timing.timings);
    }
    frame
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryReason {
    VerifyEmptyInconclusive,
    HostRevocationUnconfirmed,
    SandboxInternetCheckFailed,
    SandboxInternetOffNotPersisted,
    SandboxInternetOffNotSaved,
    SandboxInternetClosed,
    NodeUnreachableBeforeDestroy,
    NodeRemovalCancelled,
    NodeDestroyStarted,
    FleetApplyCompletionPending,
    HostOperationsSetupFailed,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ResultAck {
    #[serde(rename = "type")]
    message_type: String,
    account_id: String,
    pilot_id: String,
    operation_id: Uuid,
    revision_sha256: String,
    sequence: u32,
    check_id: Uuid,
}

fn sha256(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn enabled() -> bool {
    cfg!(target_os = "linux")
        && Path::new(ENABLED).is_file()
        && Path::new(STATE).join("inbox").is_dir()
}

pub fn durable_results_enabled() -> bool {
    Path::new(STATE).join("reconcile-results").is_dir()
}

pub fn enqueue(text: &str, identity: &Identity) -> bool {
    enabled() && enqueue_in(&Path::new(STATE).join("inbox"), text, identity).unwrap_or(false)
}

fn enqueue_in(inbox: &Path, text: &str, identity: &Identity) -> std::io::Result<bool> {
    let Ok(request) = serde_json::from_str::<Request>(text) else {
        let Ok(ack) = serde_json::from_str::<ResultAck>(text) else {
            return Ok(false);
        };
        if ack.message_type != "fleet.operation.reconcile.ack"
            || ack.account_id != identity.account_id
            || ack.pilot_id != identity.pilot_id
            || !digest(&ack.revision_sha256)
            || ack.sequence == 0
        {
            return Ok(false);
        }
        let path = inbox.join(format!("ack-{}.json", ack.check_id));
        return persist(inbox, &path, &serde_json::to_vec(&ack)?);
    };
    if request.message_type != "fleet.operation.request"
        || request.account_id != identity.account_id
        || request.pilot_id != identity.pilot_id
        || !digest(&request.revision_sha256)
    {
        return Ok(false);
    }
    let kind = match &request.command {
        Command::Prepare {
            revision,
            revision_json,
            ..
        } if *revision > 0
            && revision_json.len() <= DOCUMENT_LIMIT
            && sha256(revision_json) == request.revision_sha256 =>
        {
            "prepare".to_owned()
        }
        Command::Execute {
            manifest,
            assertion,
        } if manifest.len() <= DOCUMENT_LIMIT
            && assertion.credential_id.len() <= 1400
            && assertion.authenticator_data.len() <= 1400
            && assertion.client_data_json.len() <= 5462
            && assertion.signature.len() <= 172 =>
        {
            "execute".to_owned()
        }
        Command::CancelRemoval { manifest_sha256 } if digest(manifest_sha256) => {
            "cancel_removal".to_owned()
        }
        Command::Reconcile { check_id, .. } => format!("reconcile-{check_id}"),
        _ => return Ok(false),
    };
    let path = inbox.join(format!("{}.{kind}.json", request.operation_id));
    persist(inbox, &path, &serde_json::to_vec(&request)?)
}

fn persist(inbox: &Path, path: &Path, contents: &[u8]) -> std::io::Result<bool> {
    let mut file = tempfile::NamedTempFile::new_in(inbox)?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(path) {
        Ok(_) => {
            #[cfg(unix)]
            fs::File::open(inbox)?.sync_all()?;
            Ok(true)
        }
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut existing = Vec::new();
            fs::File::open(path)?
                .take(contents.len() as u64 + 1)
                .read_to_end(&mut existing)?;
            Ok(existing == contents)
        }
        Err(error) => Err(error.error),
    }
}

pub async fn diagnostics(
    op: pilot_proto::Op,
    params: &pilot_proto::Params,
    deadline_ms: u64,
) -> Result<Value, pilot_proto::ErrorCode> {
    use pilot_proto::ErrorCode;
    #[cfg(unix)]
    {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let timeout = Duration::from_millis(
            deadline_ms
                .saturating_sub(pilot_proto::unix_ms())
                .min(30_000),
        );
        tokio::time::timeout(timeout, async {
            let mut socket = UnixStream::connect(Path::new(STATE).join("diagnostics.sock"))
                .await
                .map_err(|_| ErrorCode::RuntimeUnavailable)?;
            let mut request = serde_json::to_vec(&json!({"op": op, "params": params}))
                .map_err(|_| ErrorCode::Internal)?;
            request.push(b'\n');
            socket
                .write_all(&request)
                .await
                .map_err(|_| ErrorCode::RuntimeUnavailable)?;
            let mut result = Vec::new();
            socket
                .take(32 * 1024)
                .read_to_end(&mut result)
                .await
                .map_err(|_| ErrorCode::RuntimeUnavailable)?;
            serde_json::from_slice::<Value>(&result)
                .ok()
                .filter(Value::is_object)
                .ok_or(ErrorCode::ResultUnavailable)
        })
        .await
        .map_err(|_| ErrorCode::DeadlineExceeded)?
    }
    #[cfg(not(unix))]
    {
        let _ = (op, params, deadline_ms);
        Err(ErrorCode::RuntimeUnavailable)
    }
}

fn read_progress(path: &Path) -> Option<Progress> {
    let mut contents = Vec::new();
    fs::File::open(path)
        .ok()?
        .take((DOCUMENT_LIMIT * 2) as u64)
        .read_to_end(&mut contents)
        .ok()?;
    let progress: Progress = serde_json::from_slice(&contents).ok()?;
    let valid_reconcile = match (
        &progress.reconcile_id,
        &progress.manifest_sha256,
        &progress.nodes,
    ) {
        (None, None, None) => !matches!(progress.phase, Phase::ExecutionNotStarted),
        (Some(_), Some(hash), None) => {
            matches!(
                progress.phase,
                Phase::Verifying | Phase::ExecutionNotStarted
            ) && digest(hash)
        }
        (None, Some(hash), Some(nodes)) => {
            let mut seen = std::collections::HashSet::new();
            matches!(
                progress.phase,
                Phase::Applying | Phase::Verifying | Phase::RecoveryRequired
            ) && digest(hash)
                && progress.check_id.is_none()
                && progress.reason.is_none()
                && (1..=99).contains(&nodes.len())
                && nodes.iter().all(|node| {
                    let valid_id =
                        matches!(node.node_id.as_bytes(), [b'n', b'0'..=b'9', b'0'..=b'9']);
                    node.sequence > 0
                        && node.sequence <= i32::MAX as u32
                        && valid_id
                        && node.node_id != "n00"
                        && seen.insert(&node.node_id)
                })
        }
        _ => false,
    };
    let valid_reason = match progress.reason {
        None => true,
        Some(RecoveryReason::NodeDestroyStarted) => {
            matches!(progress.phase, Phase::Destroying) && progress.check_id.is_none()
        }
        Some(RecoveryReason::FleetApplyCompletionPending) => {
            matches!(progress.phase, Phase::Verified) && progress.check_id.is_none()
        }
        Some(ref reason) => {
            matches!(progress.phase, Phase::RecoveryRequired)
                && (progress.check_id.is_none()
                    || matches!(reason, RecoveryReason::SandboxInternetCheckFailed))
        }
    };
    if progress.sequence == 0
        || !valid_reconcile
        || !digest(&progress.revision_sha256)
        || !valid_reason
        || match &progress.manifest {
            Some(manifest) => {
                !matches!(progress.phase, Phase::Prepared) || manifest.len() > DOCUMENT_LIMIT
            }
            None => matches!(progress.phase, Phase::Prepared),
        }
    {
        return None;
    }
    Some(progress)
}

pub fn progress(durable_results: bool) -> Vec<Value> {
    if !enabled() {
        return Vec::new();
    }
    progress_in(Path::new(STATE), durable_results)
}

pub(crate) fn operation_state() -> Option<(Uuid, bool)> {
    read_progress(&Path::new(STATE).join("progress.json")).map(|progress| {
        let active = matches!(
            progress.phase,
            Phase::Preparing
                | Phase::Prepared
                | Phase::WaitingForConfirmation
                | Phase::Applying
                | Phase::Verifying
                | Phase::Destroying
        );
        (progress.operation_id, active)
    })
}

fn matches_empty_snapshot(snapshot: &Progress, result: &Progress) -> bool {
    matches!(snapshot.phase, Phase::Empty)
        && snapshot.check_id == result.check_id
        && snapshot.operation_id == result.operation_id
        && snapshot.revision_sha256 == result.revision_sha256
        && snapshot.sequence == result.sequence
}

fn progress_in(state: &Path, durable_results: bool) -> Vec<Value> {
    let current = read_progress(&state.join("progress.json"));
    let preparation = read_progress(&state.join("preparing.json"));
    let timing: Option<OnboardingTiming> = fs::File::open(state.join("onboarding-timing.json"))
        .ok()
        .and_then(|file| serde_json::from_reader(file.take(4096)).ok());
    let mut results = Vec::new();
    if durable_results && let Ok(entries) = fs::read_dir(state.join("reconcile-results")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(result) = read_progress(&path)
                && let Some(check) = result.check_id
                && path
                    .file_name()
                    .is_some_and(|name| name == format!("{check}.json").as_str())
                && (!matches!(result.phase, Phase::Empty)
                    || current
                        .as_ref()
                        .is_some_and(|snapshot| matches_empty_snapshot(snapshot, &result))
                    || read_progress(&path.with_extension("snapshot"))
                        .is_some_and(|snapshot| matches_empty_snapshot(&snapshot, &result)))
            {
                results.push(result);
            }
        }
        results.sort_by_key(|result| (result.sequence, result.check_id));
    }
    let mut frames = Vec::new();
    if let Some(prior) = read_progress(&state.join("applying.json"))
        && matches!(prior.phase, Phase::Applying)
        && results.iter().chain(current.iter()).any(|progress| {
            matches!(
                progress.phase,
                Phase::Verifying | Phase::Verified | Phase::RecoveryRequired | Phase::Quarantined
            ) && prior.operation_id == progress.operation_id
                && prior.revision_sha256 == progress.revision_sha256
                && prior.sequence < progress.sequence
        })
    {
        frames.push(json!({"type": "fleet.operation.progress", "progress": prior}));
    }
    if let Some(prior) = read_progress(&state.join("destroying.json"))
        && matches!(prior.phase, Phase::Destroying)
        && results.iter().chain(current.iter()).any(|progress| {
            matches!(progress.phase, Phase::RecoveryRequired | Phase::Empty)
                && prior.operation_id == progress.operation_id
                && prior.revision_sha256 == progress.revision_sha256
                && prior.sequence < progress.sequence
        })
    {
        frames.push(json!({"type": "fleet.operation.progress", "progress": prior}));
    }
    if let Some(prior) = read_progress(&state.join("verifying.json"))
        && matches!(prior.phase, Phase::Verifying)
        && let Some(check) = prior.reconcile_id
        && results.iter().any(|result| {
            result.check_id == Some(check)
                && result.operation_id == prior.operation_id
                && result.revision_sha256 == prior.revision_sha256
                && result.sequence > prior.sequence
        })
    {
        frames.push(json!({"type": "fleet.operation.progress", "progress": prior}));
    }
    let snapshot_pending = current.as_ref().is_some_and(|snapshot| {
        results.iter().any(|result| {
            result.operation_id == snapshot.operation_id
                && result.revision_sha256 == snapshot.revision_sha256
        })
    });
    // Leave room for the heartbeat and other messages in the gateway ingress window.
    for result in results.into_iter().take(8) {
        frames.push(progress_frame(
            "fleet.operation.reconcile.result",
            result,
            preparation.as_ref(),
            timing.as_ref(),
        ));
    }
    if !snapshot_pending
        && let Some(current) = current
        && current.check_id.is_none()
        && current.nodes.is_none()
    {
        let node_progress = read_progress(&state.join("node-progress.json")).filter(|nodes| {
            nodes.nodes.is_some()
                && nodes.operation_id == current.operation_id
                && nodes.revision_sha256 == current.revision_sha256
        });
        frames.push(progress_frame(
            "fleet.operation.progress",
            current,
            preparation.as_ref(),
            timing.as_ref(),
        ));
        if let Some(nodes) = node_progress {
            frames.push(json!({"type": "fleet.operation.progress", "progress": nodes}));
        }
    }
    let mut off_frames = Vec::new();
    if let Ok(files) = fs::read_dir(state.join("internet-off-progress")) {
        for entry in files.flatten().take(100) {
            if let Some(off) = read_progress(&entry.path())
                && off.check_id.is_none()
                && off.nodes.is_none()
            {
                off_frames.push(off);
            }
        }
    }
    if let Some(off) = read_progress(&state.join("internet-off-progress.json"))
        && off.check_id.is_none()
        && off.nodes.is_none()
        && !off_frames
            .iter()
            .any(|current| current.operation_id == off.operation_id)
    {
        off_frames.push(off);
    }
    frames.extend(
        off_frames
            .into_iter()
            .map(|off| json!({"type": "fleet.operation.progress", "progress": off})),
    );
    frames
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_replays_result_until_the_gate_consumes_a_durable_ack() {
        let state = tempfile::tempdir().unwrap();
        let results = state.path().join("reconcile-results");
        let inbox = state.path().join("inbox");
        fs::create_dir(&results).unwrap();
        fs::create_dir(&inbox).unwrap();
        let check = Uuid::new_v4();
        let operation = Uuid::new_v4();
        let sha = "a".repeat(64);
        let result = json!({ "operation_id": operation, "check_id": check, "revision_sha256": sha,
            "phase": "verified", "sequence": 4 });
        let saved = results.join(format!("{check}.json"));
        fs::write(&saved, result.to_string()).unwrap();
        let newer = json!({ "operation_id": operation, "revision_sha256": sha,
            "phase": "recovery_required", "sequence": 5 });
        fs::write(state.path().join("progress.json"), newer.to_string()).unwrap();
        let progress = || progress_in(state.path(), true);
        let frame = json!({ "type": "fleet.operation.reconcile.result", "progress": result });
        assert_eq!(progress(), vec![frame.clone()]);
        assert_eq!(progress(), vec![frame.clone()]); // Reconnect before the acknowledgment arrives.
        let identity = Identity {
            account_id: "alice".to_owned(),
            pilot_id: Uuid::new_v4().to_string(),
        };
        let ack = json!({ "type": "fleet.operation.reconcile.ack", "account_id": identity.account_id,
            "pilot_id": identity.pilot_id, "operation_id": operation, "check_id": check, "revision_sha256": sha,
            "sequence": 4 });
        assert!(enqueue_in(&inbox, &ack.to_string(), &identity).unwrap());
        assert!(enqueue_in(&inbox, &ack.to_string(), &identity).unwrap());
        let queued = fs::read(inbox.join(format!("ack-{check}.json"))).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&queued).unwrap(), ack);
        assert_eq!(progress(), vec![frame]); // Restart between the durable ACK and gate consumption.
        fs::remove_file(&saved).unwrap();
        assert_eq!(
            progress(),
            vec![json!({"type": "fleet.operation.progress", "progress": newer})]
        );
    }

    #[test]
    fn console_fleet_commands_round_trip_through_the_inbox() {
        let fixture = include_str!("../../../contracts/fleet-operation-requests.ndjson");
        let cases = fixture.lines().collect::<Vec<_>>();
        assert_eq!(cases.len(), 7);
        for (index, wire) in cases.into_iter().enumerate() {
            let inbox = tempfile::tempdir().unwrap();
            let expected: Value = serde_json::from_str(wire).unwrap();
            let identity = Identity {
                account_id: expected["account_id"].as_str().unwrap().into(),
                pilot_id: expected["pilot_id"].as_str().unwrap().into(),
            };
            assert!(enqueue_in(inbox.path(), wire, &identity).unwrap(), "{wire}");
            let entry = fs::read_dir(inbox.path()).unwrap().next().unwrap().unwrap();
            let stored: Value = serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap();
            assert_eq!(stored, expected);
            if index == 0 {
                assert!(stored["command"].get("recovery").is_none());
                let mut explicit = expected.clone();
                explicit["command"]["recovery"] = json!(false);
                assert!(enqueue_in(inbox.path(), &explicit.to_string(), &identity).unwrap());
            }
        }
    }

    #[test]
    fn includes_onboarding_timing_only_for_the_matching_operation() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path();
        let frame: Value = serde_json::from_str(
            include_str!("../../../contracts/onboarding-apply-progress.ndjson")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let progress = &frame["progress"];
        fs::write(path.join("progress.json"), progress.to_string()).unwrap();
        let mut timing = json!({
            "operation_id": progress["operation_id"],
            "revision_sha256": progress["revision_sha256"],
            "generation": 1,
            "sequence": progress["sequence"],
            "timings": { "applying": 1_000, "apply_finished": 2_000 }
        });
        fs::write(path.join("onboarding-timing.json"), timing.to_string()).unwrap();

        let frames = progress_in(path, true);
        assert_eq!(frames[0]["progress"]["timings"], timing["timings"]);
        assert_eq!(frames[0]["progress"]["timing_generation"], 1);
        assert_eq!(
            read_progress(&path.join("progress.json")).unwrap().sequence,
            4
        );

        timing["generation"] = json!(5);
        fs::write(path.join("onboarding-timing.json"), timing.to_string()).unwrap();
        assert_eq!(progress_in(path, true), vec![frame.clone()]);

        timing["generation"] = json!(1);
        timing["sequence"] = json!(3);
        fs::write(path.join("onboarding-timing.json"), timing.to_string()).unwrap();
        assert_eq!(progress_in(path, true), vec![frame.clone()]);

        timing["sequence"] = progress["sequence"].clone();
        timing["operation_id"] = json!(Uuid::nil());
        fs::write(path.join("onboarding-timing.json"), timing.to_string()).unwrap();
        assert_eq!(progress_in(path, true), vec![frame]);
    }

    #[test]
    fn reports_the_preparation_checkpoint_without_publishing_staged_timing() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path();
        let preparation = json!({
            "operation_id": Uuid::nil(),
            "revision_sha256": "a".repeat(64),
            "sequence": 8,
            "phase": "preparing",
        });
        let mut failed = preparation.clone();
        failed["sequence"] = json!(9);
        failed["phase"] = json!("recovery_required");
        fs::write(path.join("preparing.json"), preparation.to_string()).unwrap();
        fs::write(path.join("progress.json"), failed.to_string()).unwrap();
        let mut timing = json!({
            "operation_id": preparation["operation_id"],
            "revision_sha256": preparation["revision_sha256"],
            "generation": 8,
            "sequence": 9,
            "timings": { "preparing": 1_000, "failed": 2_000 }
        });
        fs::write(path.join("onboarding-timing.pending"), timing.to_string()).unwrap();

        let frames = progress_in(path, true);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["progress"]["preparation_sequence"], 8);
        assert!(frames[0]["progress"].get("timings").is_none());

        timing["generation"] = json!(7);
        fs::write(path.join("onboarding-timing.json"), timing.to_string()).unwrap();
        assert_eq!(progress_in(path, true), frames);

        fs::rename(
            path.join("onboarding-timing.pending"),
            path.join("onboarding-timing.json"),
        )
        .unwrap();
        assert_eq!(
            progress_in(path, true)[0]["progress"]["timing_generation"],
            8
        );
    }

    #[test]
    fn serializes_applying_and_reconcile_progress_for_console() {
        let fixture = include_str!("../../../contracts/onboarding-apply-progress.ndjson");
        let cases: Vec<Value> = fixture
            .lines()
            .map(|wire| serde_json::from_str(wire).unwrap())
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        fs::write(path.join("applying.json"), cases[0]["progress"].to_string()).unwrap();
        for current in &cases[1..] {
            fs::write(path.join("progress.json"), current["progress"].to_string()).unwrap();
            if current["progress"]["phase"] == "execution_not_started" {
                assert_eq!(progress_in(path, false), vec![current.clone()]);
            } else {
                assert_eq!(
                    progress_in(path, false),
                    vec![cases[0].clone(), current.clone()]
                );
            }
        }
    }

    #[test]
    fn keeps_the_canary_failure_on_durable_apply_retries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("progress.json");
        let mut progress = json!({
            "operation_id": Uuid::new_v4(),
            "revision_sha256": "a".repeat(64),
            "sequence": 3,
            "phase": "recovery_required",
            "reason": "sandbox_internet_check_failed",
            "check_id": Uuid::new_v4(),
        });
        fs::write(&path, progress.to_string()).unwrap();
        assert!(read_progress(&path).is_some());
        progress["reason"] = json!("verify_empty_inconclusive");
        fs::write(&path, progress.to_string()).unwrap();
        assert!(read_progress(&path).is_none());
    }

    #[test]
    fn retains_removal_receipts_only_with_the_matching_phase() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("progress.json");
        for (reason, phase) in [
            ("node_removal_cancelled", "recovery_required"),
            ("node_destroy_started", "destroying"),
            ("fleet_apply_completion_pending", "verified"),
        ] {
            let mut progress = json!({
                "operation_id": Uuid::new_v4(),
                "revision_sha256": "a".repeat(64),
                "sequence": 2,
                "phase": phase,
                "reason": reason
            });
            fs::write(&path, progress.to_string()).unwrap();
            assert!(read_progress(&path).is_some());
            progress["phase"] = json!("prepared");
            fs::write(&path, progress.to_string()).unwrap();
            assert!(read_progress(&path).is_none());
        }
    }

    #[test]
    fn keeps_internet_close_outcomes_on_settings_progress() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("progress.json");
        for reason in [
            "sandbox_internet_off_not_persisted",
            "sandbox_internet_off_not_saved",
            "sandbox_internet_closed",
        ] {
            let progress = json!({
                "operation_id": Uuid::new_v4(),
                "revision_sha256": "a".repeat(64),
                "sequence": 3,
                "phase": "recovery_required",
                "reason": reason,
            });
            fs::write(&path, progress.to_string()).unwrap();
            assert!(read_progress(&path).is_some(), "{reason}");
        }
    }

    #[test]
    fn publishes_apply_and_reconcile_prerequisites_before_the_durable_result() {
        let state = tempfile::tempdir().unwrap();
        let results = state.path().join("reconcile-results");
        fs::create_dir(&results).unwrap();
        let frames: Vec<Value> =
            include_str!("../../../contracts/onboarding-apply-progress.ndjson")
                .lines()
                .map(|wire| serde_json::from_str(wire).unwrap())
                .collect();
        let applying = &frames[0];
        let verifying = &frames[2];
        let check = verifying["progress"]["reconcile_id"].as_str().unwrap();
        let mut result = verifying["progress"].clone();
        let result_fields = result.as_object_mut().unwrap();
        result_fields.remove("reconcile_id");
        result_fields.remove("manifest_sha256");
        result_fields.insert("check_id".into(), json!(check));
        result_fields.insert("sequence".into(), json!(11));
        result_fields.insert("phase".into(), json!("verified"));
        fs::write(
            state.path().join("applying.json"),
            applying["progress"].to_string(),
        )
        .unwrap();
        fs::write(
            state.path().join("verifying.json"),
            verifying["progress"].to_string(),
        )
        .unwrap();
        fs::write(results.join(format!("{check}.json")), result.to_string()).unwrap();
        let mut snapshot = result.clone();
        snapshot.as_object_mut().unwrap().remove("check_id");
        fs::write(state.path().join("progress.json"), snapshot.to_string()).unwrap();
        assert_eq!(
            progress_in(state.path(), true),
            vec![
                applying.clone(),
                verifying.clone(),
                json!({"type": "fleet.operation.reconcile.result", "progress": result}),
            ]
        );
    }

    #[test]
    fn accepts_each_phase_in_the_fleet_node_progress_contract() {
        let phases: Vec<String> =
            serde_json::from_str(include_str!("../../../contracts/fleet-node-phases.json"))
                .unwrap();
        for phase in phases {
            let progress = json!({"node_id": "n01", "sequence": 1, "phase": phase});
            let parsed: NodeProgress = serde_json::from_value(progress.clone()).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), progress);
        }
    }

    #[test]
    fn publishes_current_fleet_node_progress_after_the_operation_snapshot() {
        let state = tempfile::tempdir().unwrap();
        let operation = Uuid::new_v4();
        let progress = json!({"operation_id": operation, "revision_sha256": "a".repeat(64),
            "sequence": 5, "phase": "applying"});
        let mut nodes = json!({"operation_id": operation, "revision_sha256": "a".repeat(64),
        "sequence": 5, "phase": "applying", "manifest_sha256": "b".repeat(64), "nodes": [
            {"node_id": "n01", "sequence": 1, "phase": "enrolling"},
            {"node_id": "n02", "sequence": 2, "phase": "replacing"},
        ]});
        let path = state.path().join("node-progress.json");
        fs::write(state.path().join("progress.json"), progress.to_string()).unwrap();
        fs::write(&path, nodes.to_string()).unwrap();
        assert_eq!(
            progress_in(state.path(), true),
            vec![
                json!({"type": "fleet.operation.progress", "progress": progress}),
                json!({"type": "fleet.operation.progress", "progress": nodes}),
            ]
        );
        nodes["operation_id"] = json!(Uuid::new_v4());
        fs::write(&path, nodes.to_string()).unwrap();
        assert_eq!(progress_in(state.path(), true).len(), 1);
        nodes["operation_id"] = json!(operation);
        nodes["nodes"][1]["node_id"] = json!("n01");
        fs::write(&path, nodes.to_string()).unwrap();
        assert_eq!(progress_in(state.path(), true).len(), 1);
    }

    #[test]
    fn publishes_destroying_before_empty_even_on_the_same_heartbeat() {
        let state = tempfile::tempdir().unwrap();
        let mut event = json!({ "operation_id": Uuid::new_v4(), "revision_sha256": "a".repeat(64),
            "phase": "destroying", "sequence": 4 });
        fs::write(state.path().join("destroying.json"), event.to_string()).unwrap();
        event["phase"] = json!("empty");
        event["sequence"] = json!(5);
        let snapshot = state.path().join("progress.json");
        fs::write(&snapshot, event.to_string()).unwrap();
        let frames = progress_in(state.path(), false);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["progress"]["phase"], "destroying");
        assert_eq!(frames[1]["progress"]["phase"], "empty");
        event["phase"] = json!("recovery_required");
        fs::write(&snapshot, event.to_string()).unwrap();
        let frames = progress_in(state.path(), false);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["progress"]["phase"], "destroying");
        assert_eq!(frames[1]["progress"]["phase"], "recovery_required");
        event["operation_id"] = json!(Uuid::new_v4());
        fs::write(snapshot, event.to_string()).unwrap();
        assert_eq!(progress_in(state.path(), false).len(), 1);
    }

    #[test]
    fn publishes_empty_durable_results_only_with_the_matching_snapshot() {
        let state = tempfile::tempdir().unwrap();
        let results = state.path().join("reconcile-results");
        fs::create_dir(&results).unwrap();
        let check = Uuid::new_v4();
        let pending = results.join(format!("{check}.json"));
        let progress = state.path().join("progress.json");
        let event = json!({"operation_id": Uuid::new_v4(), "revision_sha256": "a".repeat(64),
            "sequence": 5, "phase": "empty", "check_id": check});
        let mut prior = event.clone();
        prior["phase"] = json!("recovery_required");
        prior["sequence"] = json!(4);
        prior.as_object_mut().unwrap().remove("check_id");
        fs::write(&pending, event.to_string()).unwrap();
        fs::write(&progress, prior.to_string()).unwrap();
        assert_eq!(
            progress_in(state.path(), true),
            vec![json!({"type": "fleet.operation.progress", "progress": prior})]
        );

        let mut wrong_check = event.clone();
        wrong_check["check_id"] = json!(Uuid::new_v4());
        fs::write(&progress, wrong_check.to_string()).unwrap();
        fs::write(pending.with_extension("snapshot"), wrong_check.to_string()).unwrap();
        assert!(progress_in(state.path(), true).is_empty());

        fs::write(&progress, event.to_string()).unwrap();
        let published = json!({"type": "fleet.operation.reconcile.result", "progress": event});
        assert_eq!(progress_in(state.path(), true), vec![published.clone()]);

        // A later check can advance progress while an earlier, snapshotted
        // result is still waiting for acknowledgement.
        fs::write(pending.with_extension("snapshot"), event.to_string()).unwrap();
        wrong_check["sequence"] = json!(6);
        fs::write(progress, wrong_check.to_string()).unwrap();
        assert_eq!(progress_in(state.path(), true), vec![published]);
    }

    #[test]
    fn identical_retries_preserve_the_immutable_request() {
        let inbox = tempfile::tempdir().unwrap();
        let identity = Identity {
            account_id: "tenant".into(),
            pilot_id: Uuid::new_v4().to_string(),
        };
        let revision = r#"{"host":{"count":1}}"#;
        let mut frame = json!({
            "type": "fleet.operation.request", "account_id": identity.account_id, "pilot_id": identity.pilot_id,
            "operation_id": Uuid::new_v4(), "revision_sha256": sha256(revision),
            "command": {"kind": "prepare", "action": "apply", "revision": 1, "revision_json": revision}
        });
        assert!(enqueue_in(inbox.path(), &frame.to_string(), &identity).unwrap());
        assert!(enqueue_in(inbox.path(), &frame.to_string(), &identity).unwrap());
        frame["command"]["action"] = json!("teardown");
        assert!(!enqueue_in(inbox.path(), &frame.to_string(), &identity).unwrap());
        frame["operation_id"] = json!(Uuid::new_v4());
        frame["command"]["revision_json"] = json!("{}");
        assert!(!enqueue_in(inbox.path(), &frame.to_string(), &identity).unwrap());
    }
}
