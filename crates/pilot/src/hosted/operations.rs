use base64::{Engine, engine::general_purpose::STANDARD};
use pilot_guard::{FleetApproval, FleetPasskey};
use pilot_proto::{Identity, MAX_SAFE_JSON_INTEGER, valid_identifier};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};
use uuid::Uuid;

const STATE: &str = "/var/lib/paperplanes-host-ops";
const TRUST: &str = "/etc/paperplanes-host-ops/approval-passkeys.json";
const MAX_APPROVAL_TTL_MS: u64 = 300_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(rename = "type")]
    kind: String,
    session_epoch: u64,
    account_id: String,
    host_id: String,
    command: Command,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Upgrade {
        #[serde(deserialize_with = "canonical_id")]
        id: Uuid,
        approval: FleetApproval,
        #[serde(default, deserialize_with = "present")]
        release_statements: Option<Box<ReleaseStatements>>,
    },
    Cancel {
        #[serde(deserialize_with = "canonical_id")]
        id: Uuid,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    purpose: String,
    account_id: String,
    host_id: String,
    #[serde(deserialize_with = "canonical_id")]
    id: Uuid,
    releases: Releases,
    #[serde(default, deserialize_with = "present")]
    not_before_ms: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    deadline_ms: Option<u64>,
    expires_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    protocol: u8,
    kind: String,
    #[serde(default)]
    account_id: String,
    #[serde(default)]
    host_id: String,
    #[serde(deserialize_with = "canonical_id")]
    id: Uuid,
    releases: Releases,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    release_statements: Option<Box<ReleaseStatements>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    not_before_ms: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    deadline_ms: Option<u64>,
}

fn canonical_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Uuid, D::Error> {
    let value = String::deserialize(deserializer)?;
    Uuid::parse_str(&value)
        .ok()
        .filter(|id| id.to_string() == value)
        .ok_or_else(|| serde::de::Error::custom("expected a canonical UUID"))
}

// The executor accepts omitted optional fields, but rejects explicit null.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Releases {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pilot: Option<Release>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    runtime: Option<Release>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Release {
    tag: String,
    sha256: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleaseStatements {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pilot: Option<ReleaseStatement>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    runtime: Option<ReleaseStatement>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleaseStatement {
    statement: String,
    signature: String,
}

impl ReleaseStatement {
    // Bound the inbox write. Root checks the statement fields and publisher signature.
    fn valid(&self) -> bool {
        fn bounded_base64(input: &str, maximum: usize) -> bool {
            !input.is_empty()
                && input.len() <= maximum.div_ceil(3) * 4
                && STANDARD
                    .decode(input)
                    .is_ok_and(|data| data.len() <= maximum)
        }
        bounded_base64(&self.statement, 256) && bounded_base64(&self.signature, 72)
    }
}

impl Release {
    fn valid(&self) -> bool {
        let bytes = self.tag.as_bytes();
        (2..=80).contains(&bytes.len())
            && bytes[0] == b'v'
            && bytes[1].is_ascii_digit()
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(byte))
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }
}

impl Manifest {
    fn request(self, envelope: &Envelope, id: Uuid, now: u64) -> Result<Request, &'static str> {
        if self.purpose != "paperplanes.host-upgrade.v1"
            || self.account_id != envelope.account_id
            || self.host_id != envelope.host_id
            || self.id != id
        {
            return Err("approval_mismatch");
        }
        let request = Request {
            protocol: 2,
            kind: "upgrade".into(),
            account_id: self.account_id,
            host_id: self.host_id,
            id,
            releases: self.releases,
            release_statements: None,
            not_before_ms: self.not_before_ms,
            deadline_ms: self.deadline_ms,
        };
        request.validate()?;
        if !valid_time(self.expires_at_ms)
            || self.expires_at_ms.saturating_sub(now) > MAX_APPROVAL_TTL_MS
        {
            return Err("invalid_approval_expiry");
        }
        if self.expires_at_ms <= now {
            return Err("approval_expired");
        }
        if self.deadline_ms.is_some_and(|deadline| deadline <= now) {
            return Err("deadline_expired");
        }
        Ok(request)
    }
}

fn valid_time(ms: u64) -> bool {
    (1..=MAX_SAFE_JSON_INTEGER).contains(&ms)
}

impl Request {
    fn validate(&self) -> Result<(), &'static str> {
        if self.protocol != 2
            || self.kind != "upgrade"
            || !valid_identifier(&self.account_id)
            || !valid_identifier(&self.host_id)
        {
            return Err("invalid_request");
        }
        if !self.not_before_ms.is_none_or(valid_time)
            || !self.deadline_ms.is_none_or(valid_time)
            || self.not_before_ms.unwrap_or(0) >= self.deadline_ms.unwrap_or(u64::MAX)
        {
            return Err("invalid_timing");
        }
        if (self.releases.pilot.is_none() && self.releases.runtime.is_none())
            || !self.releases.pilot.as_ref().is_none_or(Release::valid)
            || !self.releases.runtime.as_ref().is_none_or(Release::valid)
        {
            return Err("invalid_releases");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Queued,
    Staging,
    Draining,
    Applying,
    Verifying,
    RollingBack,
    Succeeded,
    RolledBack,
    Failed,
    Cancelled,
    RecoveryRequired,
}

impl Phase {
    fn terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::RolledBack | Self::Failed | Self::Cancelled
        )
    }
}

fn read<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(contents) => serde_json::from_slice(&contents)
            .map(Some)
            .map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn root_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    if path.parent().is_some_and(protected_directory) {
        use rustix::fs::OFlags;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
            .open(path)?;
        let metadata = file.metadata()?;
        if metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 {
            return Ok(file);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "expected a root-owned regular file",
    ))
}

fn protected_directory(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

struct Operations<'a> {
    state: &'a Path,
    trust: &'a Path,
}

impl Operations<'_> {
    fn enabled(&self) -> bool {
        use std::io::Read;
        cfg!(target_os = "linux")
            && fs::symlink_metadata(self.state.join("inbox"))
                .is_ok_and(|metadata| metadata.is_dir())
            && protected_directory(self.state)
            && protected_directory(&self.state.join("status"))
            && root_file(&self.state.join("protocol")).is_ok_and(|file| {
                let mut version = Vec::new();
                file.take(3).read_to_end(&mut version).is_ok() && version == b"2\n"
            })
    }

    fn signed_releases_enabled(&self) -> bool {
        use std::io::Read;
        self.enabled()
            && root_file(&self.state.join("signed-releases")).is_ok_and(|file| {
                let mut version = Vec::new();
                file.take(3).read_to_end(&mut version).is_ok() && version == b"1\n"
            })
    }

    fn current(&self) -> io::Result<Option<Request>> {
        read(&self.state.join("inbox/request.json"))
    }

    fn phase(&self, id: Uuid) -> io::Result<Option<Phase>> {
        read(&self.state.join("status").join(format!("{id}.json")))
    }

    fn result(&self, id: Uuid) -> io::Result<Option<Value>> {
        read(&self.state.join("status").join(format!("{id}.result.json")))
    }

    fn write(&self, name: &str, contents: &impl Serialize) -> io::Result<()> {
        let inbox = self.state.join("inbox");
        let mut file = tempfile::NamedTempFile::new_in(&inbox)?;
        serde_json::to_writer(&mut file, contents)?;
        file.flush()?;
        file.as_file().sync_all()?;
        file.persist(inbox.join(name))?;
        #[cfg(unix)]
        File::open(inbox)?.sync_all()?;
        Ok(())
    }

    fn submit(
        &self,
        envelope: &Envelope,
        now: u64,
        load_pins: impl FnOnce(&Path) -> io::Result<Vec<FleetPasskey>>,
    ) -> Result<&'static str, &'static str> {
        let unavailable = |_| "operation_state_unavailable";
        match &envelope.command {
            Command::Upgrade {
                id,
                approval,
                release_statements,
            } => {
                let manifest: Manifest = serde_json::from_str(&approval.manifest)
                    .map_err(|_| "invalid_approval_manifest")?;
                let mut request = manifest.request(envelope, *id, now)?;
                if let Some(proofs) = release_statements {
                    if (proofs.pilot.is_none() && proofs.runtime.is_none())
                        || proofs
                            .pilot
                            .as_ref()
                            .is_some_and(|proof| request.releases.pilot.is_none() || !proof.valid())
                        || proofs.runtime.as_ref().is_some_and(|proof| {
                            request.releases.runtime.is_none() || !proof.valid()
                        })
                    {
                        return Err("invalid_release_statements");
                    }
                    request.release_statements = Some(proofs.clone());
                }
                let keys = load_pins(self.trust).map_err(|_| "approval_trust_unavailable")?;
                if !approval.verifies(&keys) {
                    return Err("approval_invalid");
                }
                // The atomic inbox spends an ID before the timer can act. The root-owned
                // status file retains that receipt after the inbox advances.
                if self.phase(*id).map_err(unavailable)?.is_some() {
                    return Err("operation_replayed");
                }
                if let Some(previous) = self.current().map_err(unavailable)? {
                    if previous.id == *id {
                        return Err("operation_replayed");
                    }
                    if !self
                        .phase(previous.id)
                        .map_err(unavailable)?
                        .is_some_and(Phase::terminal)
                        || self
                            .result(previous.id)
                            .map_err(unavailable)?
                            .is_some_and(|result| result["executor_update"] == "pending")
                    {
                        return Err("operation_in_progress");
                    }
                }
                self.write("request.json", &request).map_err(unavailable)?;
                Ok("queued")
            }
            Command::Cancel { id } => {
                let request = self
                    .current()
                    .map_err(unavailable)?
                    .filter(|request| request.id == *id)
                    .ok_or("operation_not_found")?;
                if request.protocol != 2 {
                    return Err("owner_approval_protocol_required");
                }
                if !matches!(
                    self.phase(*id).map_err(unavailable)?,
                    None | Some(Phase::Queued)
                ) {
                    return Err("operation_already_started");
                }
                // Only the executor commits cancellation, before its durable staging phase.
                self.write("cancel.json", id).map_err(unavailable)?;
                Ok("cancel_requested")
            }
        }
    }

    fn status(&self, account_id: &str, host_id: &str) -> Option<(Value, bool)> {
        let request = self.current().ok()??;
        if request.account_id != account_id || request.host_id != host_id {
            return None;
        }
        let id = request.id;
        let phase = self.phase(id).ok()?.unwrap_or(Phase::Queued);
        let result = self.result(id).ok()?;
        let mut status = json!({"id": id, "phase": phase});
        if let Some(start) = request.not_before_ms {
            status["not_before_ms"] = json!(start);
        }
        if let Some(deadline) = request.deadline_ms {
            status["deadline_ms"] = json!(deadline);
        }
        // A drain snapshot may be present until the executor writes its next result.
        if let Some(result) = result
            && (result["phase"] != "draining" || matches!(phase, Phase::Draining))
        {
            status["result"] = result;
        }
        let draining = request.releases.runtime.is_some()
            && matches!(
                phase,
                Phase::Draining
                    | Phase::Applying
                    | Phase::Verifying
                    | Phase::RollingBack
                    | Phase::RecoveryRequired
            );
        Some((status, draining))
    }
}

fn operations() -> Operations<'static> {
    Operations {
        state: Path::new(STATE),
        trust: Path::new(TRUST),
    }
}

pub(crate) fn enabled() -> bool {
    operations().enabled()
}

pub(crate) fn signed_releases_enabled() -> bool {
    operations().signed_releases_enabled()
}

pub(crate) fn enqueue(
    text: &str,
    epoch: u64,
    identity: &Identity,
    host_id: &str,
) -> Result<&'static str, &'static str> {
    let envelope = serde_json::from_str::<Envelope>(text).map_err(|_| "invalid_request")?;
    if envelope.kind != "host.operation.request.v2"
        || envelope.account_id != identity.account_id
        || envelope.host_id != host_id
        || envelope.session_epoch != epoch
    {
        return Err("session_mismatch");
    }
    let operations = operations();
    if !operations.enabled() {
        return Err("executor_protocol_unavailable");
    }
    if matches!(
        envelope.command,
        Command::Upgrade {
            release_statements: Some(_),
            ..
        }
    ) && !operations.signed_releases_enabled()
    {
        return Err("signed_releases_unavailable");
    }
    operations.submit(&envelope, pilot_proto::unix_ms(), |path| {
        root_file(path).and_then(FleetPasskey::read_pins)
    })
}

pub(crate) fn status(account_id: &str, host_id: &str) -> Option<(Value, bool)> {
    operations().status(account_id, host_id)
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ciborium::Value as Cbor;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use sha2::{Digest, Sha256};

    const NOW: u64 = 1_000_000;
    const RP: &str = "console.example.test";
    const ORIGIN: &str = "https://console.example.test";

    struct Fixture {
        directory: tempfile::TempDir,
        key: Ed25519KeyPair,
        id: Uuid,
    }

    impl Fixture {
        fn new() -> Self {
            let random = SystemRandom::new();
            let secret = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
            let key = Ed25519KeyPair::from_pkcs8(secret.as_ref()).unwrap();
            let result = Self {
                directory: tempfile::tempdir().unwrap(),
                key,
                id: Uuid::new_v4(),
            };
            assert!(result.path().is_dir());
            fs::create_dir(result.path().join("inbox")).unwrap();
            fs::create_dir(result.path().join("status")).unwrap();
            let number = |value: i64| Cbor::Integer(value.into());
            let mut cose = Vec::new();
            ciborium::into_writer(
                &Cbor::Map(vec![
                    (number(1), number(1)),
                    (number(3), number(-8)),
                    (number(-1), number(6)),
                    (
                        number(-2),
                        Cbor::Bytes(result.key.public_key().as_ref().to_vec()),
                    ),
                ]),
                &mut cose,
            )
            .unwrap();
            fs::write(result.trust(), json!([{
                "credential_id": URL_SAFE_NO_PAD.encode(b"owner-passkey"),
                "public_key_cose": URL_SAFE_NO_PAD.encode(cose), "rp_id": RP, "origins": [ORIGIN],
            }]).to_string()).unwrap();
            result
        }

        fn path(&self) -> &Path {
            self.directory.path()
        }
        fn trust(&self) -> std::path::PathBuf {
            self.path().join("approval-passkeys.json")
        }

        fn manifest(&self) -> Value {
            json!({
                "purpose": "paperplanes.host-upgrade.v1", "account_id": "account",
                "host_id": "host", "id": self.id, "expires_at_ms": NOW + 30_000,
                "not_before_ms": NOW + 300_000, "deadline_ms": NOW + 5_000_000,
                "releases": {
                    "pilot": {"tag": "v1.2.3", "sha256": "a".repeat(64)},
                    "runtime": {"tag": "v2.3.4", "sha256": "b".repeat(64)},
                }
            })
        }

        fn frame(&self, manifest: &Value) -> Value {
            let manifest = manifest.to_string();
            let client = json!({
                "type": "webauthn.get", "origin": ORIGIN,
                "challenge": URL_SAFE_NO_PAD.encode(Sha256::digest(manifest.as_bytes())),
            })
            .to_string();
            let mut authenticator = Sha256::digest(RP.as_bytes()).to_vec();
            authenticator.extend_from_slice(&[5, 0, 0, 0, 0]);
            let mut signed = authenticator.clone();
            signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
            let signature = self.key.sign(&signed);
            json!({
                "type": "host.operation.request.v2", "account_id": "account", "host_id": "host",
                "session_epoch": 1, "command": {"kind": "upgrade", "id": self.id, "approval": {
                    "manifest": manifest, "assertion": {
                        "credential_id": URL_SAFE_NO_PAD.encode(b"owner-passkey"),
                        "authenticator_data": URL_SAFE_NO_PAD.encode(authenticator),
                        "client_data_json": URL_SAFE_NO_PAD.encode(client),
                        "signature": URL_SAFE_NO_PAD.encode(signature.as_ref())
                    }
                }}
            })
        }

        fn operations<'a>(&'a self, trust: &'a Path) -> Operations<'a> {
            Operations {
                state: self.path(),
                trust,
            }
        }

        fn submit(&self, frame: Value, now: u64) -> Result<&'static str, &'static str> {
            let envelope = serde_json::from_value(frame).map_err(|_| "invalid_request")?;
            self.operations(&self.trust())
                .submit(&envelope, now, |path| {
                    File::open(path).and_then(FleetPasskey::read_pins)
                })
        }

        fn status(&self, phase: &str) {
            fs::write(
                self.path().join("status").join(format!("{}.json", self.id)),
                json!(phase).to_string(),
            )
            .unwrap();
        }
    }

    #[test]
    fn signed_manifest_binds_each_field_and_the_exact_bytes() {
        let fixture = Fixture::new();
        let manifest = fixture.manifest();
        let frame = fixture.frame(&manifest);
        for (path, replacement, reason) in [
            ("/purpose", json!("fleet.teardown"), "approval_mismatch"),
            ("/account_id", json!("other-account"), "approval_mismatch"),
            ("/host_id", json!("other-host"), "approval_mismatch"),
            ("/id", json!(Uuid::new_v4()), "approval_mismatch"),
            ("/expires_at_ms", json!(NOW + 50_000), "approval_invalid"),
            ("/not_before_ms", json!(NOW + 300_001), "approval_invalid"),
            ("/deadline_ms", json!(NOW + 4_000_000), "approval_invalid"),
            ("/releases/pilot/tag", json!("v1.2.4"), "approval_invalid"),
            (
                "/releases/pilot/sha256",
                json!("c".repeat(64)),
                "approval_invalid",
            ),
            ("/releases/runtime/tag", json!("v2.3.5"), "approval_invalid"),
            (
                "/releases/runtime/sha256",
                json!("d".repeat(64)),
                "approval_invalid",
            ),
            (
                "/releases",
                json!({"pilot": manifest["releases"]["pilot"]}),
                "approval_invalid",
            ),
        ] {
            let mut changed = manifest.clone();
            *changed.pointer_mut(path).unwrap() = replacement;
            let mut tampered = frame.clone();
            tampered["command"]["approval"]["manifest"] = json!(changed.to_string());
            assert_eq!(fixture.submit(tampered, NOW), Err(reason), "{path}");
        }
        let mut altered = frame.clone();
        altered["command"]["approval"]["manifest"] = json!(format!(" {manifest}"));
        assert_eq!(fixture.submit(altered, NOW), Err("approval_invalid"));
        assert!(!fixture.path().join("inbox/request.json").exists());
        assert_eq!(fixture.submit(frame, NOW), Ok("queued"));
    }

    #[test]
    fn absent_wrong_and_expired_passkeys_fail_closed_and_timing_matches_executor() {
        let fixture = Fixture::new();
        let manifest = fixture.manifest();
        let frame = fixture.frame(&manifest);
        assert_eq!(
            fixture.submit(frame.clone(), NOW + 30_000),
            Err("approval_expired")
        );
        let alternate = Fixture::new();
        let trusted = fs::read(fixture.trust()).unwrap();
        fs::copy(alternate.trust(), fixture.trust()).unwrap();
        assert_eq!(fixture.submit(frame.clone(), NOW), Err("approval_invalid"));
        fs::remove_file(fixture.trust()).unwrap();
        assert_eq!(
            fixture.submit(frame, NOW),
            Err("approval_trust_unavailable")
        );
        fs::write(fixture.trust(), trusted).unwrap();

        for (field, value, reason) in [
            ("not_before_ms", Value::Null, "invalid_approval_manifest"),
            ("not_before_ms", json!(true), "invalid_approval_manifest"),
            ("not_before_ms", json!(1.5), "invalid_approval_manifest"),
            ("deadline_ms", json!(-1), "invalid_approval_manifest"),
            (
                "not_before_ms",
                json!(MAX_SAFE_JSON_INTEGER + 1),
                "invalid_timing",
            ),
            ("deadline_ms", json!(0), "invalid_timing"),
            ("deadline_ms", json!(NOW + 300_000), "invalid_timing"),
            (
                "expires_at_ms",
                json!(NOW + 300_001),
                "invalid_approval_expiry",
            ),
        ] {
            let mut changed = manifest.clone();
            changed[field] = value;
            assert_eq!(
                fixture.submit(fixture.frame(&changed), NOW),
                Err(reason),
                "{field}"
            );
        }
        let mut unscheduled = manifest;
        unscheduled.as_object_mut().unwrap().remove("not_before_ms");
        unscheduled.as_object_mut().unwrap().remove("deadline_ms");
        let mut unsigned = fixture.frame(&unscheduled);
        unsigned["command"]
            .as_object_mut()
            .unwrap()
            .remove("approval");
        assert_eq!(fixture.submit(unsigned, NOW), Err("invalid_request"));
        assert_eq!(
            fixture.submit(fixture.frame(&unscheduled), NOW),
            Ok("queued")
        );
        let inbox: Value = read(&fixture.path().join("inbox/request.json"))
            .unwrap()
            .unwrap();
        assert_eq!(
            inbox,
            json!({"protocol": 2, "kind": "upgrade", "id": fixture.id,
                                 "account_id": "account", "host_id": "host",
                                 "releases": unscheduled["releases"]})
        );
    }

    #[test]
    fn cancel_requires_a_pending_schedule_and_replay_survives_inbox_rotation() {
        let fixture = Fixture::new();
        let frame = fixture.frame(&fixture.manifest());
        let cancel = json!({"type": "host.operation.request.v2", "session_epoch": 1, "account_id": "account",
            "host_id": "host", "command": {"kind": "cancel", "id": fixture.id}});
        assert_eq!(
            fixture.submit(cancel.clone(), NOW),
            Err("operation_not_found")
        );
        assert_eq!(fixture.submit(frame.clone(), NOW), Ok("queued"));
        assert_eq!(
            fixture.submit(frame.clone(), NOW),
            Err("operation_replayed")
        );
        assert_eq!(fixture.submit(cancel.clone(), NOW), Ok("cancel_requested"));
        let cancellation: Uuid = read(&fixture.path().join("inbox/cancel.json"))
            .unwrap()
            .unwrap();
        assert_eq!(cancellation, fixture.id);
        fixture.status("staging");
        assert_eq!(
            fixture.submit(cancel, NOW),
            Err("operation_already_started")
        );
        fixture.status("cancelled");
        let mut updated = fixture.manifest();
        let second = Uuid::new_v4();
        updated["id"] = json!(second);
        let mut next = fixture.frame(&updated);
        next["command"]["id"] = json!(second);
        assert_eq!(fixture.submit(next, NOW), Ok("queued"));
        assert_eq!(fixture.submit(frame, NOW), Err("operation_replayed"));
    }
    #[test]
    fn keeps_the_upgrade_receipt_visible_until_the_executor_update_finishes() {
        let fixture = Fixture::new();
        assert_eq!(
            fixture.submit(fixture.frame(&fixture.manifest()), NOW),
            Ok("queued")
        );
        fixture.status("succeeded");
        let mut next_manifest = fixture.manifest();
        let next_id = Uuid::new_v4();
        next_manifest["id"] = json!(next_id);
        let mut next = fixture.frame(&next_manifest);
        next["command"]["id"] = json!(next_id);
        let result = fixture
            .path()
            .join("status")
            .join(format!("{}.result.json", fixture.id));
        fs::write(
            &result,
            br#"{"phase":"succeeded","executor_update":"pending"}"#,
        )
        .unwrap();
        assert_eq!(
            fixture.submit(next.clone(), NOW),
            Err("operation_in_progress")
        );
        fs::write(
            &result,
            br#"{"phase":"succeeded","executor_update":"failed"}"#,
        )
        .unwrap();
        assert_eq!(fixture.submit(next, NOW), Ok("queued"));
    }

    fn release_statement_vectors() -> Option<Value> {
        let installer = std::env::var_os("PAPERPLANES_HOST_OPS_INSTALL")?;
        Some(
            serde_json::from_slice(
                &fs::read(Path::new(&installer).join("host-release-statement-vectors.json"))
                    .unwrap(),
            )
            .unwrap(),
        )
    }

    #[test]
    fn approved_request_preserves_release_statement_bytes_and_rejects_oversized_proofs() {
        let Some(vectors) = release_statement_vectors() else {
            return;
        };
        let fixture = Fixture::new();
        let load_pins = |_: &Path| {
            let pins = serde_json::to_vec(&json!([vectors["owner_pin"]])).unwrap();
            FleetPasskey::read_pins(pins.as_slice())
        };
        let mut frame = vectors["message"].clone();
        frame["command"]["release_statements"]["pilot"]["statement"] = json!("A".repeat(348));
        let envelope = serde_json::from_value(frame).unwrap();
        let trust = fixture.trust();
        let ops = fixture.operations(&trust);
        assert_eq!(
            ops.submit(&envelope, NOW, load_pins),
            Err("invalid_release_statements")
        );
        let envelope = serde_json::from_value(vectors["message"].clone()).unwrap();
        assert_eq!(ops.submit(&envelope, NOW, load_pins), Ok("queued"));
        let request = serde_json::to_value(ops.current().unwrap().unwrap()).unwrap();
        assert_eq!(
            request["release_statements"],
            vectors["message"]["command"]["release_statements"]
        );
        assert_eq!(request["releases"]["pilot"], vectors["release"]);
    }

    #[test]
    fn validates_shared_inbox_boundaries() {
        let Some(installer) = std::env::var_os("PAPERPLANES_HOST_OPS_INSTALL") else {
            return;
        };
        let path = std::path::PathBuf::from(installer).join("host-upgrade-vectors.json");
        let vectors: Value = read(&path).unwrap().unwrap();
        for vector in vectors["inbox_cases"].as_array().unwrap() {
            let mut request = vectors["inbox_base"].clone();
            let object = request.as_object_mut().unwrap();
            object.extend(vector["replace"].as_object().unwrap().clone());
            if let Some(field) = vector["omit"].as_str() {
                object.remove(field);
            }
            let valid = serde_json::from_value::<Request>(request)
                .is_ok_and(|request| request.validate().is_ok());
            assert_eq!(
                valid,
                vector["valid"].as_bool().unwrap(),
                "{}",
                vector["name"]
            );
        }
    }

    #[test]
    fn immediate_upgrade_can_be_cancelled_while_queued() {
        let fixture = Fixture::new();
        let mut manifest = fixture.manifest();
        manifest.as_object_mut().unwrap().remove("not_before_ms");
        assert_eq!(fixture.submit(fixture.frame(&manifest), NOW), Ok("queued"));
        let cancel = json!({"type": "host.operation.request.v2", "session_epoch": 1, "account_id": "account",
            "host_id": "host", "command": {"kind": "cancel", "id": fixture.id}});
        assert_eq!(fixture.submit(cancel, NOW), Ok("cancel_requested"));
    }

    #[cfg(target_os = "linux")]
    mod executor_test;
}
