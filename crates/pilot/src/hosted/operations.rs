use pilot_proto::Identity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, io::Write, path::Path};
use uuid::Uuid;

const INBOX: &str = "/var/lib/paperplanes-host-ops/inbox";
const REQUEST: &str = "/var/lib/paperplanes-host-ops/inbox/request.json";
const STATUS: &str = "/var/lib/paperplanes-host-ops/status";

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

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Upgrade { id: Uuid, releases: Releases },
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Releases {
    #[serde(skip_serializing_if = "Option::is_none")]
    pilot: Option<Release>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runtime: Option<Release>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Release {
    tag: String,
    sha256: String,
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

impl Command {
    fn id(&self) -> Uuid {
        let Self::Upgrade { id, .. } = self;
        *id
    }

    fn valid(&self) -> bool {
        let Self::Upgrade { releases, .. } = self;
        (releases.pilot.is_some() || releases.runtime.is_some())
            && releases.pilot.as_ref().is_none_or(Release::valid)
            && releases.runtime.as_ref().is_none_or(Release::valid)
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
    Succeeded,
    RolledBack,
    Failed,
    RecoveryRequired,
}

impl Phase {
    fn terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::RolledBack | Self::Failed)
    }
}

fn current() -> Option<Command> {
    let contents = fs::read(REQUEST).ok()?;
    serde_json::from_slice(&contents).ok()
}

fn phase(id: Uuid) -> Phase {
    fs::read(Path::new(STATUS).join(format!("{id}.json")))
        .ok()
        .and_then(|contents| serde_json::from_slice(&contents).ok())
        .unwrap_or(Phase::Queued)
}

pub(crate) fn enabled() -> bool {
    cfg!(target_os = "linux") && Path::new(INBOX).is_dir() && Path::new(STATUS).is_dir()
}

pub(crate) fn enqueue(text: &str, epoch: u64, identity: &Identity, host_id: &str) -> bool {
    let Ok(envelope) = serde_json::from_str::<Envelope>(text) else {
        return false;
    };
    let command = envelope.command;
    if !enabled()
        || envelope.kind != "host.operation.request"
        || envelope.account_id != identity.account_id
        || envelope.host_id != host_id
        || envelope.session_epoch != epoch
        || !command.valid()
    {
        return false;
    }
    if let Some(previous) = current() {
        if previous.id() == command.id() {
            return previous == command;
        }
        if !phase(previous.id()).terminal() {
            return false;
        }
    }
    let write = || -> Result<(), Box<dyn std::error::Error>> {
        let mut file = tempfile::NamedTempFile::new_in(INBOX)?;
        serde_json::to_writer(&mut file, &command)?;
        file.flush()?;
        file.as_file().sync_all()?;
        file.persist(REQUEST)?;
        #[cfg(unix)]
        fs::File::open(INBOX)?.sync_all()?;
        Ok(())
    };
    write().is_ok()
}

pub(crate) fn status() -> Option<(Value, bool)> {
    let id = current()?.id();
    let phase = phase(id);
    let draining = matches!(
        phase,
        Phase::Draining | Phase::Applying | Phase::Verifying | Phase::RecoveryRequired
    );
    Some((json!({"id": id, "phase": phase}), draining))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_request_requires_a_component_and_a_tag_with_exact_digest() {
        let id = Uuid::new_v4();
        let release = json!({"tag": "v0.1.0-alpha.4", "sha256": "a".repeat(64)});
        let command = |releases| json!({"kind": "upgrade", "id": id, "releases": releases});
        let validate =
            |value| serde_json::from_value::<Command>(value).is_ok_and(|cmd| cmd.valid());
        assert!(validate(command(json!({"pilot": release}))));
        assert!(!validate(command(json!({}))));
        assert!(!validate(command(
            json!({"pilot": {"tag": "v1/../latest", "sha256": "a".repeat(64)}})
        )));
        assert!(!validate(command(
            json!({"runtime": {"tag": "v1.0", "sha256": "A".repeat(64)}})
        )));
        assert!(!validate(command(json!({"uninstall": release}))));
    }
}
