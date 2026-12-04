use super::{
    enrollment::{Enrollment, EnrollmentError},
    schema::valid,
};
use pilot_proto::{Identity, MAX_SAFE_JSON_INTEGER};

const MAX_STATE_BYTES: usize = 32 * 1024;
const MAX_DELETE_AUTHORIZATIONS: usize = 128;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    identity: Identity,
    host_id: String,
    pub epoch: u64,
    pub last_revocation: Option<Value>,
    pub signed_set: Option<String>,
    pub draining: bool,
    #[serde(default)]
    delete_clock: u64,
    #[serde(default)]
    delete_authorizations: BTreeMap<uuid::Uuid, u64>,
}

impl State {
    pub fn revocation_sequence(&self) -> u64 {
        self.last_revocation
            .as_ref()
            .and_then(|record| record["sequence"].as_u64())
            .unwrap_or(0)
    }
}

pub(super) struct StateFile {
    path: PathBuf,
    _lock: File,
    state: State,
    healthy: bool,
}

impl StateFile {
    pub fn open(enrollment: &Enrollment, identity: &Identity) -> Result<Self, EnrollmentError> {
        let path = &enrollment.state_file;
        let mut lock_options = OpenOptions::new();
        lock_options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            lock_options.mode(0o600);
        }
        let lock = lock_options
            .open(path.with_added_extension("lock"))
            .map_err(EnrollmentError::Journal)?;
        fs2::FileExt::try_lock_exclusive(&lock).map_err(EnrollmentError::Journal)?;
        let state = match fs::read(path) {
            Ok(bytes) if bytes.len() <= MAX_STATE_BYTES => {
                serde_json::from_slice::<State>(&bytes).map_err(|_| EnrollmentError::Invalid)?
            }
            Ok(_) => return Err(EnrollmentError::Invalid),
            Err(error) if error.kind() == io::ErrorKind::NotFound => State {
                identity: identity.clone(),
                host_id: enrollment.host_id.clone(),
                epoch: 0,
                last_revocation: None,
                signed_set: None,
                draining: false,
                delete_clock: 0,
                delete_authorizations: BTreeMap::new(),
            },
            Err(error) => return Err(EnrollmentError::Journal(error)),
        };
        if state.identity != *identity
            || state.host_id != enrollment.host_id
            || state.epoch > MAX_SAFE_JSON_INTEGER
            || state.last_revocation.as_ref().is_some_and(|record| {
                !valid("RevokeAccess", record)
                    || record["account_id"] != identity.account_id
                    || record["host_id"] != enrollment.host_id
            })
            || state
                .signed_set
                .as_deref()
                .is_some_and(|signed| enrollment.signer_version(signed).is_none())
        {
            return Err(EnrollmentError::Invalid);
        }
        Ok(Self {
            path: path.clone(),
            _lock: lock,
            state,
            healthy: true,
        })
    }

    pub fn get(&self) -> Option<&State> {
        self.healthy.then_some(&self.state)
    }

    pub fn consume_delete(&mut self, id: uuid::Uuid, expires: u64, now: u64) -> io::Result<bool> {
        let state = self
            .get()
            .ok_or_else(|| io::Error::other("hosted state journal is unavailable"))?;
        if now < state.delete_clock
            || now >= expires
            || state.delete_authorizations.contains_key(&id)
            || state
                .delete_authorizations
                .values()
                .filter(|&&expiry| expiry > now)
                .count()
                >= MAX_DELETE_AUTHORIZATIONS
        {
            return Ok(false);
        }
        self.update(|state| {
            state.delete_clock = now;
            state
                .delete_authorizations
                .retain(|_, expiry| *expiry > now);
            state.delete_authorizations.insert(id, expires);
        })?;
        Ok(true)
    }

    pub fn update(&mut self, change: impl FnOnce(&mut State)) -> io::Result<()> {
        if !self.healthy {
            return Err(io::Error::other("hosted state journal is unavailable"));
        }
        let mut updated = self.state.clone();
        change(&mut updated);
        match write(&self.path, &updated) {
            Ok(()) => {
                self.state = updated;
                Ok(())
            }
            Err(error) => {
                self.healthy = false;
                Err(error)
            }
        }
    }
}

fn write(path: &Path, state: &State) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("expected journal directory"))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    let bytes = serde_json::to_vec(state)?;
    if bytes.len() >= MAX_STATE_BYTES {
        return Err(io::Error::other("hosted state journal is full"));
    }
    staged.write_all(&bytes)?;
    staged.write_all(b"\n")?;
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn pending_delete_authorization_cannot_be_reused_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosted-state.json");
        let lock = File::create(dir.path().join("test.lock")).unwrap();
        let state = serde_json::from_value(serde_json::json!({
            "identity": { "account_id": "test", "pilot_id": "test" },
            "host_id": "test", "epoch": 1, "last_revocation": null,
            "signed_set": null, "draining": false,
        }))
        .unwrap();
        let mut journal = StateFile {
            path: path.clone(),
            _lock: lock,
            state,
            healthy: true,
        };
        let proof = Uuid::new_v4();
        assert!(journal.consume_delete(proof, 130, 100).unwrap());

        // Only the dispatch authorization has been recorded. There is no runtime receipt.
        journal.state = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert!(!journal.consume_delete(proof, 130, 101).unwrap());
        assert!(journal.consume_delete(Uuid::new_v4(), 131, 101).unwrap());
        assert!(journal.consume_delete(Uuid::new_v4(), 161, 131).unwrap());
        assert!(!journal.consume_delete(proof, 130, 102).unwrap());
    }
}
