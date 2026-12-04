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
    fs::{File, OpenOptions},
    io::{self, Read, Write},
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
    pub fn initialize(enrollment: &Enrollment, identity: &Identity) -> Result<(), EnrollmentError> {
        let path = &enrollment.state_file;
        let _lock = Self::lock(path)?;
        match Self::check(enrollment, identity) {
            Ok(_) => Ok(()),
            Err(EnrollmentError::MissingJournal) => {
                let state = State {
                    identity: identity.clone(),
                    host_id: enrollment.host_id.clone(),
                    epoch: 0,
                    last_revocation: None,
                    signed_set: None,
                    draining: false,
                    delete_clock: 0,
                    delete_authorizations: BTreeMap::new(),
                };
                write(path, &state, true).map_err(EnrollmentError::Journal)
            }
            Err(error) => Err(error),
        }
    }

    pub fn open(enrollment: &Enrollment, identity: &Identity) -> Result<Self, EnrollmentError> {
        let path = &enrollment.state_file;
        if !path.try_exists().map_err(EnrollmentError::Journal)? {
            return Err(EnrollmentError::MissingJournal);
        }
        let lock = Self::lock(path)?;
        let state = Self::check(enrollment, identity)?;
        Ok(Self {
            path: path.clone(),
            _lock: lock,
            state,
            healthy: true,
        })
    }

    fn lock(path: &Path) -> Result<File, EnrollmentError> {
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
        Ok(lock)
    }

    pub fn check(enrollment: &Enrollment, identity: &Identity) -> Result<State, EnrollmentError> {
        let path = &enrollment.state_file;
        let metadata = path.symlink_metadata().map_err(journal_error)?;
        if !metadata.is_file() {
            return Err(EnrollmentError::Invalid);
        }
        let mut bytes = Vec::new();
        File::open(path)
            .map_err(journal_error)?
            .take(MAX_STATE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(EnrollmentError::Journal)?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(EnrollmentError::Invalid);
        }
        let state: State = serde_json::from_slice(&bytes).map_err(|_| EnrollmentError::Invalid)?;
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
        Ok(state)
    }

    pub fn get(&self) -> Option<&State> {
        (self.healthy
            && self
                .path
                .symlink_metadata()
                .is_ok_and(|info| info.is_file()))
        .then_some(&self.state)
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
        if self.get().is_none() {
            self.healthy = false;
            return Err(io::Error::other("hosted state journal is unavailable"));
        }
        let mut updated = self.state.clone();
        change(&mut updated);
        match write(&self.path, &updated, false) {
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

fn journal_error(error: io::Error) -> EnrollmentError {
    if error.kind() == io::ErrorKind::NotFound {
        EnrollmentError::MissingJournal
    } else {
        EnrollmentError::Journal(error)
    }
}

fn write(path: &Path, state: &State, initialize: bool) -> io::Result<()> {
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
    if initialize {
        staged
            .persist_noclobber(path)
            .map_err(|error| error.error)?;
    } else {
        staged.persist(path).map_err(|error| error.error)?;
    }
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    fn fixture(path: &Path) -> (Enrollment, Identity) {
        let identity = Identity {
            account_id: "test".into(),
            pilot_id: "test".into(),
        };
        let enrollment = serde_json::from_value(serde_json::json!({
            "account_id": "test", "host_id": "test", "data_origin": "https://data.example",
            "data_listener_enabled": true, "management_url": "http://127.0.0.1:8081",
            "lifecycle_token_file": path, "customer_delete_token_file": path,
            "trust_admin_token_file": path, "state_file": path, "trust_root_id": "test",
            "root_public_jwk": {}, "initial_signer_set": "", "delete_issuer": "https://paperplanes.sh",
            "customer_delete_keys": {}, "profiles": [], "placement": {}, "max_sandboxes": 1,
        })).unwrap();
        (enrollment, identity)
    }

    #[test]
    fn missing_journal_stays_closed_until_the_operator_restores_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosted-state.json");
        let (enrollment, identity) = fixture(&path);
        assert!(matches!(
            StateFile::open(&enrollment, &identity),
            Err(EnrollmentError::MissingJournal)
        ));
        assert!(!path.exists());

        StateFile::initialize(&enrollment, &identity).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        let proof = Uuid::new_v4();
        assert!(journal.consume_delete(proof, 130, 100).unwrap());
        let backup = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(journal.consume_delete(proof, 130, 101).is_err());
        drop(journal);
        assert!(matches!(
            StateFile::open(&enrollment, &identity),
            Err(EnrollmentError::MissingJournal)
        ));
        assert!(!path.exists());

        fs::write(&path, backup).unwrap();
        StateFile::initialize(&enrollment, &identity).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        assert!(!journal.consume_delete(proof, 130, 102).unwrap());
        assert!(journal.consume_delete(Uuid::new_v4(), 131, 102).unwrap());
    }

    #[test]
    fn pending_delete_authorization_cannot_be_reused_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (enrollment, identity) = fixture(&dir.path().join("hosted-state.json"));
        StateFile::initialize(&enrollment, &identity).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        let proof = Uuid::new_v4();
        assert!(journal.consume_delete(proof, 130, 100).unwrap());

        // Only the dispatch authorization has been recorded. There is no runtime receipt.
        drop(journal);
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        assert!(!journal.consume_delete(proof, 130, 101).unwrap());
        assert!(journal.consume_delete(Uuid::new_v4(), 131, 101).unwrap());
        assert!(journal.consume_delete(Uuid::new_v4(), 161, 131).unwrap());
        assert!(!journal.consume_delete(proof, 130, 102).unwrap());
    }
}
