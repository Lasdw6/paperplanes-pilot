use super::{
    enrollment::{Enrollment, EnrollmentError},
    schema::valid,
};
use pilot_proto::{Identity, MAX_SAFE_JSON_INTEGER};
use sha2::{Digest, Sha256};

use super::AUTHORIZATION_CLOCK_SKEW;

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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    identity: Identity,
    host_id: String,
    journal_digest: String,
    delete_not_before: u64,
    delete_clock: u64,
}

impl Marker {
    fn record(state: &State, bytes: &[u8], delete_not_before: u64) -> Self {
        Self {
            identity: state.identity.clone(),
            host_id: state.host_id.clone(),
            journal_digest: hex::encode(Sha256::digest(bytes)),
            delete_not_before,
            delete_clock: state.delete_clock,
        }
    }

    fn load(
        path: &Path,
        enrollment: &Enrollment,
        identity: &Identity,
    ) -> Result<Self, EnrollmentError> {
        let marker: Self =
            serde_json::from_slice(&read(path)?).map_err(|_| EnrollmentError::Invalid)?;
        if marker.identity != *identity
            || marker.host_id != enrollment.host_id
            || marker.delete_clock > MAX_SAFE_JSON_INTEGER
            || marker.delete_not_before > MAX_SAFE_JSON_INTEGER + AUTHORIZATION_CLOCK_SKEW + 1
        {
            return Err(EnrollmentError::Invalid);
        }
        Ok(marker)
    }
}

pub(super) struct StateFile {
    path: PathBuf,
    marker_path: PathBuf,
    delete_not_before: u64,
    _lock: File,
    state: State,
    healthy: bool,
}

impl StateFile {
    pub fn initialize(enrollment: &Enrollment, identity: &Identity) -> Result<(), EnrollmentError> {
        let path = &enrollment.state_file;
        let _lock = Self::lock(path)?;
        let marker_path = path.with_added_extension("enrollment");
        match Marker::load(&marker_path, enrollment, identity) {
            Ok(marker) => Self::checked_state(enrollment, identity, &marker).map(|_| ()),
            Err(EnrollmentError::MissingJournal) => {
                match path.symlink_metadata() {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(EnrollmentError::Journal(error)),
                    Ok(_) => return Err(EnrollmentError::RecoveryRequired),
                }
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
                // Establish the enrollment before creating a journal. An interrupted
                // initialization leaves the enrollment fenced.
                let bytes = encode(&state).map_err(EnrollmentError::Journal)?;
                let marker = Marker::record(&state, &bytes, 0);
                write(
                    &marker_path,
                    &encode(&marker).map_err(EnrollmentError::Journal)?,
                    true,
                )
                .and_then(|()| write(path, &bytes, true))
                .map_err(EnrollmentError::Journal)
            }
            Err(error) => Err(error),
        }
    }

    pub fn recover(
        enrollment: &Enrollment,
        identity: &Identity,
        backup: &Path,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        let path = &enrollment.state_file;
        let _lock = Self::lock(path)?;
        let (mut state, _) = Self::read_state(backup, enrollment, identity)?;
        let marker_path = path.with_added_extension("enrollment");
        let (previous_cutoff, previous_clock) =
            match Marker::load(&marker_path, enrollment, identity) {
                Ok(marker) => (marker.delete_not_before, marker.delete_clock),
                // Upgrade a journal created before the enrollment marker was introduced.
                Err(EnrollmentError::MissingJournal) => (0, 0),
                Err(error) => return Err(error),
            };
        state.delete_clock = state.delete_clock.max(previous_clock).max(now);
        let cutoff = previous_cutoff.max(state.delete_clock + AUTHORIZATION_CLOCK_SKEW + 1);
        state.delete_authorizations.clear();
        let bytes = encode(&state).map_err(EnrollmentError::Journal)?;
        let marker = Marker::record(&state, &bytes, cutoff);
        // Persist the fence first. If interrupted, startup either sees the
        // recovered journal with its fence or refuses the mismatched pair.
        write(
            &marker_path,
            &encode(&marker).map_err(EnrollmentError::Journal)?,
            false,
        )
        .and_then(|()| write(path, &bytes, false))
        .map_err(EnrollmentError::Journal)
    }

    pub fn open(enrollment: &Enrollment, identity: &Identity) -> Result<Self, EnrollmentError> {
        let path = &enrollment.state_file;
        let lock = Self::lock(path)?;
        let marker_path = path.with_added_extension("enrollment");
        let marker = Self::required_marker(enrollment, identity)?;
        let state = Self::checked_state(enrollment, identity, &marker)?;
        Ok(Self {
            path: path.clone(),
            marker_path,
            delete_not_before: marker.delete_not_before,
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
        let marker = Self::required_marker(enrollment, identity)?;
        Self::checked_state(enrollment, identity, &marker)
    }

    fn required_marker(
        enrollment: &Enrollment,
        identity: &Identity,
    ) -> Result<Marker, EnrollmentError> {
        let path = &enrollment.state_file;
        if !path.try_exists().map_err(EnrollmentError::Journal)? {
            return Err(EnrollmentError::MissingJournal);
        }
        match Marker::load(
            &path.with_added_extension("enrollment"),
            enrollment,
            identity,
        ) {
            Err(EnrollmentError::MissingJournal) => Err(EnrollmentError::RecoveryRequired),
            result => result,
        }
    }

    fn checked_state(
        enrollment: &Enrollment,
        identity: &Identity,
        marker: &Marker,
    ) -> Result<State, EnrollmentError> {
        let (state, bytes) = Self::read_state(&enrollment.state_file, enrollment, identity)?;
        if marker.journal_digest != hex::encode(Sha256::digest(&bytes)) {
            return Err(EnrollmentError::RecoveryRequired);
        }
        Ok(state)
    }

    fn read_state(
        path: &Path,
        enrollment: &Enrollment,
        identity: &Identity,
    ) -> Result<(State, Vec<u8>), EnrollmentError> {
        let bytes = read(path)?;
        let state: State = serde_json::from_slice(&bytes).map_err(|_| EnrollmentError::Invalid)?;
        if state.identity != *identity
            || state.host_id != enrollment.host_id
            || state.epoch > MAX_SAFE_JSON_INTEGER
            || state.delete_clock > MAX_SAFE_JSON_INTEGER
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
        Ok((state, bytes))
    }

    pub fn get(&self) -> Option<&State> {
        (self.healthy
            && self
                .path
                .symlink_metadata()
                .is_ok_and(|info| info.is_file())
            && self
                .marker_path
                .symlink_metadata()
                .is_ok_and(|info| info.is_file()))
        .then_some(&self.state)
    }

    pub fn consume_delete(
        &mut self,
        id: uuid::Uuid,
        issued: u64,
        expires: u64,
        now: u64,
    ) -> io::Result<bool> {
        let state = self
            .get()
            .ok_or_else(|| io::Error::other("hosted state journal is unavailable"))?;
        if issued < self.delete_not_before
            || now < state.delete_clock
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
        let persist = || {
            let bytes = encode(&updated)?;
            let marker = Marker::record(&updated, &bytes, self.delete_not_before);
            write(&self.path, &bytes, false)?;
            write(&self.marker_path, &encode(&marker)?, false)
        };
        match persist() {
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

fn read(path: &Path) -> Result<Vec<u8>, EnrollmentError> {
    if !path.symlink_metadata().map_err(journal_error)?.is_file() {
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
    Ok(bytes)
}

fn encode(record: &impl Serialize) -> io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(record)?;
    if bytes.len() >= MAX_STATE_BYTES {
        return Err(io::Error::other("hosted state journal is full"));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

fn write(path: &Path, bytes: &[u8], initialize: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("expected journal directory"))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(bytes)?;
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
    fn recovering_a_backup_taken_before_consumption_fences_outstanding_proofs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosted-state.json");
        let backup = dir.path().join("backup.json");
        let (enrollment, identity) = fixture(&path);

        StateFile::initialize(&enrollment, &identity).unwrap();
        fs::copy(&path, &backup).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        let proof = Uuid::new_v4();
        assert!(journal.consume_delete(proof, 105, 130, 100).unwrap());
        fs::remove_file(&path).unwrap();
        assert!(journal.consume_delete(proof, 105, 130, 101).is_err());
        drop(journal);
        assert!(matches!(
            StateFile::initialize(&enrollment, &identity),
            Err(EnrollmentError::MissingJournal)
        ));
        assert!(!path.exists());

        fs::copy(&backup, &path).unwrap();
        assert!(matches!(
            StateFile::open(&enrollment, &identity),
            Err(EnrollmentError::RecoveryRequired)
        ));
        assert!(StateFile::initialize(&enrollment, &identity).is_err());

        StateFile::recover(&enrollment, &identity, &backup, 101).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        assert!(!journal.consume_delete(proof, 105, 130, 107).unwrap());
        assert!(
            !journal
                .consume_delete(Uuid::new_v4(), 106, 130, 107)
                .unwrap()
        );
        assert!(
            journal
                .consume_delete(Uuid::new_v4(), 107, 131, 107)
                .unwrap()
        );
        drop(journal);

        StateFile::recover(&enrollment, &identity, &backup, 102).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        assert!(
            !journal
                .consume_delete(Uuid::new_v4(), 107, 131, 113)
                .unwrap()
        );
        assert!(
            journal
                .consume_delete(Uuid::new_v4(), 113, 131, 113)
                .unwrap()
        );
    }

    #[test]
    fn upgrading_an_unmarked_journal_requires_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosted-state.json");
        let (enrollment, identity) = fixture(&path);
        StateFile::initialize(&enrollment, &identity).unwrap();
        fs::remove_file(path.with_added_extension("enrollment")).unwrap();
        assert!(matches!(
            StateFile::check(&enrollment, &identity),
            Err(EnrollmentError::RecoveryRequired)
        ));
        assert!(StateFile::initialize(&enrollment, &identity).is_err());
        StateFile::recover(&enrollment, &identity, &path, 101).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        assert!(
            !journal
                .consume_delete(Uuid::new_v4(), 100, 130, 108)
                .unwrap()
        );
    }

    #[test]
    fn pending_delete_authorization_cannot_be_reused_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (enrollment, identity) = fixture(&dir.path().join("hosted-state.json"));
        StateFile::initialize(&enrollment, &identity).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        let proof = Uuid::new_v4();
        assert!(journal.consume_delete(proof, 100, 130, 100).unwrap());

        // Only the dispatch authorization has been recorded. There is no runtime receipt.
        drop(journal);
        let mut journal = StateFile::open(&enrollment, &identity).unwrap();
        assert!(!journal.consume_delete(proof, 100, 130, 101).unwrap());
        assert!(
            journal
                .consume_delete(Uuid::new_v4(), 101, 131, 101)
                .unwrap()
        );
        assert!(
            journal
                .consume_delete(Uuid::new_v4(), 131, 161, 131)
                .unwrap()
        );
        assert!(!journal.consume_delete(proof, 100, 130, 102).unwrap());
    }
}
