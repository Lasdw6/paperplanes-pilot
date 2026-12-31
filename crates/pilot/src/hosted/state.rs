use super::{
    enrollment::{Enrollment, EnrollmentError},
    schema::valid,
};
use pilot_proto::{Identity, MAX_SAFE_JSON_INTEGER};
use sha2::{Digest, Sha256};

use super::{AUTHORIZATION_CLOCK_SKEW, authorization_fresh};

const MAX_STATE_BYTES: usize = 32 * 1024;
const MAX_DELETE_AUTHORIZATIONS: usize = 128;
const PENDING_AUTHORIZATION: &[u8] = b"pending hosted state authorization\n";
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

// Kept with the installed enrollment, outside the journal directory and backup.
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct EnrollmentIdentity {
    identity: Identity,
    host_id: String,
}

impl EnrollmentIdentity {
    fn new(enrollment: &Enrollment, identity: &Identity) -> Self {
        Self {
            identity: identity.clone(),
            host_id: enrollment.host_id.clone(),
        }
    }

    fn exists(&self, path: &Path) -> Result<bool, EnrollmentError> {
        match read(path) {
            Ok(bytes) => {
                let record: Self =
                    serde_json::from_slice(&bytes).map_err(|_| EnrollmentError::Invalid)?;
                if record != *self {
                    return Err(EnrollmentError::Invalid);
                }
                Ok(true)
            }
            Err(EnrollmentError::MissingJournal) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn establish(&self, path: &Path) -> Result<(), EnrollmentError> {
        if !self.exists(path)? {
            write(path, &encode(self).map_err(EnrollmentError::Journal)?, true)
                .map_err(EnrollmentError::Journal)?;
        }
        Ok(())
    }
}

pub(super) struct StateFile {
    path: PathBuf,
    marker_path: PathBuf,
    identity_path: PathBuf,
    delete_not_before: u64,
    _lock: File,
    state: State,
    healthy: bool,
}

impl StateFile {
    pub async fn initialize(
        enrollment: &Enrollment,
        identity: &Identity,
        identity_path: &Path,
        verified_pin: bool,
        re_enroll: bool,
        now: u64,
        authorize: impl AsyncFnOnce() -> Result<u64, EnrollmentError>,
    ) -> Result<(), EnrollmentError> {
        let enrolled = EnrollmentIdentity::new(enrollment, identity);
        let path = &enrollment.state_file;
        let marker_path = path.with_added_extension("enrollment");
        let lock_path = path.with_added_extension("lock");
        if !identity_path.parent().is_some_and(Path::is_dir) {
            return Err(EnrollmentError::MissingIdentityDirectory);
        }
        if !verified_pin
            && !lock_path.try_exists().map_err(EnrollmentError::Journal)?
            && !marker_path.try_exists().map_err(EnrollmentError::Journal)?
            && !path.try_exists().map_err(EnrollmentError::Journal)?
            && !enrolled.exists(identity_path)?
        {
            return Err(EnrollmentError::InitialPinRequired);
        }
        let (mut lock, new_lock) = Self::lock(path)?;
        match Marker::load(&marker_path, enrollment, identity) {
            Ok(marker) => {
                Self::checked_state(enrollment, identity, &marker)?;
                enrolled.establish(identity_path)
            }
            Err(EnrollmentError::MissingJournal) => {
                match path.symlink_metadata() {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(EnrollmentError::Journal(error)),
                    Ok(_) => return Err(EnrollmentError::RecoveryRequired),
                }
                if !re_enroll {
                    // A legacy lock marks an existing enrollment. New lock files mark
                    // attempts so denied or unreachable requests can retry while no state exists.
                    if enrolled.exists(identity_path)? {
                        return Err(EnrollmentError::RecoveryRequired);
                    }
                    if !new_lock {
                        let mut pending = [0; PENDING_AUTHORIZATION.len()];
                        if lock.read_exact(&mut pending).is_err()
                            || pending != PENDING_AUTHORIZATION
                        {
                            return Err(EnrollmentError::RecoveryRequired);
                        }
                    }
                }
                if !verified_pin {
                    return Err(EnrollmentError::InitialPinRequired);
                }
                if new_lock && !re_enroll {
                    lock.write_all(PENDING_AUTHORIZATION)
                        .and_then(|()| lock.sync_all())
                        .map_err(EnrollmentError::Journal)?;
                }
                let cutoff = delete_cutoff(now.max(authorize().await?));
                enrolled.establish(identity_path)?;
                let state = State {
                    identity: identity.clone(),
                    host_id: enrollment.host_id.clone(),
                    epoch: 0,
                    last_revocation: None,
                    signed_set: None,
                    draining: false,
                    delete_clock: now,
                    delete_authorizations: BTreeMap::new(),
                };
                let bytes = encode(&state).map_err(EnrollmentError::Journal)?;
                let marker = Marker::record(&state, &bytes, cutoff);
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
        identity_path: &Path,
        backup: &Path,
        now: u64,
        fence_through: Option<u64>,
    ) -> Result<(), EnrollmentError> {
        let path = &enrollment.state_file;
        let (_lock, _) = Self::lock(path)?;
        let enrolled = EnrollmentIdentity::new(enrollment, identity);
        let marker_path = path.with_added_extension("enrollment");
        let marker = Marker::load(&marker_path, enrollment, identity);
        if matches!(marker, Err(EnrollmentError::MissingJournal))
            && !enrolled.exists(identity_path)?
        {
            match Self::read_state(path, enrollment, identity) {
                Ok(_) => {}
                Err(EnrollmentError::MissingJournal) => return Err(EnrollmentError::FullHostLoss),
                Err(error) => return Err(error),
            }
        }
        let (mut state, _) = Self::read_state(backup, enrollment, identity)?;
        let (previous_cutoff, previous_clock) = match marker {
            Ok(marker) => (marker.delete_not_before, marker.delete_clock),
            Err(EnrollmentError::MissingJournal) if fence_through.is_some() => (0, 0),
            Err(EnrollmentError::MissingJournal) => {
                return Err(EnrollmentError::RecoveryCutoffRequired);
            }
            Err(error) => return Err(error),
        };
        if fence_through.is_some_and(|cutoff| cutoff > MAX_SAFE_JSON_INTEGER) {
            return Err(EnrollmentError::Invalid);
        }
        state.delete_clock = state.delete_clock.max(previous_clock).max(now);
        let cutoff = previous_cutoff.max(delete_cutoff(
            state.delete_clock.max(fence_through.unwrap_or(0)),
        ));
        state.delete_authorizations.clear();
        let bytes = encode(&state).map_err(EnrollmentError::Journal)?;
        let marker = Marker::record(&state, &bytes, cutoff);
        enrolled.establish(identity_path)?;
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

    pub fn open(
        enrollment: &Enrollment,
        identity: &Identity,
        identity_path: &Path,
    ) -> Result<Self, EnrollmentError> {
        let path = &enrollment.state_file;
        let marker_path = path.with_added_extension("enrollment");
        if !path.try_exists().map_err(EnrollmentError::Journal)? {
            return Err(EnrollmentError::MissingJournal);
        }
        let (lock, _) = Self::lock(path)?;
        let marker = Self::required_marker(enrollment, identity, identity_path)?;
        let state = Self::checked_state(enrollment, identity, &marker)?;
        Ok(Self {
            path: path.clone(),
            marker_path,
            identity_path: identity_path.to_owned(),
            delete_not_before: marker.delete_not_before,
            _lock: lock,
            state,
            healthy: true,
        })
    }

    fn lock(path: &Path) -> Result<(File, bool), EnrollmentError> {
        let lock_path = path.with_added_extension("lock");
        let mut lock_options = OpenOptions::new();
        lock_options.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            lock_options.mode(0o600);
        }
        let (lock, created) = match lock_options.create_new(true).open(&lock_path) {
            Ok(lock) => (lock, true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (
                lock_options
                    .create_new(false)
                    .open(&lock_path)
                    .map_err(EnrollmentError::Journal)?,
                false,
            ),
            Err(error) => return Err(EnrollmentError::Journal(error)),
        };
        let locked = fs2::FileExt::try_lock_exclusive(&lock);
        // A test that starts a program shares its open files with it for a moment, and with them
        // the locks that other tests just gave back.
        #[cfg(test)]
        let locked = (0..200).fold(locked, |locked, _| {
            locked.or_else(|_| {
                std::thread::sleep(std::time::Duration::from_millis(5));
                fs2::FileExt::try_lock_exclusive(&lock)
            })
        });
        locked.map_err(EnrollmentError::Journal)?;
        Ok((lock, created))
    }

    pub fn check(
        enrollment: &Enrollment,
        identity: &Identity,
        identity_path: &Path,
    ) -> Result<State, EnrollmentError> {
        let marker = Self::required_marker(enrollment, identity, identity_path)?;
        Self::checked_state(enrollment, identity, &marker)
    }

    fn required_marker(
        enrollment: &Enrollment,
        identity: &Identity,
        identity_path: &Path,
    ) -> Result<Marker, EnrollmentError> {
        if !EnrollmentIdentity::new(enrollment, identity).exists(identity_path)? {
            return Err(EnrollmentError::MissingIdentity);
        }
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
                .is_ok_and(|info| info.is_file())
            && self
                .identity_path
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
            || !authorization_fresh(issued, expires, now)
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
            state.delete_clock = now.max(issued);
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

fn delete_cutoff(clock: u64) -> u64 {
    clock + AUTHORIZATION_CLOCK_SKEW + 1
}

fn journal_error(error: io::Error) -> EnrollmentError {
    if error.kind() == io::ErrorKind::NotFound {
        EnrollmentError::MissingJournal
    } else {
        EnrollmentError::Journal(error)
    }
}

pub(super) fn read(path: &Path) -> Result<Vec<u8>, EnrollmentError> {
    let mut bytes = Vec::new();
    open_journal(path)?
        .take(MAX_STATE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(EnrollmentError::Journal)?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(EnrollmentError::Invalid);
    }
    Ok(bytes)
}

pub(super) fn open_journal(path: &Path) -> Result<io::BufReader<File>, EnrollmentError> {
    if !path.symlink_metadata().map_err(journal_error)?.is_file() {
        return Err(EnrollmentError::Invalid);
    }
    File::open(path)
        .map(io::BufReader::new)
        .map_err(journal_error)
}

pub(super) fn encode(record: &impl Serialize) -> io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(record)?;
    if bytes.len() >= MAX_STATE_BYTES {
        return Err(io::Error::other("hosted state journal is full"));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

pub(super) fn write(path: &Path, bytes: &[u8], initialize: bool) -> io::Result<()> {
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

    async fn initialize(
        enrollment: &Enrollment,
        identity: &Identity,
        anchor: &Path,
        pinned: bool,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        StateFile::initialize(
            enrollment,
            identity,
            anchor,
            pinned,
            false,
            now,
            async || Ok(0),
        )
        .await
    }

    #[tokio::test]
    async fn total_host_loss_requires_off_host_recovery_approval_even_with_the_original_pin() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("identity.json");
        let path = dir.path().join("hosted-state.json");
        let backup = dir.path().join("backup.json");
        let (enrollment, identity) = fixture(&path);
        initialize(&enrollment, &identity, &anchor, true, 90)
            .await
            .unwrap();
        fs::copy(&path, &backup).unwrap();
        for file in [
            &path,
            &path.with_added_extension("enrollment"),
            &path.with_added_extension("lock"),
            &anchor,
        ] {
            fs::remove_file(file).unwrap();
        }

        // Both the independently pinned trust and the backup may survive off-host.
        // Only the remote approval can authorize a new journal once local continuity is gone.
        for re_enroll in [false, true] {
            let result = StateFile::initialize(
                &enrollment,
                &identity,
                &anchor,
                true,
                re_enroll,
                95,
                async || Err(EnrollmentError::AuthorizationDenied),
            )
            .await;
            assert!(matches!(result, Err(EnrollmentError::AuthorizationDenied)));
            assert!(!path.exists());
            assert!(!anchor.exists());
        }
        assert!(matches!(
            StateFile::recover(&enrollment, &identity, &anchor, &backup, 95, Some(100)),
            Err(EnrollmentError::FullHostLoss)
        ));

        StateFile::initialize(
            &enrollment,
            &identity,
            &anchor,
            true,
            true,
            95,
            async || Ok(110),
        )
        .await
        .unwrap();
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        assert!(
            !journal
                .consume_delete(Uuid::new_v4(), 115, 140, 116)
                .unwrap()
        );
        assert!(
            journal
                .consume_delete(Uuid::new_v4(), 116, 140, 116)
                .unwrap()
        );
        drop(journal);
        // An ordinary upgrade of a healthy installation stays offline-capable.
        StateFile::initialize(
            &enrollment,
            &identity,
            &anchor,
            false,
            false,
            116,
            async || {
                panic!("healthy journal requested a new authorization");
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn recovering_a_backup_taken_before_consumption_fences_outstanding_proofs() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("identity.json");
        let path = dir.path().join("hosted-state.json");
        let backup = dir.path().join("backup.json");
        let (enrollment, identity) = fixture(&path);

        initialize(&enrollment, &identity, &anchor, true, 90)
            .await
            .unwrap();
        fs::copy(&path, &backup).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        let proof = Uuid::new_v4();
        assert!(journal.consume_delete(proof, 105, 130, 100).unwrap());
        fs::remove_file(&path).unwrap();
        assert!(journal.consume_delete(proof, 105, 130, 101).is_err());
        drop(journal);
        assert!(matches!(
            initialize(&enrollment, &identity, &anchor, true, 90).await,
            Err(EnrollmentError::MissingJournal)
        ));
        assert!(!path.exists());

        fs::copy(&backup, &path).unwrap();
        assert!(matches!(
            StateFile::open(&enrollment, &identity, &anchor),
            Err(EnrollmentError::RecoveryRequired)
        ));
        assert!(
            initialize(&enrollment, &identity, &anchor, true, 90)
                .await
                .is_err()
        );

        StateFile::recover(&enrollment, &identity, &anchor, &backup, 101, None).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        assert!(!journal.consume_delete(proof, 105, 130, 107).unwrap());
        assert!(
            !journal
                .consume_delete(Uuid::new_v4(), 110, 130, 111)
                .unwrap()
        );
        assert!(
            journal
                .consume_delete(Uuid::new_v4(), 111, 141, 111)
                .unwrap()
        );
        drop(journal);

        StateFile::recover(&enrollment, &identity, &anchor, &backup, 102, None).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        assert!(
            !journal
                .consume_delete(Uuid::new_v4(), 111, 141, 117)
                .unwrap()
        );
        assert!(
            journal
                .consume_delete(Uuid::new_v4(), 117, 147, 117)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn upgrading_an_unmarked_journal_requires_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("identity.json");
        let path = dir.path().join("hosted-state.json");
        let (enrollment, identity) = fixture(&path);
        initialize(&enrollment, &identity, &anchor, true, 90)
            .await
            .unwrap();
        fs::remove_file(path.with_added_extension("enrollment")).unwrap();
        assert!(matches!(
            StateFile::check(&enrollment, &identity, &anchor),
            Err(EnrollmentError::RecoveryRequired)
        ));
        assert!(
            initialize(&enrollment, &identity, &anchor, true, 90)
                .await
                .is_err()
        );
        StateFile::recover(&enrollment, &identity, &anchor, &path, 101, Some(101)).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        assert!(
            !journal
                .consume_delete(Uuid::new_v4(), 100, 130, 108)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_legacy_journal_lock_is_evidence_of_existing_enrollment() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosted-state.json");
        let anchor = dir.path().join("identity.json");
        let (enrollment, identity) = fixture(&path);
        File::create(path.with_added_extension("lock")).unwrap();
        assert!(matches!(
            initialize(&enrollment, &identity, &anchor, true, 90).await,
            Err(EnrollmentError::RecoveryRequired)
        ));
        assert!(!path.exists());
        assert!(!anchor.exists());
    }

    #[tokio::test]
    async fn loss_of_both_journal_files_requires_fenced_recovery_even_with_the_original_pin() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("identity.json");
        let path = dir.path().join("hosted-state.json");
        let backup = dir.path().join("backup.json");
        let (enrollment, identity) = fixture(&path);

        assert!(matches!(
            initialize(&enrollment, &identity, &anchor, false, 90).await,
            Err(EnrollmentError::InitialPinRequired)
        ));
        initialize(&enrollment, &identity, &anchor, true, 90)
            .await
            .unwrap();
        fs::copy(&path, &backup).unwrap();
        let proof = Uuid::new_v4();
        {
            let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
            assert!(journal.consume_delete(proof, 105, 130, 100).unwrap());
        }
        fs::remove_file(&path).unwrap();
        fs::remove_file(path.with_added_extension("enrollment")).unwrap();

        for pinned in [false, true] {
            assert!(matches!(
                initialize(&enrollment, &identity, &anchor, pinned, 101).await,
                Err(EnrollmentError::RecoveryRequired)
            ));
        }
        assert!(!path.exists());
        assert!(matches!(
            StateFile::recover(&enrollment, &identity, &anchor, &backup, 101, None),
            Err(EnrollmentError::RecoveryCutoffRequired)
        ));
        StateFile::recover(&enrollment, &identity, &anchor, &backup, 101, Some(105)).unwrap();
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        assert!(!journal.consume_delete(proof, 105, 130, 112).unwrap());
        assert!(
            journal
                .consume_delete(Uuid::new_v4(), 111, 141, 112)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn delete_checks_freshness_at_consumption_and_persists_future_issuance() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("identity.json");
        let (enrollment, identity) = fixture(&dir.path().join("hosted-state.json"));
        initialize(&enrollment, &identity, &anchor, true, 90)
            .await
            .unwrap();
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        let proof = Uuid::new_v4();
        assert!(authorization_fresh(105, 130, 100));
        assert!(!journal.consume_delete(proof, 105, 130, 99).unwrap());
        assert!(journal.consume_delete(proof, 105, 130, 100).unwrap());
        drop(journal);

        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        let next = Uuid::new_v4();
        assert!(!journal.consume_delete(next, 103, 130, 99).unwrap());
        assert!(!journal.consume_delete(next, 103, 130, 104).unwrap());
        assert!(journal.consume_delete(next, 103, 130, 105).unwrap());
    }

    #[tokio::test]
    async fn pending_delete_authorization_cannot_be_reused_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("identity.json");
        let (enrollment, identity) = fixture(&dir.path().join("hosted-state.json"));
        initialize(&enrollment, &identity, &anchor, true, 90)
            .await
            .unwrap();
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
        let proof = Uuid::new_v4();
        assert!(journal.consume_delete(proof, 100, 130, 100).unwrap());

        // Only the dispatch authorization has been recorded. There is no runtime receipt.
        drop(journal);
        let mut journal = StateFile::open(&enrollment, &identity, &anchor).unwrap();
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
