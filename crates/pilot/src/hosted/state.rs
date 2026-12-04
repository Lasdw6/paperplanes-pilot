use super::{
    enrollment::{Enrollment, EnrollmentError},
    schema::valid,
};
use pilot_proto::{Identity, MAX_SAFE_JSON_INTEGER};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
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
            Ok(bytes) if bytes.len() <= 16 * 1024 => {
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
    serde_json::to_writer(&mut staged, state)?;
    staged.write_all(b"\n")?;
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}
