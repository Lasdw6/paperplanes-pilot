use crate::{
    Health, HealthStatus, Profile, Runtime, RuntimeError, Sandbox, SandboxState, SandboxSummary,
};
use async_trait::async_trait;
use std::{collections::BTreeMap, sync::Mutex};

#[derive(Default)]
pub struct MockRuntime {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    sandboxes: BTreeMap<String, Sandbox>,
    next_id: u64,
    created: BTreeMap<String, Sandbox>,
}

impl MockRuntime {
    pub fn insert(&self, sandbox: Sandbox) {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .insert(sandbox.summary.id.clone(), sandbox);
    }

    fn set_state(&self, id: &str, state: SandboxState) -> Result<(), RuntimeError> {
        let mut store = self.state.lock().unwrap();
        let sandbox = store.sandboxes.get_mut(id).ok_or(RuntimeError::NotFound)?;
        sandbox.summary.state = state;
        Ok(())
    }
}

#[async_trait]
impl Runtime for MockRuntime {
    async fn health(&self) -> Result<Health, RuntimeError> {
        Ok(Health {
            status: HealthStatus::Ok,
            recovery: None,
        })
    }

    async fn list_sandboxes(&self) -> Result<Vec<Sandbox>, RuntimeError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .sandboxes
            .values()
            .cloned()
            .collect())
    }

    async fn get_sandbox(&self, id: &str) -> Result<Sandbox, RuntimeError> {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .get(id)
            .cloned()
            .ok_or(RuntimeError::NotFound)
    }

    async fn create_sandbox(
        &self,
        profile_id: &str,
        idempotency_key: &str,
    ) -> Result<Sandbox, RuntimeError> {
        let mut store = self.state.lock().unwrap();
        if let Some(existing) = store.created.get(idempotency_key) {
            if existing.summary.profile_id != profile_id {
                return Err(RuntimeError::Conflict);
            }
            return Ok(existing.clone());
        }
        let id = loop {
            store.next_id += 1;
            let id = format!("00000000-0000-0000-0000-{:012x}", store.next_id);
            if !store.sandboxes.contains_key(&id) {
                break id;
            }
        };
        let sandbox = Sandbox {
            summary: SandboxSummary {
                id: id.clone(),
                profile_id: profile_id.into(),
                state: SandboxState::Running,
            },
            ignored: false,
        };
        store.sandboxes.insert(id, sandbox.clone());
        store
            .created
            .insert(idempotency_key.into(), sandbox.clone());
        Ok(sandbox)
    }

    async fn pause_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.set_state(id, SandboxState::Paused)
    }

    async fn resume_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.set_state(id, SandboxState::Running)
    }

    async fn delete_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .remove(id)
            .map(|_| ())
            .ok_or(RuntimeError::NotFound)
    }

    async fn exec_sandbox(
        &self,
        _id: &str,
        _argv: &[String],
        _timeout_ms: u32,
    ) -> Result<crate::ExecResult, RuntimeError> {
        Err(RuntimeError::Unavailable)
    }

    async fn read_file(&self, _id: &str, _path: &str) -> Result<Vec<u8>, RuntimeError> {
        Err(RuntimeError::Unavailable)
    }

    async fn write_file(
        &self,
        _id: &str,
        _path: &str,
        _bytes: Vec<u8>,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::Unavailable)
    }

    async fn list_profiles(&self) -> Result<Vec<Profile>, RuntimeError> {
        Ok(vec![Profile { id: "agent".into() }])
    }
}
