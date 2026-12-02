use async_trait::async_trait;
use serde::{Deserialize, Serialize};

mod http;
pub use http::HttpRuntime;

#[cfg(feature = "mock")]
pub mod mock;

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("runtime resource missing")]
    NotFound,
    #[error("runtime conflict")]
    Conflict,
    #[error("runtime unavailable")]
    Unavailable,
    #[error("invalid runtime response")]
    InvalidResponse,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
}

#[derive(Clone, Debug, Serialize)]
pub struct Health {
    pub status: HealthStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Running,
    Paused,
}

#[derive(Clone, Debug, Serialize)]
pub struct SandboxSummary {
    pub id: String,
    pub profile_id: String,
    pub state: SandboxState,
}

#[derive(Clone, Debug)]
pub struct Sandbox {
    pub summary: SandboxSummary,
    pub ignored: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Profile {
    pub id: String,
}

#[async_trait]
pub trait Runtime: Send + Sync {
    async fn health(&self) -> Result<Health, RuntimeError>;
    async fn list_sandboxes(&self) -> Result<Vec<Sandbox>, RuntimeError>;
    async fn get_sandbox(&self, id: &str) -> Result<Sandbox, RuntimeError>;
    async fn create_sandbox(
        &self,
        profile_id: &str,
        idempotency_key: &str,
    ) -> Result<Sandbox, RuntimeError>;
    async fn pause_sandbox(&self, id: &str) -> Result<(), RuntimeError>;
    async fn resume_sandbox(&self, id: &str) -> Result<(), RuntimeError>;
    async fn delete_sandbox(&self, id: &str) -> Result<(), RuntimeError>;
    async fn list_profiles(&self) -> Result<Vec<Profile>, RuntimeError>;
}
