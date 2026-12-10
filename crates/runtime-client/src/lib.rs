use async_trait::async_trait;
use serde::{Deserialize, Serialize};

mod hosted;
mod http;
pub use hosted::{HostedCredential, HostedHttp, HostedHttpError};
pub use http::HttpRuntime;

#[cfg(feature = "mock")]
pub mod mock;

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("runtime resource missing")]
    NotFound,
    #[error("runtime conflict")]
    Conflict,
    #[error("runtime sandbox capacity reached")]
    CapacityExceeded,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<serde_json::Value>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Running,
    Paused,
    Dead,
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

#[derive(Debug, Deserialize, Serialize)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[async_trait]
pub trait Runtime: Send + Sync {
    fn contains_credential(&self, _bytes: &[u8]) -> bool {
        false
    }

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
    async fn exec_sandbox(
        &self,
        id: &str,
        argv: &[String],
        timeout_ms: u32,
    ) -> Result<ExecResult, RuntimeError>;
    async fn read_file(&self, id: &str, path: &str) -> Result<Vec<u8>, RuntimeError>;
    async fn write_file(&self, id: &str, path: &str, bytes: Vec<u8>) -> Result<(), RuntimeError>;
    async fn list_profiles(&self) -> Result<Vec<Profile>, RuntimeError>;
}
