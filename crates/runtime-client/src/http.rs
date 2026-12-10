use crate::{
    ExecResult, Health, HealthStatus, Profile, Runtime, RuntimeError, Sandbox, SandboxState,
    SandboxSummary,
};
use async_trait::async_trait;
use pilot_proto::{
    MAX_EXEC_OUTPUT_BYTES, MAX_FILE_BYTES, valid_guest_path, valid_identifier, valid_sandbox_id,
};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode, header::HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, time::Duration};
use url::Url;

const MAX_RUNTIME_BODY: usize = 192 * 1024;
const MAX_ERROR_BODY: usize = 4096;

pub struct HttpRuntime {
    origin: Url,
    client: Client,
    operate: HeaderValue,
    admin: HeaderValue,
}

impl HttpRuntime {
    pub fn new(origin: Url, operate: String, admin: String) -> Result<Self, RuntimeError> {
        if operate == admin {
            return Err(RuntimeError::InvalidResponse);
        }
        let operate = authorization(&operate)?;
        let admin = authorization(&admin)?;
        let client = Self::client()?;
        Ok(Self {
            origin,
            client,
            operate,
            admin,
        })
    }

    fn client() -> Result<Client, RuntimeError> {
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| RuntimeError::Unavailable)
    }

    pub async fn probe_health(origin: &Url) -> Result<Health, RuntimeError> {
        Self::health_at(&Self::client()?, origin).await
    }

    async fn health_at(client: &Client, origin: &Url) -> Result<Health, RuntimeError> {
        let url = origin
            .join("/v0/healthz")
            .map_err(|_| RuntimeError::InvalidResponse)?;
        let response = Self::finish(client.get(url)).await?;
        let wire: HealthWire = decode(response, MAX_RUNTIME_BODY).await?;
        Ok(Health {
            status: wire.status,
            recovery: wire.recovery,
        })
    }

    async fn send<B: Serialize + Sync>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        idempotency_key: Option<&str>,
    ) -> Result<Response, RuntimeError> {
        let mut request = self.request(method, path)?;
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        Self::finish(request).await
    }

    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder, RuntimeError> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| RuntimeError::InvalidResponse)?;
        let token = if method == Method::DELETE {
            &self.admin
        } else {
            &self.operate
        };
        let mut request = self.client.request(method, url);
        if path != "/v0/healthz" {
            request = request.header(reqwest::header::AUTHORIZATION, token.clone());
        }
        Ok(request)
    }

    fn file_request(
        &self,
        method: Method,
        id: &str,
        path: &str,
    ) -> Result<RequestBuilder, RuntimeError> {
        self.clean_identifier(id)?;
        if !valid_guest_path(path) || self.contains_credential(path.as_bytes()) {
            return Err(RuntimeError::InvalidResponse);
        }
        Ok(self
            .request(method, &sandbox_path(id, "/files")?)?
            .query(&[("path", path)]))
    }

    async fn finish(request: RequestBuilder) -> Result<Response, RuntimeError> {
        let response = request
            .send()
            .await
            .map_err(|_| RuntimeError::Unavailable)?;
        match response.status() {
            code if code.is_success() => Ok(response),
            StatusCode::NOT_FOUND => Err(RuntimeError::NotFound),
            StatusCode::CONFLICT => {
                if decode::<ErrorEnvelope>(response, MAX_ERROR_BODY)
                    .await
                    .is_ok_and(|wire| wire.error.code == "capacity_exceeded")
                {
                    Err(RuntimeError::CapacityExceeded)
                } else {
                    Err(RuntimeError::Conflict)
                }
            }
            _ => Err(RuntimeError::Unavailable),
        }
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, RuntimeError> {
        decode(
            self.send(Method::GET, path, None::<&()>, None).await?,
            MAX_RUNTIME_BODY,
        )
        .await
    }

    fn clean_identifier(&self, identifier: &str) -> Result<(), RuntimeError> {
        if !valid_identifier(identifier) || self.contains_credential(identifier.as_bytes()) {
            return Err(RuntimeError::InvalidResponse);
        }
        Ok(())
    }

    fn sandbox(&self, wire: SandboxWire) -> Result<Sandbox, RuntimeError> {
        self.clean_identifier(&wire.id)?;
        if !valid_sandbox_id(&wire.id) {
            return Err(RuntimeError::InvalidResponse);
        }
        self.clean_identifier(&wire.profile_id)?;
        Ok(Sandbox {
            summary: SandboxSummary {
                id: wire.id,
                profile_id: wire.profile_id,
                state: wire.state,
            },
            ignored: wire.labels.contains_key("ppr.ignore"),
        })
    }
}

pub(crate) fn authorization(token: &str) -> Result<HeaderValue, RuntimeError> {
    if token.is_empty() || token.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return Err(RuntimeError::InvalidResponse);
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| RuntimeError::InvalidResponse)?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) async fn decode<T: DeserializeOwned>(
    response: Response,
    limit: usize,
) -> Result<T, RuntimeError> {
    serde_json::from_slice(&read_body(response, limit).await?)
        .map_err(|_| RuntimeError::InvalidResponse)
}

async fn read_body(mut response: Response, limit: usize) -> Result<Vec<u8>, RuntimeError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| RuntimeError::Unavailable)?
    {
        if chunk.len() > limit - bytes.len() {
            return Err(RuntimeError::InvalidResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn sandbox_path(id: &str, suffix: &str) -> Result<String, RuntimeError> {
    if !valid_sandbox_id(id) {
        return Err(RuntimeError::InvalidResponse);
    }
    Ok(format!("/v0/sandboxes/{id}{suffix}"))
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: ErrorWire,
}

#[derive(Deserialize)]
struct ErrorWire {
    code: String,
}

#[derive(Deserialize)]
struct SandboxWire {
    id: String,
    profile_id: String,
    state: SandboxState,
    labels: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct SandboxList {
    items: Vec<SandboxWire>,
}

#[derive(Deserialize)]
struct ProfileWire {
    id: String,
}

#[derive(Deserialize)]
struct ProfileList {
    items: Vec<ProfileWire>,
}

#[derive(Deserialize)]
struct HealthWire {
    status: HealthStatus,
    recovery: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct ExecBody<'a> {
    argv: &'a [String],
    timeout_ms: u32,
}

#[derive(Serialize)]
struct CreateBody<'a> {
    profile_id: &'a str,
}

#[async_trait]
impl Runtime for HttpRuntime {
    fn contains_credential(&self, bytes: &[u8]) -> bool {
        [&self.operate, &self.admin].into_iter().any(|value| {
            let token = &value.as_bytes()[b"Bearer ".len()..];
            bytes.windows(token.len()).any(|window| window == token)
        })
    }

    async fn health(&self) -> Result<Health, RuntimeError> {
        Self::health_at(&self.client, &self.origin).await
    }

    async fn list_sandboxes(&self) -> Result<Vec<Sandbox>, RuntimeError> {
        let wire: SandboxList = self.get("/v0/sandboxes").await?;
        wire.items
            .into_iter()
            .map(|sandbox| self.sandbox(sandbox))
            .collect()
    }

    async fn get_sandbox(&self, id: &str) -> Result<Sandbox, RuntimeError> {
        self.clean_identifier(id)?;
        let wire = self.get(&sandbox_path(id, "")?).await?;
        self.sandbox(wire)
    }

    async fn create_sandbox(
        &self,
        profile_id: &str,
        idempotency_key: &str,
    ) -> Result<Sandbox, RuntimeError> {
        self.clean_identifier(profile_id)?;
        let response = self
            .send(
                Method::POST,
                "/v0/sandboxes",
                Some(&CreateBody { profile_id }),
                Some(idempotency_key),
            )
            .await?;
        self.sandbox(decode(response, MAX_RUNTIME_BODY).await?)
    }

    async fn pause_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.clean_identifier(id)?;
        self.send(
            Method::POST,
            &sandbox_path(id, "/pause")?,
            None::<&()>,
            None,
        )
        .await?;
        Ok(())
    }

    async fn resume_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.clean_identifier(id)?;
        self.send(
            Method::POST,
            &sandbox_path(id, "/resume")?,
            None::<&()>,
            None,
        )
        .await?;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.clean_identifier(id)?;
        self.send(Method::DELETE, &sandbox_path(id, "")?, None::<&()>, None)
            .await?;
        Ok(())
    }

    async fn exec_sandbox(
        &self,
        id: &str,
        argv: &[String],
        timeout_ms: u32,
    ) -> Result<ExecResult, RuntimeError> {
        self.clean_identifier(id)?;
        if argv
            .iter()
            .any(|arg| self.contains_credential(arg.as_bytes()))
        {
            return Err(RuntimeError::InvalidResponse);
        }
        let response = self
            .send(
                Method::POST,
                &sandbox_path(id, "/exec")?,
                Some(&ExecBody { argv, timeout_ms }),
                None,
            )
            .await?;
        let json_limit = MAX_EXEC_OUTPUT_BYTES * 6 + 256;
        let result: ExecResult = decode(response, json_limit).await?;
        if result.stdout.len() + result.stderr.len() > MAX_EXEC_OUTPUT_BYTES
            || self.contains_credential(result.stdout.as_bytes())
            || self.contains_credential(result.stderr.as_bytes())
        {
            return Err(RuntimeError::InvalidResponse);
        }
        Ok(result)
    }

    async fn read_file(&self, id: &str, path: &str) -> Result<Vec<u8>, RuntimeError> {
        let request = self.file_request(Method::GET, id, path)?;
        let bytes = read_body(Self::finish(request).await?, MAX_FILE_BYTES).await?;
        if self.contains_credential(&bytes) {
            return Err(RuntimeError::InvalidResponse);
        }
        Ok(bytes)
    }

    async fn write_file(&self, id: &str, path: &str, bytes: Vec<u8>) -> Result<(), RuntimeError> {
        if bytes.len() > MAX_FILE_BYTES || self.contains_credential(&bytes) {
            return Err(RuntimeError::InvalidResponse);
        }
        let request = self
            .file_request(Method::PUT, id, path)?
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes);
        Self::finish(request).await?;
        Ok(())
    }

    async fn list_profiles(&self) -> Result<Vec<Profile>, RuntimeError> {
        let wire: ProfileList = self.get("/v0/profiles").await?;
        wire.items
            .into_iter()
            .map(|profile| {
                self.clean_identifier(&profile.id)?;
                Ok(Profile { id: profile.id })
            })
            .collect()
    }
}

#[cfg(test)]
mod contract_tests {
    use sha2::{Digest, Sha256};

    #[test]
    fn vendored_openapi_matches_the_pinned_runtime_revision() {
        // Runtime a8f82bff72cde39ed0ecba5dce025278892cac55, contracts/runtime-api/v0/openapi.yaml.
        let contract = include_bytes!("../../../contracts/vendor/runtime-api-v0.yaml");
        assert_eq!(
            format!("{:x}", Sha256::digest(contract)),
            "62a02ff5331b2e7b08c364453e96fef8bac07526c3af1c540243d5696b97e491",
        );
    }
}
