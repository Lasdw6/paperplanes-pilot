use crate::{
    Health, HealthStatus, Profile, Runtime, RuntimeError, Sandbox, SandboxState, SandboxSummary,
};
use async_trait::async_trait;
use pilot_proto::{valid_identifier, valid_sandbox_id};
use reqwest::{Client, Method, Response, StatusCode, header::HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, time::Duration};
use url::Url;

const MAX_RUNTIME_BODY: usize = 192 * 1024;

pub struct HttpRuntime {
    origin: Url,
    client: Client,
    authorization: HeaderValue,
}

impl HttpRuntime {
    pub fn new(origin: Url, token: String) -> Result<Self, RuntimeError> {
        if token.is_empty() || token.bytes().any(|byte| !byte.is_ascii_graphic()) {
            return Err(RuntimeError::InvalidResponse);
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| RuntimeError::InvalidResponse)?;
        authorization.set_sensitive(true);
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| RuntimeError::Unavailable)?;
        Ok(Self {
            origin,
            client,
            authorization,
        })
    }

    async fn send<B: Serialize + Sync>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        idempotency_key: Option<&str>,
    ) -> Result<Response, RuntimeError> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| RuntimeError::InvalidResponse)?;
        let mut request = self.client.request(method, url);
        if path != "/v0/healthz" {
            request = request.header(reqwest::header::AUTHORIZATION, self.authorization.clone());
        }
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|_| RuntimeError::Unavailable)?;
        match response.status() {
            code if code.is_success() => Ok(response),
            StatusCode::NOT_FOUND => Err(RuntimeError::NotFound),
            StatusCode::CONFLICT => Err(RuntimeError::Conflict),
            _ => Err(RuntimeError::Unavailable),
        }
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, RuntimeError> {
        decode(self.send(Method::GET, path, None::<&()>, None).await?).await
    }

    fn clean_identifier(&self, identifier: &str) -> Result<(), RuntimeError> {
        let authorization = self.authorization.to_str().expect("constructed from ASCII");
        let token = authorization
            .strip_prefix("Bearer ")
            .expect("constructed with scheme");
        if !valid_identifier(identifier) || identifier.contains(token) {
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

async fn decode<T: DeserializeOwned>(mut response: Response) -> Result<T, RuntimeError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| RuntimeError::Unavailable)?
    {
        if chunk.len() > MAX_RUNTIME_BODY - bytes.len() {
            return Err(RuntimeError::InvalidResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidResponse)
}

fn sandbox_path(id: &str, suffix: &str) -> Result<String, RuntimeError> {
    if !valid_sandbox_id(id) {
        return Err(RuntimeError::InvalidResponse);
    }
    Ok(format!("/v0/sandboxes/{id}{suffix}"))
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
}

#[derive(Serialize)]
struct CreateBody<'a> {
    profile_id: &'a str,
}

#[async_trait]
impl Runtime for HttpRuntime {
    async fn health(&self) -> Result<Health, RuntimeError> {
        let wire: HealthWire = self.get("/v0/healthz").await?;
        Ok(Health {
            status: wire.status,
        })
    }

    async fn list_sandboxes(&self) -> Result<Vec<Sandbox>, RuntimeError> {
        let wire: SandboxList = self.get("/v0/sandboxes").await?;
        wire.items
            .into_iter()
            .map(|sandbox| self.sandbox(sandbox))
            .collect()
    }

    async fn get_sandbox(&self, id: &str) -> Result<Sandbox, RuntimeError> {
        let wire = self.get(&sandbox_path(id, "")?).await?;
        self.sandbox(wire)
    }

    async fn create_sandbox(
        &self,
        profile_id: &str,
        idempotency_key: &str,
    ) -> Result<Sandbox, RuntimeError> {
        let response = self
            .send(
                Method::POST,
                "/v0/sandboxes",
                Some(&CreateBody { profile_id }),
                Some(idempotency_key),
            )
            .await?;
        self.sandbox(decode(response).await?)
    }

    async fn pause_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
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
        self.send(Method::DELETE, &sandbox_path(id, "")?, None::<&()>, None)
            .await?;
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
