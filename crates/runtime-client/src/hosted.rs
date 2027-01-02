use crate::{
    RuntimeError,
    http::{authorization, decode},
};
use pilot_proto::{DiskGap, DiskGapReason, ErrorCode};
use reqwest::{Client, Method, StatusCode, header::HeaderValue};
use serde_json::Value;
use std::{net::IpAddr, time::Duration};
use url::Url;

pub enum HostedCredential {
    Lifecycle,
    CustomerDelete,
    TrustAdmin,
}

#[derive(Debug)]
pub enum HostedHttpError {
    Status(StatusCode),
    TypeRefusal(StatusCode, Value),
    /// The runtime itself said that it does not have this sandbox.
    SandboxNotFound,
    /// The runtime refused a wake or delete order for now and did not carry it out,
    /// because the sandbox is being saved or put to sleep.
    SandboxBusy,
    /// The server has no room to wake this sandbox, so it was not woken.
    NoRoomToWake,
    /// The backup storage that has the files of this sandbox did not answer. It is still asleep.
    WakeStorageUnavailable,
    /// Sleep is off on the server, or not possible for this sandbox. Nothing was changed.
    SleepUnavailable,
    /// The sandbox is in use, for the reason that the runtime gave, and stayed awake.
    SandboxInUse(ErrorCode),
    /// The sandbox is awake, so an order to give it up changed nothing.
    SandboxAwake,
    /// The newest backup lacks the last changes, so an order to give the sandbox up changed
    /// nothing.
    SandboxNotBackedUp(DiskGap),
    /// The last backup of a delete needs the confirmation of this copy after a restart.
    BootConfirmationRequired,
    /// The server has given this copy to another one, so a confirmation changed nothing.
    PlacementReleased,
    Transport,
    InvalidResponse,
}

pub struct HostedHttp {
    origin: Url,
    client: Client,
    lifecycle: HeaderValue,
    customer_delete: HeaderValue,
    trust_admin: HeaderValue,
}

/// None if this is another conflict, or says something that this Pilot doesn't know.
fn disk_gap(error: &Value) -> Option<DiskGap> {
    if error["code"] != "sandbox_not_backed_up" {
        return None;
    }
    let captured_at_ms = match error.get("captured_at") {
        None => None,
        Some(at) => {
            let at = time::OffsetDateTime::parse(
                at.as_str()?,
                &time::format_description::well_known::Rfc3339,
            )
            .ok()?;
            Some(u64::try_from(at.unix_timestamp_nanos() / 1_000_000).ok()?)
        }
    };
    let reason = serde_json::from_value(error["reason"].clone()).ok()?;
    let disk_state = match error.get("disk_state") {
        None if reason == DiskGapReason::Unknown => None,
        state => Some(state?.as_str()?.parse().ok()?),
    };
    Some(DiskGap {
        reason,
        captured_at_ms,
        disk_state,
    })
}

impl HostedHttp {
    pub fn new(
        origin: Url,
        lifecycle: &str,
        customer_delete: &str,
        trust_admin: &str,
    ) -> Result<Self, RuntimeError> {
        if origin.scheme() != "http"
            || origin.path() != "/"
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.host().is_some_and(|host| match host {
                url::Host::Ipv4(ip) => IpAddr::from(ip).is_loopback(),
                url::Host::Ipv6(ip) => IpAddr::from(ip).is_loopback(),
                url::Host::Domain(_) => false,
            })
            || lifecycle == customer_delete
            || lifecycle == trust_admin
            || customer_delete == trust_admin
        {
            return Err(RuntimeError::InvalidResponse);
        }
        Ok(Self {
            origin,
            lifecycle: authorization(lifecycle)?,
            customer_delete: authorization(customer_delete)?,
            trust_admin: authorization(trust_admin)?,
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .connect_timeout(Duration::from_secs(2))
                .build()
                .map_err(|_| RuntimeError::Unavailable)?,
        })
    }

    pub async fn send(
        &self,
        method: Method,
        path: &'static str,
        credential: HostedCredential,
        request: &Value,
        timeout: Duration,
    ) -> Result<Value, HostedHttpError> {
        let method_is_type_put = method == Method::PUT && path == "/hosted/v1/types";
        let authorization = match credential {
            HostedCredential::Lifecycle => &self.lifecycle,
            HostedCredential::CustomerDelete => &self.customer_delete,
            HostedCredential::TrustAdmin => &self.trust_admin,
        };
        let mut url = self.origin.clone();
        let (path, query) = path
            .split_once('?')
            .map_or((path, None), |(path, query)| (path, Some(query)));
        url.set_path(path);
        url.set_query(query);
        let response = self
            .client
            .request(method, url)
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .json(request)
            .timeout(timeout)
            .send()
            .await
            .map_err(|_| HostedHttpError::Transport)?;
        if !response.status().is_success() {
            let status = response.status();
            let type_refusal = method_is_type_put
                && (status.is_client_error() || status == StatusCode::SERVICE_UNAVAILABLE);
            let sandbox_lookup = status == StatusCode::NOT_FOUND
                && matches!(
                    path,
                    "/hosted/v1/placements/confirm" | "/hosted/v1/sandboxes/get"
                );
            let sandbox_order = status == StatusCode::SERVICE_UNAVAILABLE
                && matches!(
                    path,
                    "/hosted/v1/sandboxes/wake" | "/hosted/v1/sandboxes/delete"
                );
            let sleep_order = status == StatusCode::CONFLICT
                && matches!(
                    path,
                    "/hosted/v1/sandboxes/sleep" | "/hosted/v1/sleep-policy"
                );
            let release_order =
                status == StatusCode::CONFLICT && path == "/hosted/v1/placements/supersede";
            let named = match (status, path) {
                (StatusCode::CONFLICT, "/hosted/v1/sandboxes/delete") => Some((
                    "waiting_for_boot_confirmation",
                    HostedHttpError::BootConfirmationRequired,
                )),
                (StatusCode::CONFLICT, "/hosted/v1/placements/confirm") => {
                    Some(("placement_released", HostedHttpError::PlacementReleased))
                }
                _ => None,
            };
            if (type_refusal
                || sandbox_lookup
                || sandbox_order
                || sleep_order
                || release_order
                || named.is_some())
                && let Ok(error) = decode::<Value>(response, 4096).await
            {
                if type_refusal {
                    return Err(HostedHttpError::TypeRefusal(status, error));
                }
                if let Some((reason, named)) = named {
                    // Without the reason it is another conflict, and its result is unknown.
                    return Err(
                        if error["code"] == "conflict" && error["reason"] == reason {
                            named
                        } else {
                            HostedHttpError::Status(status)
                        },
                    );
                }
                if release_order {
                    return Err(if error["code"] == "sandbox_awake" {
                        HostedHttpError::SandboxAwake
                    } else if let Some(gap) = disk_gap(&error) {
                        HostedHttpError::SandboxNotBackedUp(gap)
                    } else {
                        HostedHttpError::Status(status)
                    });
                }
                if sleep_order {
                    let in_use = error["reason"]
                        .as_str()
                        .filter(|_| {
                            path == "/hosted/v1/sandboxes/sleep"
                                && error["code"] == "sandbox_in_use"
                        })
                        .and_then(ErrorCode::sandbox_in_use);
                    return Err(if let Some(code) = in_use {
                        HostedHttpError::SandboxInUse(code)
                    } else if error["code"] == "sleep_unavailable" {
                        HostedHttpError::SleepUnavailable
                    } else {
                        HostedHttpError::Status(status)
                    });
                }
                // The runtime uses this code for other reasons too, for example when the
                // server has no room. Those are not about this sandbox.
                if sandbox_order {
                    let busy = error["code"] == "lifecycle_busy"
                        && error["message"]
                            .as_str()
                            .is_some_and(|message| message.starts_with("the sandbox is busy"));
                    let full = path == "/hosted/v1/sandboxes/wake"
                        && error["code"] == "lifecycle_busy"
                        && error["message"] == "not enough room to wake the sandbox";
                    let no_storage = path == "/hosted/v1/sandboxes/wake"
                        && error["code"] == "backup_unavailable";
                    return Err(if busy {
                        HostedHttpError::SandboxBusy
                    } else if full {
                        HostedHttpError::NoRoomToWake
                    } else if no_storage {
                        HostedHttpError::WakeStorageUnavailable
                    } else {
                        HostedHttpError::Status(status)
                    });
                }
                // A missing route has the same code with another message, and a proxy
                // answers with a body of its own.
                if error["code"] == "not_found" && error["message"] == "sandbox not found" {
                    return Err(HostedHttpError::SandboxNotFound);
                }
            }
            return Err(HostedHttpError::Status(status));
        }
        decode(response, pilot_proto::MAX_MESSAGE_BYTES - 512)
            .await
            .map_err(|_| HostedHttpError::InvalidResponse)
    }

    pub fn contains_credential(&self, bytes: &[u8]) -> bool {
        [&self.lifecycle, &self.customer_delete, &self.trust_admin]
            .iter()
            .any(|header| {
                let token = &header.as_bytes()[7..];
                bytes.windows(token.len()).any(|segment| segment == token)
            })
    }
}
