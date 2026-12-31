//! The managed Pilot's side of a data center install.
//!
//! The root install worker owns every decision. This side checks that a frame
//! belongs to the live session, asks the worker, and keeps customer creates
//! closed until that worker accepted an activation for this same session.

use super::{
    Hosted, authorization_fresh,
    enrollment::{Enrollment, verified_claims},
    schema::strict_json,
};
use pilot_link::HostAuthorityChallenge;
use pilot_proto::{Identity, MAX_MESSAGE_BYTES, unix_ms};
use serde_json::{Value, json};
use std::{path::Path, sync::atomic::Ordering, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

const HOST: &str = "/etc/pilot/datacenter-host";
/// Written by the root worker once the disk, guard and services are verified on this boot.
const READY: &str = "/run/pilot-datacenter-ready";
const WORKER: &str = "/run/pilot-datacenter-install.sock";

pub(super) fn managed() -> bool {
    Path::new(HOST).exists()
}

/// One request to the root install worker over its local socket.
async fn worker(request: String) -> Result<Value, String> {
    let ask = async {
        let mut stream = UnixStream::connect(WORKER).await?;
        stream.write_all(request.as_bytes()).await?;
        stream.shutdown().await?;
        let mut bytes = Vec::new();
        stream
            .take(MAX_MESSAGE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        Ok::<_, std::io::Error>(bytes)
    };
    let bytes = timeout(Duration::from_secs(10), ask)
        .await
        .map_err(|_| "deadline_exceeded")?
        .map_err(|_| "runtime_unavailable")?;
    let reply: Value = strict_json(&bytes).ok_or("result_unavailable")?;
    match (&reply["result"]["Ok"], reply["result"]["Err"].as_str()) {
        (_, Some(code)) => Err(code.to_owned()),
        (Value::Null, None) => Err("result_unavailable".into()),
        (value, None) => Ok(value.clone()),
    }
}

impl Hosted {
    pub(crate) fn datacenter_host(&self) -> bool {
        self.datacenter
    }

    /// Reconciliation reopens an ordinary host. A data center host also needs
    /// the worker's checks on this boot and an activation on this session.
    pub(super) fn datacenter_open(&self, epoch: u64) -> bool {
        !self.datacenter
            || (Path::new(READY).exists() && self.activated_epoch.load(Ordering::Acquire) == epoch)
    }

    pub(crate) async fn datacenter_frame(
        &self,
        text: &str,
        epoch: u64,
        nonce: &str,
        reconciled: bool,
    ) -> Option<Value> {
        let frame = strict_json(text.as_bytes())?;
        match frame["type"].as_str()? {
            "host.authority.challenge" if reconciled => {
                let request: HostAuthorityChallenge = serde_json::from_str(text).ok()?;
                let evidence = strict_json(request.body.as_bytes())?;
                if !self.bound(&evidence)
                    || evidence["session_epoch"] != epoch
                    || evidence["session_nonce"] != nonce
                {
                    return None;
                }
                // The worker compares the evidence to its own completion record
                // and remembers this request ID before anything is signed.
                let ask = json!({"verb": "managed", "action": "prove",
                    "request_id": request.request_id, "body": request.body});
                worker(ask.to_string()).await.ok()?;
                self.authority.activation_proof(&request)
            }
            "host.datacenter.activate.v1" if reconciled && frame["session_epoch"] == epoch => {
                let ask = json!({"verb": "managed", "action": "activate",
                    "session_epoch": epoch, "session_nonce": nonce,
                    "signed_set": self.active_signer_set()?,
                    "authorization": frame["authorization"]});
                let status = worker(ask.to_string()).await.ok()?;
                self.activated_epoch.store(epoch, Ordering::Release);
                Some(json!({
                    "type": "host.datacenter.activated.v1", "session_epoch": epoch,
                    "operation_id": status["operation_id"],
                    "plan_sha256": status["plan_sha256"], "seq": status["seq"],
                }))
            }
            "host.operation.request.v2" => {
                let command = &frame["command"];
                let verb = command["kind"].as_str()?.strip_prefix("datacenter_")?;
                let outcome = if !self.bound(&frame)
                    || frame["session_epoch"] != epoch
                    || !matches!(verb, "status" | "remove")
                    || command["params"]["verb"] != verb
                {
                    Err("invalid_request".to_owned())
                } else {
                    worker(command["params"].to_string()).await
                };
                let mut response = json!({
                    "type": "host.operation.response.v2", "session_epoch": epoch,
                    "host_id": self.enrollment.host_id, "id": command["id"],
                });
                match outcome {
                    Ok(result) => {
                        response["disposition"] = json!("accepted");
                        response["result"] = result;
                    }
                    Err(code) => {
                        response["disposition"] = json!("rejected");
                        response["code"] = json!(code);
                    }
                }
                Some(response)
            }
            "host.operation.datacenter.receipt.v1"
                if self.bound(&frame) && frame["session_epoch"] == epoch =>
            {
                let ask = json!({"verb": "managed", "action": "receipt", "receipt": frame});
                match worker(ask.to_string()).await {
                    Ok(_) => self.authority.receipt_saved(&frame),
                    Err(code) => {
                        tracing::warn!(%code, "data center removal receipt was not recorded");
                        None
                    }
                }
            }
            _ => None,
        }
    }

    /// Check an activation acknowledgment against the account's pinned trust root.
    pub fn activation_claims(
        trust: &[u8],
        identity: &Identity,
        signed_set: &str,
        authorization: &str,
    ) -> Option<Value> {
        let enrollment: Enrollment = serde_json::from_value(strict_json(trust)?).ok()?;
        enrollment.validate(identity).ok()?;
        if enrollment.signer_version(signed_set)?
            < enrollment.signer_version(&enrollment.initial_signer_set)?
        {
            return None;
        }
        let set = enrollment.signer_claims(signed_set)?;
        let claims = verified_claims(authorization, "pp-datacenter-activate+jwt", |kid| {
            set["signers"]
                .as_array()?
                .iter()
                .find(|signer| signer["kid"] == kid)
                .map(|signer| &signer["public_jwk"])
        })?;
        (claims["account_id"] == enrollment.account_id
            && claims["host_id"] == enrollment.host_id
            && authorization_fresh(
                claims["iat"].as_u64()?,
                claims["exp"].as_u64()?,
                unix_ms() / 1000,
            ))
        .then_some(claims)
    }
}
