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
use pilot_proto::{ErrorCode, Identity, MAX_MESSAGE_BYTES, unix_ms};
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

/// An install with a Paperplanes address answers only the second version of a request, and any
/// other install only the first. The one that does not fit changes nothing.
async fn about_install(params: &Value, id: &Value) -> Result<Value, String> {
    match worker(params.to_string()).await {
        Err(code) if code == "not_found" || code == "invalid_params" => {
            let second = json!({"verb": "v2", "request_id": id, "params": params});
            worker(second.to_string()).await
        }
        answer => answer,
    }
}

/// Whether this server runs the proxy of a Paperplanes address.
pub(super) fn managed_address() -> bool {
    Path::new("/usr/local/bin/paperplanes-caddy").exists()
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
                let params = &command["params"];
                let outcome = if !self.bound(&frame) || frame["session_epoch"] != epoch {
                    Err("invalid_request".to_owned())
                } else if let Some(kind) = verb.strip_prefix("endpoint_") {
                    // The worker checks the parameters and knows which kinds there are.
                    let ask = json!({"verb": "managed", "action": "address", "kind": kind,
                        "request_id": command["id"], "session_nonce": nonce, "params": params});
                    worker(ask.to_string()).await
                } else if matches!(verb, "status" | "remove") && params["verb"] == verb {
                    about_install(params, &command["id"]).await
                } else {
                    Err("invalid_request".to_owned())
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
        let claims = Self::signer_claims(
            trust,
            identity,
            signed_set,
            authorization,
            "pp-datacenter-activate+jwt",
        )?;
        authorization_fresh(
            claims["iat"].as_u64()?,
            claims["exp"].as_u64()?,
            unix_ms() / 1000,
        )
        .then_some(claims)
    }

    /// Check the Console's word about an address: the records it saw, or that the address works
    /// from outside. `kind` keeps the two apart. Only the key that the owner approved for this
    /// counts. The gateway can use the data signers, so they do not.
    pub fn endpoint_claims(
        kind: &str,
        verifier: &Value,
        authorization: &str,
        now_ms: u64,
    ) -> Result<Value, ErrorCode> {
        let claims = verified_claims(authorization, kind, |kid| {
            (verifier["kid"] == kid).then_some(&verifier["public_jwk"])
        })
        .ok_or(ErrorCode::ApprovalInvalid)?;
        let time = |name: &str| claims[name].as_u64().ok_or(ErrorCode::ApprovalInvalid);
        let (issued, expires, now) = (time("iat")?, time("exp")?, now_ms / 1000);
        if authorization_fresh(issued, expires, now) {
            Ok(claims)
        } else if now >= expires && authorization_fresh(issued, expires, issued) {
            Err(ErrorCode::ApprovalExpired)
        } else {
            Err(ErrorCode::ApprovalInvalid)
        }
    }

    /// Whether the key for address checks is none of the keys that this trust document gives
    /// another job.
    pub fn separate_verifier(trust: &[u8], identity: &Identity, verifier: &Value) -> bool {
        let others = || {
            let trust = strict_json(trust)?;
            let enrollment: Enrollment = serde_json::from_value(trust.clone()).ok()?;
            enrollment.validate(identity).ok()?;
            let set = enrollment.signer_claims(&enrollment.initial_signer_set)?;
            let mut keys = vec![(
                trust["trust_root_id"].clone(),
                trust["root_public_jwk"].clone(),
            )];
            for signer in set["signers"].as_array()? {
                keys.push((signer["kid"].clone(), signer["public_jwk"].clone()));
            }
            for (kid, key) in trust["customer_delete_keys"].as_object()? {
                keys.push((json!(kid), key.clone()));
            }
            Some(keys)
        };
        others().is_some_and(|keys| {
            keys.iter().all(|(kid, key)| {
                *kid != verifier["kid"] && key["x"] != verifier["public_jwk"]["x"]
            })
        })
    }

    /// Claims by a data signer of this host, whatever their age.
    fn signer_claims(
        trust: &[u8],
        identity: &Identity,
        signed_set: &str,
        authorization: &str,
        kind: &str,
    ) -> Option<Value> {
        let enrollment: Enrollment = serde_json::from_value(strict_json(trust)?).ok()?;
        enrollment.validate(identity).ok()?;
        if enrollment.signer_version(signed_set)?
            < enrollment.signer_version(&enrollment.initial_signer_set)?
        {
            return None;
        }
        let set = enrollment.signer_claims(signed_set)?;
        let claims = verified_claims(authorization, kind, |kid| {
            set["signers"]
                .as_array()?
                .iter()
                .find(|signer| signer["kid"] == kid)
                .map(|signer| &signer["public_jwk"])
        })?;
        (claims["account_id"] == enrollment.account_id && claims["host_id"] == enrollment.host_id)
            .then_some(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! shared {
        ($file:literal) => {
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../contracts/datacenter-install-v2/",
                $file
            ))
        };
    }

    #[test]
    fn verifies_the_shared_outside_check_exactly() {
        let read = |raw: &str| strict_json(raw.as_bytes()).unwrap();
        let plan = read(shared!("fixtures/install-plan.json"));
        let verifier = &plan["endpoint_verifier"];
        let verify = |request: &Value, now: u64| {
            let authorization = request["authorization"].as_str().unwrap();
            Hosted::endpoint_claims("pp-datacenter-endpoint+jwt", verifier, authorization, now)
        };
        let vectors = read(shared!("vectors.json"));
        let now = vectors["now_ms"].as_u64().unwrap();
        let request = read(shared!("fixtures/endpoint-confirm.json"));
        let expected = read(shared!("fixtures/endpoint-confirm-claims.json"));
        assert_eq!(verify(&request, now), Ok(expected.clone()));
        assert_eq!(
            verify(&request, now + 30_000),
            Err(ErrorCode::ApprovalExpired)
        );
        let negative = vectors["negative_confirmations"].as_array().unwrap();
        assert_eq!(negative.len(), 13);
        for case in negative {
            let name = case["name"].as_str().unwrap();
            let found = verify(&case["request"], now);
            let refused = [
                "too_long",
                "activation_type",
                "hosted_signer",
                "hosted_signer_with_verifier_kid",
                "other_kid",
                "other_signer",
            ];
            if refused.contains(&name) {
                assert_eq!(found, Err(ErrorCode::ApprovalInvalid), "{name}");
            } else {
                // The signature is good. The worker compares these with its own record.
                assert_ne!(found.unwrap(), expected, "{name}");
            }
        }
        // What the Console saw in DNS has a type of its own, so neither message can stand in for
        // the other.
        let records = read(shared!("fixtures/endpoint-published.json"));
        let seen = |kind| {
            let authorization = records["authorization"].as_str().unwrap();
            Hosted::endpoint_claims(kind, verifier, authorization, now)
        };
        let claims = read(shared!("fixtures/endpoint-published-claims.json"));
        assert_eq!(seen("pp-datacenter-dns+jwt"), Ok(claims));
        assert_eq!(
            seen("pp-datacenter-endpoint+jwt"),
            Err(ErrorCode::ApprovalInvalid)
        );
        let trust = read(shared!("fixtures/hosted-trust.json"));
        let identity = Identity {
            account_id: "fixture-account".into(),
            pilot_id: "fixture-managed-pilot".into(),
        };
        let separate = |kid: &str, key: &Value| {
            let verifier = json!({"kid": kid, "public_jwk": key});
            Hosted::separate_verifier(trust.to_string().as_bytes(), &identity, &verifier)
        };
        let own = &verifier["public_jwk"];
        assert!(separate("fixture-endpoint-verifier", own));
        for kid in ["fixture-root", "fixture-signer", "fixture-delete"] {
            assert!(!separate(kid, own), "{kid}");
        }
        for key in [
            &trust["root_public_jwk"],
            &trust["customer_delete_keys"]["fixture-delete"],
        ] {
            assert!(!separate("fixture-endpoint-verifier", key));
        }
    }
}
