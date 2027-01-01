use super::*;

/// The runtime waits for its node at most this long before it answers.
pub(super) const OP_TIMEOUT: Duration = Duration::from_secs(60);

struct Route {
    request: Option<&'static str>,
    response: &'static str,
    method: Method,
    path: &'static str,
}

fn route(action: &str) -> Option<Route> {
    let order = |path| Route {
        request: Some("ElasticRequest"),
        response: "ElasticOutcome",
        method: Method::POST,
        path,
    };
    Some(match action {
        "status" => Route {
            request: None,
            response: "ElasticStatus",
            method: Method::GET,
            path: "/hosted/v1/elastic",
        },
        "open" => order("/hosted/v1/elastic/open"),
        "close" => order("/hosted/v1/elastic/close"),
        "retire" => order("/hosted/v1/elastic/retire"),
        "inventory" => Route {
            request: Some("ElasticInventoryRequest"),
            response: "ElasticInventory",
            method: Method::POST,
            path: "/hosted/v1/elastic/inventory",
        },
        _ => return None,
    })
}

impl Hosted {
    /// Passes an order or a question to the local runtime. The runtime checks the signature,
    /// the server and the boot of each order, and signs the receipt that Pilot returns unchanged.
    pub(super) async fn execute_elastic(
        &self,
        params: &Value,
        budget: Budget,
        cancelled: impl FnOnce() -> bool,
        legacy: &impl Runtime,
        audit_dispatch: impl FnOnce(Option<String>) -> Result<(), ErrorCode>,
    ) -> HostedOutcome {
        if !self.types.features().elastic {
            return Err((ErrorCode::UnsupportedOp, false));
        }
        let invalid = (ErrorCode::InvalidParams, false);
        let route = params["action"].as_str().and_then(route).ok_or(invalid)?;
        let body = &params["request"];
        let fields = params.as_object().map_or(0, serde_json::Map::len);
        if fields != 1 + usize::from(route.request.is_some())
            || route.request.is_some_and(|schema| !valid(schema, body))
        {
            return Err(invalid);
        }
        if route.request == Some("ElasticInventoryRequest") && !self.bound(body) {
            return Err((ErrorCode::Forbidden, false));
        }
        budget.remaining()?;
        audit_dispatch(None).map_err(|code| (code, false))?;
        if cancelled() {
            return Err((ErrorCode::Cancelled, false));
        }
        let result = self
            .runtime
            .send(
                route.method,
                route.path,
                HostedCredential::Lifecycle,
                body,
                budget.remaining()?,
            )
            .await
            .map_err(mutation_failure)?;
        if !valid(route.response, &result)
            || (route.request.is_none() && !self.bound(&result))
            || serde_json::to_vec(&result).is_ok_and(|bytes| {
                self.runtime.contains_credential(&bytes) || legacy.contains_credential(&bytes)
            })
        {
            return Err((ErrorCode::ResultUnavailable, true));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::super::placement::relay_tests::{Relay, release_features};
    use super::super::types::tests::fake_runtime_requests;
    use super::*;

    const BOOT: &str = "00000000-0000-4000-8000-000000000003";
    const FEATURES: &str = "/hosted/v1/features?placement=1";

    fn status(host: &str) -> Value {
        json!({
            "account_id": "account", "host_id": host, "boot_id": BOOT, "runtime_instance": BOOT,
            "state": {"admission": "open", "epoch": 2, "lease_deadline": "2026-12-04T20:00:00Z"},
            "disk_at_lease_end": "deleted", "receipt_issuer": "https://dest.example",
            "receipt_key": {"kid": "runtime-session-1", "public_jwk": {
                "kty": "EC", "crv": "P-256", "x": "x".repeat(43), "y": "y".repeat(43)}},
        })
    }

    async fn send(hosted: &Hosted, legacy: &impl Runtime, params: Value) -> HostedOutcome {
        hosted
            .execute_elastic(
                &params,
                Budget::new(&Value::Null, unix_ms(), Instant::now(), RPC_TIMEOUT),
                || false,
                legacy,
                |_| Ok(()),
            )
            .await
    }

    #[tokio::test]
    async fn orders_and_receipts_pass_through_only_to_a_runtime_that_offers_them() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let relay = Relay::new(&listener).await;
        let hosted = relay.open();
        let budget = json!({"deadline_ms": 1, "remaining_ms": 1});
        let jws = format!("e30.e30.{}", "s".repeat(86));
        let order = |action: &str| json!({"action": action, "request": {"signed_order": jws, "budget": budget}});
        let inventory = |host: &str| {
            json!({"action": "inventory", "request": {
                "account_id": "account", "host_id": host, "boot_id": BOOT, "epoch": 3,
                "nonce": "n".repeat(43), "budget": budget,
            }})
        };
        let applied = json!({"result": "applied", "operation_id": "close-1",
            "state": {"admission": "closed", "epoch": 3, "lease_deadline": null}});
        let refused = json!({"result": "refused", "operation_id": "retire-1", "reason": "not_empty",
            "blockers": [{"reason": "a_new_reason", "count": 2}]});
        let receipt = json!({"receipt": jws});
        let mut offered = release_features(BOOT);
        offered["capabilities"]
            .as_array_mut()
            .unwrap()
            .push(json!("hosted.elastic.v1"));
        let fake = tokio::spawn(fake_runtime_requests(
            listener,
            vec![
                ("GET", FEATURES, 200, release_features(BOOT)),
                ("GET", FEATURES, 200, offered),
                ("GET", "/hosted/v1/elastic", 200, status("dest")),
                ("GET", "/hosted/v1/elastic", 200, status("other")),
                ("POST", "/hosted/v1/elastic/open", 200, applied.clone()),
                ("POST", "/hosted/v1/elastic/close", 200, applied.clone()),
                ("POST", "/hosted/v1/elastic/retire", 200, refused.clone()),
                ("POST", "/hosted/v1/elastic/inventory", 200, receipt.clone()),
                (
                    "POST",
                    "/hosted/v1/elastic/inventory",
                    409,
                    json!({"code": "epoch_changed"}),
                ),
                (
                    "POST",
                    "/hosted/v1/elastic/retire",
                    200,
                    json!({"result": "applied"}),
                ),
            ],
        ));
        let offers = |hosted: &Hosted| {
            hosted
                .hello()
                .capabilities
                .contains(&pilot_link::ELASTIC_CAPABILITY)
        };
        let ask = |params| send(&hosted, &relay.legacy, params);
        let unsupported = Err((ErrorCode::UnsupportedOp, false));
        let invalid = Err((ErrorCode::InvalidParams, false));

        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await;
        assert!(!offers(&hosted));
        assert_eq!(ask(json!({"action": "status"})).await, unsupported);
        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await;
        assert!(offers(&hosted));

        // Nothing here reaches the runtime.
        let mut short = order("close");
        short["request"]["signed_order"] = json!("a.b.c");
        for params in [
            json!({}),
            json!({"action": "drain"}),
            json!({"action": "status", "request": {}}),
            json!({"action": "close"}),
            json!({"action": "retire", "request": inventory("dest")["request"]}),
            short,
        ] {
            assert_eq!(ask(params).await, invalid);
        }
        assert_eq!(
            ask(inventory("other")).await,
            Err((ErrorCode::Forbidden, false))
        );

        assert_eq!(ask(json!({"action": "status"})).await, Ok(status("dest")));
        assert_eq!(
            ask(json!({"action": "status"})).await,
            Err((ErrorCode::ResultUnavailable, true))
        );
        assert_eq!(ask(order("open")).await, Ok(applied.clone()));
        assert_eq!(ask(order("close")).await, Ok(applied));
        assert_eq!(ask(order("retire")).await, Ok(refused));
        assert_eq!(ask(inventory("dest")).await, Ok(receipt));
        assert_eq!(
            ask(inventory("dest")).await,
            Err((ErrorCode::RuntimeConflict, true))
        );
        assert_eq!(
            ask(order("retire")).await,
            Err((ErrorCode::ResultUnavailable, true))
        );
        fake.await.unwrap();
    }
}
