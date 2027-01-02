use super::*;

pub(super) const OP_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Clone, Copy)]
pub(super) enum Operation {
    SleepPolicy,
    Sleep,
    Wake,
}

impl Operation {
    pub(super) fn from_op(op: HostedOp) -> Option<Self> {
        match op {
            HostedOp::SleepPolicy => Some(Self::SleepPolicy),
            HostedOp::Sleep => Some(Self::Sleep),
            HostedOp::Wake => Some(Self::Wake),
            _ => None,
        }
    }

    fn contract(self) -> (&'static str, &'static str, Method, &'static str) {
        match self {
            Self::SleepPolicy => (
                "SleepPolicyRequest",
                "SleepPolicyResponse",
                Method::PUT,
                "/hosted/v1/sleep-policy",
            ),
            Self::Sleep => (
                "SleepRequest",
                "SleepResponse",
                Method::POST,
                "/hosted/v1/sandboxes/sleep",
            ),
            Self::Wake => (
                "WakeRequest",
                "WakeResponse",
                Method::POST,
                "/hosted/v1/sandboxes/wake",
            ),
        }
    }

    fn matches_result(self, params: &Value, result: &Value) -> bool {
        match self {
            Self::SleepPolicy => {
                let policy = &params["policy"];
                [
                    "enabled",
                    "idle_seconds",
                    "allow_background",
                    "allow_connections",
                    "max_sleep_seconds",
                ]
                .into_iter()
                .all(|key| result[key] == policy[key])
            }
            Self::Sleep => result["generation"] == params["target"]["generation"],
            Self::Wake => {
                let id = |value: &Value| uuid::Uuid::parse_str(value.as_str()?).ok();
                id(&result["sandbox"]["id"]).is_some()
                    && id(&result["sandbox"]["id"]) == id(&params["target"]["sandbox_id"])
            }
        }
    }
}

impl Hosted {
    /// The Console decides whether it uses this. It needs the placement orders too.
    pub(super) fn power_enabled(&self) -> bool {
        let features = self.types.features();
        features.power && features.placement_boot.is_some()
    }

    pub(super) async fn execute_power(
        &self,
        operation: Operation,
        wire: &Value,
        budget: Budget,
        cancelled: impl FnOnce() -> bool,
        legacy: &impl Runtime,
        audit_dispatch: impl FnOnce(Option<String>) -> Result<(), ErrorCode>,
    ) -> HostedOutcome {
        if !self.power_enabled() {
            return Err((ErrorCode::UnsupportedOp, false));
        }
        let (request_schema, response_schema, method, path) = operation.contract();
        if !valid(request_schema, wire) {
            return Err((ErrorCode::InvalidParams, false));
        }
        let body = &wire["params"];
        let identity = if matches!(operation, Operation::SleepPolicy) {
            body
        } else {
            &body["target"]
        };
        if !self.bound(identity) {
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
                method,
                path,
                HostedCredential::Lifecycle,
                body,
                budget.remaining()?,
            )
            .await
            .map_err(mutation_failure)?;
        let response = json!({
            "type": "hosted.response", "op": wire["op"], "id": wire["id"],
            "session_epoch": wire["session_epoch"], "status": "ok", "result": result,
        });
        if !valid(response_schema, &response)
            || !operation.matches_result(body, &result)
            || serde_json::to_vec(&result).is_ok_and(|bytes| {
                self.runtime.contains_credential(&bytes) || legacy.contains_credential(&bytes)
            })
        {
            return Err((ErrorCode::ResultUnavailable, true));
        }
        if matches!(operation, Operation::Wake) {
            // The runtime wake receipt is a standalone sandbox shape with no generation.
            self.check_live_target(&body["target"], &budget).await?;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_results_match_the_requested_sandbox_or_policy() {
        let policy = json!({"policy": {
            "enabled": false, "idle_seconds": 60, "allow_background": false,
            "allow_connections": false, "max_sleep_seconds": 300,
        }});
        let mut result = json!({
            "enabled": false, "allow_background": false, "allow_connections": false,
            "idle_seconds": 60, "max_sleep_seconds": 300,
        });
        assert!(Operation::SleepPolicy.matches_result(&policy, &result));
        result["allow_connections"] = json!(true);
        assert!(!Operation::SleepPolicy.matches_result(&policy, &result));

        let target = json!({"target": {
            "sandbox_id":"00000000-0000-4000-8000-000000000001", "generation":2,
        }});
        assert!(Operation::Sleep.matches_result(&target, &json!({"generation":2})));
        assert!(!Operation::Sleep.matches_result(&target, &json!({"generation":1})));
        assert!(Operation::Wake.matches_result(
            &target,
            &json!({
                "sandbox":{"id":"00000000-0000-4000-8000-000000000001"}
            })
        ));
        assert!(!Operation::Wake.matches_result(
            &target,
            &json!({
                "sandbox":{"id":"00000000-0000-4000-8000-000000000002"}
            })
        ));
    }
    #[tokio::test]
    async fn wake_checks_live_generation_and_incomplete_policy_never_dispatches() {
        use super::super::placement::relay_tests::{Relay, fixture_entry, release_features};
        use super::super::types::tests::fake_runtime_requests;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let relay = Relay::new(&listener).await;
        let hosted = relay.open();
        let wake = fixture_entry("power", "WakeRequest");
        let waking = fixture_entry("power", "WakeResponse")["result"].clone();
        let sandbox = json!({
            "target": wake["params"]["target"], "profile_id":"agent","profile_revision":"rev-1",
            "revision": 8, "state":"running", "metadata":{}, "data_origin":"https://dest.example",
            "observed_at":"2026-12-28T15:00:00Z",
            "lease":{"ready_at":"2026-12-28T14:00:00Z", "expires_at":"2026-12-28T16:00:00Z",
                "maximum_expires_at":"2026-12-28T16:05:00Z"}
        });
        let mut other_generation = sandbox.clone();
        other_generation["target"]["generation"] = json!(1);
        let fake = tokio::spawn(fake_runtime_requests(
            listener,
            vec![
                (
                    "GET",
                    "/hosted/v1/features?placement=1",
                    200,
                    release_features("00000000-0000-4000-8000-000000000003"),
                ),
                ("POST", "/hosted/v1/sandboxes/wake", 200, waking.clone()),
                ("POST", "/hosted/v1/sandboxes/get", 200, other_generation),
                ("POST", "/hosted/v1/sandboxes/wake", 200, waking.clone()),
                ("POST", "/hosted/v1/sandboxes/get", 200, sandbox),
            ],
        ));
        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await;
        async fn send(
            hosted: &Hosted,
            legacy: &impl Runtime,
            operation: Operation,
            wire: &Value,
        ) -> HostedOutcome {
            hosted
                .execute_power(
                    operation,
                    wire,
                    Budget::new(&Value::Null, unix_ms(), Instant::now(), RPC_TIMEOUT),
                    || false,
                    legacy,
                    |_| Ok(()),
                )
                .await
        }

        let policy = fixture_entry("power", "SleepPolicyRequest");
        for flag in ["enabled", "allow_background", "allow_connections"] {
            let mut incomplete = policy.clone();
            incomplete["params"]["policy"]
                .as_object_mut()
                .unwrap()
                .remove(flag);
            assert_eq!(
                send(&hosted, &relay.legacy, Operation::SleepPolicy, &incomplete).await,
                Err((ErrorCode::InvalidParams, false))
            );
        }
        assert_eq!(
            send(&hosted, &relay.legacy, Operation::Wake, &wake).await,
            Err((ErrorCode::ResultUnavailable, true))
        );
        assert_eq!(
            send(&hosted, &relay.legacy, Operation::Wake, &wake).await,
            Ok(waking)
        );
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn a_refused_wake_is_reported_as_not_woken_and_the_order_is_not_repeated() {
        use super::super::placement::relay_tests::{Relay, fixture_entry, release_features};
        use super::super::types::tests::fake_runtime_requests;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let relay = Relay::new(&listener).await;
        let hosted = relay.open();
        let wake = fixture_entry("power", "WakeRequest");
        let refusal = |code: &str, message: &str| json!({"code": code, "message": message});
        let answers = [
            (
                503,
                refusal(
                    "lifecycle_busy",
                    "the sandbox is busy with a backup or a sleep; try again shortly",
                ),
                (ErrorCode::Busy, false),
            ),
            (
                503,
                refusal("lifecycle_busy", "not enough room to wake the sandbox"),
                (ErrorCode::RuntimeCapacityExceeded, false),
            ),
            (
                503,
                refusal(
                    "backup_unavailable",
                    "the backup storage of this sandbox did not answer",
                ),
                (ErrorCode::BackupUnavailable, false),
            ),
            // These do not say that this sandbox was left alone.
            (
                503,
                refusal("service_unavailable", "the sandbox is busy"),
                (ErrorCode::RuntimeUnavailable, true),
            ),
            (
                409,
                refusal("conflict", "hosted operation conflicts with local state"),
                (ErrorCode::RuntimeConflict, true),
            ),
        ];
        // The server accepts one request per answer, so a repeated order would fail here.
        let mut requests = vec![(
            "GET",
            "/hosted/v1/features?placement=1",
            200,
            release_features("00000000-0000-4000-8000-000000000003"),
        )];
        requests.extend(
            answers.iter().map(|(status, body, _)| {
                ("POST", "/hosted/v1/sandboxes/wake", *status, body.clone())
            }),
        );
        let fake = tokio::spawn(fake_runtime_requests(listener, requests));
        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await;
        for (status, body, expected) in answers {
            let outcome = hosted
                .execute_power(
                    Operation::Wake,
                    &wake,
                    Budget::new(&Value::Null, unix_ms(), Instant::now(), RPC_TIMEOUT),
                    || false,
                    &relay.legacy,
                    |_| Ok(()),
                )
                .await;
            assert_eq!(outcome, Err(expected), "{status} {body}");
            // What the Console receives.
            let request: HostedRequest = serde_json::from_value(wake.clone()).unwrap();
            let response = request.response(outcome);
            let dispatch = if expected.1 {
                "outcome_unknown"
            } else {
                "not_dispatched"
            };
            assert_eq!(response["status"], "error");
            assert_eq!(
                response["code"],
                match expected.0 {
                    ErrorCode::Busy => json!("busy"),
                    ErrorCode::RuntimeCapacityExceeded => json!("runtime_capacity_exceeded"),
                    code => json!(code),
                }
            );
            assert_eq!(response["dispatch"], dispatch, "{status} {body}");
            assert!(valid("PowerErrorResponse", &response), "{response}");
        }
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn refused_sleep_is_reported_as_known_and_other_conflicts_are_not() {
        use super::super::placement::relay_tests::{Relay, fixture_entry, release_features};
        use super::super::types::tests::fake_runtime_requests;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let relay = Relay::new(&listener).await;
        let hosted = relay.open();
        let orders = [
            (Operation::Sleep, "SleepRequest"),
            (Operation::SleepPolicy, "SleepPolicyRequest"),
        ];
        let refusals = [
            (
                "sleep_unavailable",
                (ErrorCode::SleepUnavailable, false),
                ("sleep_unavailable", "not_dispatched"),
            ),
            (
                "conflict",
                (ErrorCode::RuntimeConflict, true),
                ("runtime_conflict", "outcome_unknown"),
            ),
        ];
        let mut requests = vec![(
            "GET",
            "/hosted/v1/features?placement=1",
            200,
            release_features("00000000-0000-4000-8000-000000000003"),
        )];
        for (operation, _) in orders {
            for (code, ..) in refusals {
                let (_, _, method, path) = operation.contract();
                let method = if method == Method::PUT { "PUT" } else { "POST" };
                requests.push((method, path, 409, json!({"code": code, "message": "no"})));
            }
        }
        let fake = tokio::spawn(fake_runtime_requests(listener, requests));
        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await;
        for (operation, schema) in orders {
            let wire = fixture_entry("power", schema);
            for (_, expected, (code, dispatch)) in refusals {
                let outcome = hosted
                    .execute_power(
                        operation,
                        &wire,
                        Budget::new(&Value::Null, unix_ms(), Instant::now(), RPC_TIMEOUT),
                        || false,
                        &relay.legacy,
                        |_| Ok(()),
                    )
                    .await;
                assert_eq!(outcome, Err(expected), "{schema}");
                let request: HostedRequest = serde_json::from_value(wire.clone()).unwrap();
                let response = request.response(outcome);
                assert_eq!(response["code"], code);
                assert_eq!(response["dispatch"], dispatch);
                assert!(valid("PowerErrorResponse", &response), "{response}");
            }
        }
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn a_sandbox_in_use_refuses_sleep_with_the_runtimes_reason() {
        use super::super::placement::relay_tests::{Relay, fixture_entry, release_features};
        use super::super::types::tests::fake_runtime_requests;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let relay = Relay::new(&listener).await;
        let hosted = relay.open();
        let known = [
            "background",
            "connections",
            "busy",
            "cpu_busy",
            "activity_unknown",
        ];
        let in_use = |reason: &str| json!({"code":"sandbox_in_use","message":"no","reason":reason});
        let mut requests = vec![(
            "GET",
            "/hosted/v1/features?placement=1",
            200,
            release_features("00000000-0000-4000-8000-000000000003"),
        )];
        let path = "/hosted/v1/sandboxes/sleep";
        for reason in known {
            requests.push(("POST", path, 409, in_use(reason)));
        }
        // A reason from a later runtime, and none at all, stay unknown as before.
        requests.push(("POST", path, 409, in_use("full_moon")));
        requests.push((
            "POST",
            path,
            409,
            json!({"code":"sandbox_in_use","message":"no"}),
        ));
        let fake = tokio::spawn(fake_runtime_requests(listener, requests));
        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await;
        let wire = fixture_entry("power", "SleepRequest");
        for reason in known.map(Some).into_iter().chain([None, None]) {
            let outcome = hosted
                .execute_power(
                    Operation::Sleep,
                    &wire,
                    Budget::new(&Value::Null, unix_ms(), Instant::now(), RPC_TIMEOUT),
                    || false,
                    &relay.legacy,
                    |_| Ok(()),
                )
                .await;
            let request: HostedRequest = serde_json::from_value(wire.clone()).unwrap();
            let response = request.response(outcome);
            let (code, dispatch) = match reason {
                Some(_) => ("sandbox_in_use", "not_dispatched"),
                None => ("runtime_conflict", "outcome_unknown"),
            };
            assert_eq!(response["code"], code);
            assert_eq!(response["dispatch"], dispatch);
            assert_eq!(
                response.get("reason"),
                reason.map(|reason| json!(reason)).as_ref()
            );
            assert!(valid("PowerErrorResponse", &response), "{response}");
        }
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn only_a_busy_sandbox_reports_a_delete_as_not_carried_out() {
        use super::super::types::tests::fake_runtime_requests;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime =
            HostedHttp::new(origin, "test-lifecycle", "test-delete", "test-trust").unwrap();
        let answers = [
            (
                503,
                "lifecycle_busy",
                "the sandbox is busy with a backup or a sleep; try again shortly",
                "busy",
                "not_dispatched",
            ),
            // The server accepted this delete and has to finish it.
            (
                503,
                "service_unavailable",
                "hosted result unavailable",
                "runtime_unavailable",
                "outcome_unknown",
            ),
            (
                409,
                "conflict",
                "sandbox is active or changing power state",
                "runtime_unavailable",
                "outcome_unknown",
            ),
            (
                409,
                "conflict",
                "waiting_for_boot_confirmation",
                "boot_confirmation_required",
                "outcome_unknown",
            ),
            (
                409,
                "conflict",
                "placement_released",
                "runtime_unavailable",
                "outcome_unknown",
            ),
        ];
        // The server accepts one request per answer, so a repeated order would fail here.
        let fake = tokio::spawn(fake_runtime_requests(
            listener,
            answers
                .iter()
                .map(|(status, code, message, ..)| {
                    (
                        "POST",
                        "/hosted/v1/sandboxes/delete",
                        *status,
                        json!({"code": code, "message": message, "reason": message}),
                    )
                })
                .collect(),
        ));
        for (status, error, _, code, dispatch) in answers {
            let outcome = forward(&runtime, HostedOp::Delete, &json!({}), RPC_TIMEOUT).await;
            let request: HostedRequest = serde_json::from_value(json!({
                "type": "hosted.request", "session_epoch": 1, "id": "delete-1",
                "op": "runtime.hosted.delete", "params": {},
            }))
            .unwrap();
            let response = request.response(outcome);
            assert_eq!(response["code"], code, "{status} {error}");
            assert_eq!(response["dispatch"], dispatch, "{status} {error}");
            assert!(valid("RpcError", &response));
        }
        fake.await.unwrap();
    }
}
