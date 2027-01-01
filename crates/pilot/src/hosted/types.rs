use super::*;
use std::collections::BTreeMap;

const PATH: &str = "/hosted/v1/types";
const SLEEP_SPEC: &str = "sandbox-type-spec/v2";
const MAX_WAKE_ARG_BYTES: usize = 8 * 1024;
use super::features::{self, Features, PROBE_TIMEOUT};
const FIRST_CATALOG_RETRY: Duration = Duration::from_millis(100);
const TYPE_SLEEP_PROBE_FAILURE_LIMIT: u8 = 3;
// Inventory normally refreshes every 10 seconds. Keep placement available
// through a transient catalog failure, while leaving admission to the runtime.
const CATALOG_TTL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Types {
    supported: AtomicBool,
    features: Mutex<FeatureProbe>,
    catalog: Mutex<Option<(Instant, Value)>>,
    refresh: AsyncMutex<()>,
}

#[derive(Default)]
struct FeatureProbe {
    features: Features,
    consecutive_failures: u8,
}

impl Types {
    pub(super) fn supported(&self) -> bool {
        self.supported.load(Ordering::Acquire)
    }

    pub(super) fn features(&self) -> Features {
        self.features
            .lock()
            .map(|probe| probe.features)
            .unwrap_or_default()
    }

    pub(super) fn offers_type_sleep(&self) -> bool {
        self.supported() && self.features().type_sleep
    }

    pub(super) async fn probe_features(
        &self,
        runtime: &HostedHttp,
        timeout: Duration,
    ) -> Option<bool> {
        let reply = features::probe(runtime, timeout).await;
        let types_supported = reply.as_ref().map(runtime_supports_types);
        if let Ok(mut probe) = self.features.lock() {
            if let Some(reply) = &reply {
                probe.features = Features::from_runtime(reply);
                probe.features.type_sleep &= types_supported == Some(true);
                probe.consecutive_failures = 0;
            } else {
                probe.features.probe_failed = true;
                probe.consecutive_failures = probe.consecutive_failures.saturating_add(1);
                if probe.consecutive_failures >= TYPE_SLEEP_PROBE_FAILURE_LIMIT {
                    probe.features.type_sleep = false;
                }
            }
        }
        types_supported
    }

    fn cache(&self, catalog: Option<Value>) {
        if let Ok(mut cache) = self.catalog.lock() {
            *cache = catalog.map(|catalog| (Instant::now(), catalog));
        }
    }

    pub(super) async fn list(&self, runtime: &HostedHttp, timeout: Duration) -> HostedOutcome {
        if !self.supported() {
            return Err((ErrorCode::UnsupportedOp, false));
        }
        let deadline = Instant::now() + timeout;
        let mut catalog = match fetch_catalog(runtime, timeout).await {
            Ok(catalog) => catalog,
            Err(error) => {
                if matches!(error, HostedHttpError::Status(StatusCode::NOT_FOUND)) {
                    self.refresh_for(runtime, deadline.saturating_duration_since(Instant::now()))
                        .await;
                }
                return Err((ErrorCode::RuntimeUnavailable, false));
            }
        };
        let current = catalog["types"].as_array_mut().expect("validated catalog");
        for row in current.iter_mut() {
            row.as_object_mut()
                .expect("validated current type")
                .retain(|key, _| {
                    matches!(
                        key.as_str(),
                        "type_id" | "version" | "revision" | "active" | "baseline"
                    )
                });
        }
        current.sort_unstable_by(|a, b| a["type_id"].as_str().cmp(&b["type_id"].as_str()));
        let result = json!({"types": current});
        if serde_json::to_vec(&result).is_ok_and(|bytes| runtime.contains_credential(&bytes)) {
            return Err((ErrorCode::RuntimeUnavailable, false));
        }
        Ok(result)
    }

    pub(super) fn profiles(&self, enrolled: &[Value]) -> Option<Vec<Value>> {
        if !self.supported() {
            return Some(enrolled.to_vec());
        }
        let cache = self.catalog.lock().ok()?;
        let catalog = fresh_catalog(&cache)?;
        let types = catalog["types"].as_array()?;
        if types.is_empty() {
            return Some(enrolled.to_vec());
        }
        let mut profiles: BTreeMap<&str, Value> = enrolled
            .iter()
            .map(|profile| (profile["profile_id"].as_str().unwrap(), profile.clone()))
            .collect();
        for current in types {
            let id = current["type_id"].as_str()?;
            if current["active"] == false {
                profiles.remove(id);
            } else if current["baseline"] != true {
                profiles.insert(id, public_profile(current));
            }
        }
        Some(profiles.into_values().collect())
    }

    pub(super) fn current_for_restore(
        &self,
        enrolled: &[Value],
        id: &str,
        revision: &str,
    ) -> Result<Value, (ErrorCode, bool)> {
        let cache = self
            .catalog
            .lock()
            .map_err(|_| (ErrorCode::Internal, false))?;
        let catalog = fresh_catalog(&cache).ok_or((ErrorCode::RuntimeUnavailable, false))?;
        let current = catalog["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|profile| profile["type_id"] == id);
        if let Some(current) = current {
            if current["revision"] != revision {
                return Err((ErrorCode::Forbidden, false));
            }
            if current["baseline"] != true {
                return Ok(public_profile(current));
            }
        }
        enrolled
            .iter()
            .find(|profile| {
                id == "agent"
                    && profile["profile_id"] == id
                    && profile["profile_revision"] == revision
            })
            .cloned()
            .ok_or((ErrorCode::Forbidden, false))
    }

    pub(super) fn profile(
        &self,
        enrolled: &[Value],
        id: &str,
        revision: &str,
        restoring: bool,
    ) -> Result<Value, (ErrorCode, bool)> {
        let enrolled_profile = enrolled
            .iter()
            .find(|profile| profile["profile_id"] == id && profile["profile_revision"] == revision);
        if self.supported() && restoring {
            let cache = self
                .catalog
                .lock()
                .map_err(|_| (ErrorCode::Internal, false))?;
            let catalog = fresh_catalog(&cache).ok_or((ErrorCode::RuntimeUnavailable, false))?;
            if let Some(retained) = catalog["versions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|profile| profile["type_id"] == id && profile["revision"] == revision)
            {
                return Ok(public_profile(retained));
            }
            return enrolled_profile
                .cloned()
                .ok_or((ErrorCode::Forbidden, false));
        }
        self.profiles(enrolled)
            .ok_or((ErrorCode::RuntimeUnavailable, false))?
            .into_iter()
            .find(|profile| profile["profile_id"] == id && profile["profile_revision"] == revision)
            .ok_or((ErrorCode::Forbidden, false))
    }
}

fn fresh_catalog(cache: &Option<(Instant, Value)>) -> Option<&Value> {
    let (cached_at, catalog) = cache.as_ref()?;
    (cached_at.elapsed() < CATALOG_TTL).then_some(catalog)
}

fn public_profile(profile: &Value) -> Value {
    const MIB: u64 = 1024 * 1024;
    let resources = &profile["spec"]["resources"];
    json!({
        "profile_id": profile["type_id"],
        "profile_revision": profile["revision"],
        "lease_policy": profile["spec"]["lease"],
        "resources": {
            "slots": 1,
            "cpu_millis": resources["vcpu"].as_u64().unwrap() * 1000,
            "memory_bytes": resources["memory_mb"].as_u64().unwrap() * MIB,
            "disk_bytes": resources["disk_mb"].as_u64().unwrap() * MIB,
        },
        "warm_slots": profile["warm_slots"].as_u64().unwrap_or(0),
        "binding_tier": "hosted",
        "data_operations": ["exec", "files:read", "files:write"],
    })
}

pub(super) fn runtime_supports_types(features: &Value) -> bool {
    valid("RuntimeTypeFeatures", features)
}

pub(super) async fn fetch_catalog(
    runtime: &HostedHttp,
    timeout: Duration,
) -> Result<Value, HostedHttpError> {
    let catalog = runtime
        .send(
            Method::GET,
            PATH,
            HostedCredential::Lifecycle,
            &Value::Null,
            timeout,
        )
        .await?;
    if !valid("RuntimeList", &catalog) {
        return Err(HostedHttpError::InvalidResponse);
    }
    Ok(catalog)
}

impl Types {
    async fn refresh(&self, runtime: &HostedHttp) {
        self.refresh_for(runtime, PROBE_TIMEOUT).await;
    }

    async fn refresh_for(&self, runtime: &HostedHttp, timeout: Duration) {
        if timeout.is_zero() {
            return;
        }
        // A write can take up to 30 seconds. Only the reads share this lock,
        // and a report skips a read already in flight.
        let Ok(_serial) = self.refresh.try_lock() else {
            return;
        };
        self.refresh_locked(runtime, timeout).await;
    }

    async fn refresh_for_new_session(&self, runtime: &HostedHttp) {
        let _serial = self.refresh.lock().await;
        if let Ok(mut probe) = self.features.lock() {
            // A new handshake needs its own positive result.
            probe.features.type_sleep = false;
            probe.consecutive_failures = 0;
        }
        self.refresh_locked(runtime, PROBE_TIMEOUT).await;
        if let Ok(mut probe) = self.features.lock()
            && probe.features.probe_failed
        {
            probe.features.type_sleep = false;
        }
    }

    async fn refresh_locked(&self, runtime: &HostedHttp, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let remaining = || deadline.saturating_duration_since(Instant::now());
        match self.probe_features(runtime, remaining()).await {
            Some(false) => {
                self.supported.store(false, Ordering::Release);
                self.cache(None);
                return;
            }
            Some(true) => {}
            None if !self.supported() => return,
            None => {}
        }
        if remaining().is_zero() {
            return;
        }
        let mut catalog = fetch_catalog(runtime, remaining()).await;
        if !self.supported()
            && matches!(&catalog, Err(HostedHttpError::Status(status)) if status.is_server_error())
            && remaining() > FIRST_CATALOG_RETRY
        {
            tokio::time::sleep(FIRST_CATALOG_RETRY).await;
            if !remaining().is_zero() {
                catalog = fetch_catalog(runtime, remaining()).await;
            }
        }
        match catalog {
            Ok(catalog) => {
                self.cache(Some(catalog));
                self.supported.store(true, Ordering::Release);
            }
            Err(HostedHttpError::Status(StatusCode::NOT_FOUND)) if !remaining().is_zero() => {
                // The runtime may have rolled back between the two reads.
                if self.probe_features(runtime, remaining()).await == Some(false) {
                    self.supported.store(false, Ordering::Release);
                    self.cache(None);
                }
            }
            Err(_) => {}
        }
    }
}

impl Hosted {
    pub(crate) async fn refresh_types(&self) {
        self.types.refresh(&self.runtime).await;
    }

    pub(crate) async fn refresh_types_for_new_session(&self) {
        self.types.refresh_for_new_session(&self.runtime).await;
    }

    pub(super) async fn put_type(
        &self,
        mut body: Value,
        budget: &Budget,
        cancelled: impl FnOnce() -> bool,
    ) -> HostedOutcome {
        if body["spec"]["schema"] == SLEEP_SPEC {
            // The wire schema checks the command shape. The runtime's argument
            // limit is in UTF-8 bytes across all arguments.
            if body["spec"]["on_wake"]["argv"]
                .as_array()
                .is_some_and(|argv| {
                    argv.iter()
                        .filter_map(Value::as_str)
                        .map(str::len)
                        .sum::<usize>()
                        > MAX_WAKE_ARG_BYTES
                })
            {
                return Err((ErrorCode::TypeInvalid, false));
            }
            let timeout = budget.remaining()?.min(PROBE_TIMEOUT);
            match features::probe(&self.runtime, timeout).await {
                Some(reply)
                    if runtime_supports_types(&reply)
                        && Features::from_runtime(&reply).type_sleep => {}
                Some(_) => return Err((ErrorCode::TypeSleepUnavailable, false)),
                None => return Err((ErrorCode::RuntimeUnavailable, false)),
            }
        }
        if cancelled() {
            return Err((ErrorCode::Cancelled, false));
        }
        // The runtime checks proof against its current pins only when
        // the persisted transition needs approval.
        body["account_id"] = json!(self.enrollment.account_id);
        body["host_id"] = json!(self.enrollment.host_id);
        self.types.put(&self.runtime, &body, budget).await
    }
}

impl Types {
    async fn put(&self, runtime: &HostedHttp, body: &Value, budget: &Budget) -> HostedOutcome {
        if !self.supported() {
            return Err((ErrorCode::UnsupportedOp, false));
        }
        let reply = runtime
            .send(
                Method::PUT,
                PATH,
                HostedCredential::Lifecycle,
                body,
                budget.remaining()?,
            )
            .await;
        if matches!(
            reply,
            Err(HostedHttpError::Status(StatusCode::NOT_FOUND)
                | HostedHttpError::TypeRefusal(StatusCode::NOT_FOUND, _))
        ) && let Ok(remaining) = budget.remaining()
        {
            self.refresh_for(runtime, remaining.min(PROBE_TIMEOUT))
                .await;
        }
        let result = reply.map_err(refusal)?;
        if !valid("PutResult", &result)
            || ["type_id", "revision", "version", "active", "baseline"]
                .into_iter()
                .any(|key| result.get(key) != body.get(key))
            || serde_json::to_vec(&result).is_ok_and(|bytes| runtime.contains_credential(&bytes))
        {
            return Err((ErrorCode::ResultUnavailable, true));
        }
        if let (Ok(remaining), Ok(_serial)) = (budget.remaining(), self.refresh.try_lock())
            && let Ok(catalog) = fetch_catalog(runtime, remaining.min(PROBE_TIMEOUT)).await
        {
            self.cache(Some(catalog));
        }
        Ok(result)
    }
}

fn refusal(error: HostedHttpError) -> (ErrorCode, bool) {
    match error {
        HostedHttpError::TypeRefusal(_, error) if valid("RuntimeError", &error) => {
            let code = match error["code"].as_str().unwrap() {
                "not_found" => ErrorCode::NotFound,
                "type_invalid" => ErrorCode::TypeInvalid,
                "type_version_stale" => ErrorCode::TypeVersionStale,
                "type_image_missing" => ErrorCode::TypeImageMissing,
                "type_too_large" => ErrorCode::TypeTooLarge,
                "type_limit_exceeded" => ErrorCode::TypeLimitExceeded,
                "type_sleep_unavailable" => ErrorCode::TypeSleepUnavailable,
                "type_too_many" => ErrorCode::TypeTooMany,
                "type_internet_disabled" => ErrorCode::TypeInternetDisabled,
                "type_internet_check_failed" => ErrorCode::TypeInternetCheckFailed,
                "type_approval_required" => ErrorCode::TypeApprovalRequired,
                "type_approval_invalid" => ErrorCode::TypeApprovalInvalid,
                "policy_denied" => ErrorCode::Forbidden,
                _ => return (ErrorCode::RuntimeUnavailable, true),
            };
            (code, false)
        }
        HostedHttpError::InvalidResponse => (ErrorCode::ResultUnavailable, true),
        _ => (ErrorCode::RuntimeUnavailable, true),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::hosted) fn fixtures() -> Value {
        serde_json::from_str(include_str!(
            "../../../../contracts/pilot-protocol/v1/hosted-types.fixtures.json"
        ))
        .unwrap()
    }

    #[test]
    fn type_capability_requires_the_runtime_restore_option() {
        let fixture = fixtures();
        assert!(runtime_supports_types(&fixture["features"]["complete"]));
        assert!(!runtime_supports_types(
            &fixture["features"]["without_revision_restore"]
        ));
        assert!(!runtime_supports_types(
            &fixture["features"]["before_types"]
        ));
    }

    #[test]
    fn released_and_current_runtime_feature_replies_keep_sandbox_types() {
        let fixture = fixtures();
        for version in ["runtime_alpha_27", "runtime_main"] {
            let mut reply = fixture["features"][version].clone();
            assert!(reply["boot_id"].is_string());
            assert!(runtime_supports_types(&reply));
            assert!(Features::from_runtime(&reply).placement_boot.is_some());
            reply["some_future_field"] = json!(["anything"]);
            reply["sandbox_types"]["some_future_option"] = json!(true);
            assert!(runtime_supports_types(&reply));
            reply["sandbox_types"]["restore_source_revision"] = json!(false);
            assert!(!runtime_supports_types(&reply));
        }
    }

    #[test]
    fn shared_type_fixtures_match_the_wire_schema_and_hashes() {
        let fixture = fixtures();
        assert!(valid("RuntimePut", &fixture["runtime_put"]));
        assert!(valid("RuntimePut", &fixture["runtime_put_open"]));
        assert!(valid("RuntimeList", &fixture["runtime_list"]));
        assert!(valid("PilotPutRequest", &fixture["pilot_request"]));
        assert!(valid("PilotPutResponse", &fixture["pilot_response"]));
        assert!(valid("PilotPutResponse", &fixture["pilot_refusal"]));
        assert!(valid(
            "RuntimeError",
            &fixture["runtime_internet_check_failed"]
        ));
        assert!(valid(
            "PilotPutResponse",
            &fixture["pilot_internet_check_failed"]
        ));
        assert!(valid("PilotListRequest", &fixture["pilot_list_request"]));
        assert!(valid("PilotListResponse", &fixture["pilot_list_response"]));
        assert!(valid("PilotListResponse", &fixture["pilot_list_error"]));
        assert!(valid("PilotPutParams", &fixture["baseline"]["stop"]));
        assert!(valid("PilotPutParams", &fixture["baseline"]["offer"]));
        assert!(valid(
            "PilotPutParams",
            &fixture["baseline"]["mismatched_revision"]
        ));
        assert!(!valid(
            "PilotPutParams",
            &fixture["baseline"]["opaque_revision_with_spec"]
        ));
        assert!(valid(
            "RuntimeRestoreTypeRevision",
            &fixture["restore_under_current"]["runtime_request"]
        ));
        assert!(valid(
            "PilotRestoreTypeRevisionRequest",
            &fixture["restore_under_current"]["pilot_request"]
        ));
        assert!(valid(
            "RestoreDiskSizeMismatchOutcome",
            &fixture["restore_under_current"]["disk_mismatch_pilot_response"]["result"]
        ));
        for preset in fixture["presets"].as_object().unwrap().values() {
            assert!(valid("Spec", &preset["spec"]));
            let canonical = serde_json::to_string(&preset["spec"]).unwrap();
            assert_eq!(canonical, preset["canonical"]);
            assert_eq!(
                format!("sha256-{:x}", Sha256::digest(canonical.as_bytes())),
                preset["revision"]
            );
        }
    }

    fn sleep_fixtures() -> Value {
        serde_json::from_str(include_str!(
            "../../../../contracts/pilot-protocol/v1/hosted-types-v2.fixtures.json"
        ))
        .unwrap()
    }

    #[test]
    fn runtime_feature_and_catalog_replies_cover_both_spec_versions() {
        let fixture = sleep_fixtures();
        for (release, sleep) in [("released_alpha27", false), ("runtime_288", true)] {
            let row = &fixture[release];
            assert!(runtime_supports_types(&row["features"]));
            assert_eq!(Features::from_runtime(&row["features"]).type_sleep, sleep);
            assert!(valid("RuntimeList", &row["catalog"]));
        }
        let row = &fixture["runtime_288"]["catalog"]["types"][1];
        let spec = &row["spec"];
        let canonical = serde_json::to_vec(spec).unwrap();
        assert_eq!(
            row["revision"],
            format!("sha256-{:x}", Sha256::digest(&canonical))
        );
        assert!(valid("Spec", spec));
        assert!(!valid("SpecV1", spec));

        let mut never = spec.clone();
        never["sleep"] = json!({"mode": "never"});
        assert!(!valid("Spec", &never));
        never["on_wake"] = Value::Null;
        assert!(valid("Spec", &never));

        let invalid = [
            ("idle_seconds", json!(59)),
            ("keep_memory", Value::Null),
            ("max_sleep_seconds", json!(86401)),
            ("extra", json!(true)),
        ];
        for (key, value) in invalid {
            let mut invalid = spec.clone();
            invalid["sleep"][key] = value;
            assert!(!valid("Spec", &invalid));
        }
        for argv in [
            json!(["-option"]),
            json!(["A=B"]),
            json!(["/bin/true", "bad\0arg"]),
        ] {
            let mut invalid = spec.clone();
            invalid["on_wake"]["argv"] = argv;
            assert!(!valid("Spec", &invalid));
        }
    }

    #[tokio::test]
    async fn hello_requires_fresh_support_only_for_new_sessions() {
        use super::super::placement::relay_tests::Relay;
        use pilot_link::{TYPE_SLEEP_CAPABILITY, TYPES_CAPABILITY};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let relay = Relay::new(&listener).await;
        let hosted = relay.open();
        let fixture = sleep_fixtures();
        let old = fixture["released_alpha27"]["features"].clone();
        let current = fixture["runtime_288"]["features"].clone();
        let catalog = fixture["released_alpha27"]["catalog"].clone();
        let mut unknown = old.clone();
        unknown["capabilities"]
            .as_array_mut()
            .unwrap()
            .push(json!("sandbox_type_sleep.next"));
        let feature_path = "/hosted/v1/features?placement=1";

        let replies = [
            (current.clone(), true, true),
            (Value::Null, false, true),
            (Value::Null, false, true),
            (Value::Null, false, false),
            (current.clone(), false, true),
            (old, false, false),
            (current.clone(), false, true),
            (unknown, false, false),
            (current.clone(), false, true),
            (Value::Null, true, false),
            (current, false, true),
        ];
        let mut script = Vec::new();
        for (reply, _, _) in &replies {
            let status = if reply.is_null() { 503 } else { 200 };
            script.push((feature_path, status, reply.clone()));
            script.push((PATH, 200, catalog.clone()));
        }
        script.push((feature_path, 404, Value::Null));
        let fake = tokio::spawn(fake_runtime(listener, script));
        assert!(!hosted.hello().capabilities.contains(&TYPE_SLEEP_CAPABILITY));

        for (index, (reply, new_session, expected)) in replies.into_iter().enumerate() {
            let before = hosted.hello().capabilities;
            if new_session {
                hosted.refresh_types_for_new_session().await;
            } else {
                hosted.refresh_types().await;
            }
            let capabilities = hosted.hello().capabilities;
            assert!(capabilities.contains(&TYPES_CAPABILITY));
            assert_eq!(
                capabilities.contains(&TYPE_SLEEP_CAPABILITY),
                expected,
                "probe {index}"
            );

            // The link reconnects only when the advertised capability list changes.
            if reply.is_null() && expected {
                assert_eq!(capabilities, before);
            }
            if index == 0 {
                let _busy = hosted.types.refresh.lock().await;
                hosted.refresh_types().await;
                assert_eq!(hosted.hello().capabilities, capabilities);
            }
        }
        hosted.refresh_types().await;
        let capabilities = hosted.hello().capabilities;
        assert!(!capabilities.contains(&TYPE_SLEEP_CAPABILITY));
        assert!(!capabilities.contains(&TYPES_CAPABILITY));
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn sleep_spec_write_checks_current_runtime_feature_before_dispatch() {
        use super::super::placement::relay_tests::Relay;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let relay = Relay::new(&listener).await;
        let hosted = relay.open();
        let fixture = sleep_fixtures();
        let alpha = &fixture["released_alpha27"];
        let current = &fixture["runtime_288"];
        let receipt = current["put"].clone();
        let mut body = fixtures()["pilot_request"]["params"].clone();
        for key in ["type_id", "revision", "version", "active"] {
            body[key] = receipt[key].clone();
        }
        body["spec"] = current["catalog"]["types"][1]["spec"].clone();
        assert!(valid("PilotPutParams", &body));

        let feature_path = "/hosted/v1/features?placement=1";
        let fake = tokio::spawn(fake_runtime_requests(
            listener,
            vec![
                ("GET", feature_path, 200, current["features"].clone()),
                ("GET", PATH, 200, current["catalog"].clone()),
                ("GET", feature_path, 200, alpha["features"].clone()),
                ("GET", feature_path, 503, Value::Null),
                ("GET", feature_path, 200, current["features"].clone()),
                ("PUT", PATH, 200, receipt.clone()),
                ("GET", PATH, 200, current["catalog"].clone()),
                ("GET", feature_path, 200, alpha["features"].clone()),
            ],
        ));
        let put = async |body| {
            let budget = Budget::new(&Value::Null, unix_ms(), Instant::now(), PROBE_TIMEOUT);
            hosted.put_type(body, &budget, || false).await
        };
        hosted.refresh_types().await;
        assert!(
            hosted
                .hello()
                .capabilities
                .contains(&pilot_link::TYPE_SLEEP_CAPABILITY)
        );
        let mut too_long = body.clone();
        too_long["spec"]["on_wake"]["argv"] = json!(["/bin/true", "\u{00e9}".repeat(4096)]);
        assert_eq!(put(too_long).await, Err((ErrorCode::TypeInvalid, false)));
        assert_eq!(
            put(body.clone()).await,
            Err((ErrorCode::TypeSleepUnavailable, false))
        );
        assert_eq!(
            put(body.clone()).await,
            Err((ErrorCode::RuntimeUnavailable, false))
        );
        assert_eq!(put(body.clone()).await, Ok(receipt));
        assert_eq!(
            put(body).await,
            Err((ErrorCode::TypeSleepUnavailable, false))
        );
        assert!(
            hosted
                .hello()
                .capabilities
                .contains(&pilot_link::TYPE_SLEEP_CAPABILITY)
        );
        fake.await.unwrap();
    }

    async fn fake_runtime(
        listener: tokio::net::TcpListener,
        replies: Vec<(&'static str, u16, Value)>,
    ) {
        fake_runtime_requests(
            listener,
            replies
                .into_iter()
                .map(|(path, status, body)| ("GET", path, status, body))
                .collect(),
        )
        .await;
    }

    pub(in crate::hosted) async fn fake_runtime_requests(
        listener: tokio::net::TcpListener,
        replies: Vec<(&'static str, &'static str, u16, Value)>,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        for (method, path, status, body) in replies {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim_end(), format!("{method} {path} HTTP/1.1"));
            let credential = match path {
                "/hosted/v1/sandboxes/delete" => "authorization: Bearer test-delete",
                "/hosted/v1/signer-set" => "authorization: Bearer test-trust",
                _ => "authorization: Bearer test-lifecycle",
            };
            let mut authorized = false;
            loop {
                line.clear();
                socket.read_line(&mut line).await.unwrap();
                if line.trim_end().is_empty() {
                    break;
                }
                authorized |= line.trim_end() == credential;
            }
            assert!(authorized);
            let body = body.to_string();
            let reply = format!(
                "HTTP/1.1 {status} Test response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn type_list_reads_a_fresh_full_catalog_and_fits_the_wire_limit() {
        let fixture = fixtures();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime =
            HostedHttp::new(origin, "test-lifecycle", "test-delete", "test-trust").unwrap();
        let mut current = Vec::new();
        let mut retained = Vec::new();
        for index in (0..200).rev() {
            let mut row = fixture["runtime_list"]["types"][0].clone();
            row["type_id"] = json!(format!("{}-{index:03}", "z".repeat(59)));
            row["version"] = json!(MAX_SAFE_JSON_INTEGER);
            row["active"] = json!(index < 50);
            row["internet_closed_version"] = json!(MAX_SAFE_JSON_INTEGER);
            row["warm_slots"] = json!(65535);
            retained.push(json!({
                "type_id": row["type_id"], "revision": row["revision"], "spec": row["spec"]
            }));
            current.push(row);
        }
        current.push(json!({
            "type_id": "agent", "version": MAX_SAFE_JSON_INTEGER, "revision": "r".repeat(128),
            "active": false, "baseline": true, "internet_closed_version": 0
        }));
        let catalog = json!({"types":current,"versions":retained});
        let types = Types::default();
        types.supported.store(true, Ordering::Release);
        types.cache(Some(json!({"types":[],"versions":[]})));
        let server = tokio::spawn(fake_runtime(listener, vec![(PATH, 200, catalog)]));
        let mut request = fixture["pilot_list_request"].clone();
        request["id"] = json!("x".repeat(128));
        request["session_epoch"] = json!(MAX_SAFE_JSON_INTEGER);
        let request: HostedRequest = serde_json::from_value(request).unwrap();
        let response = request.response(types.list(&runtime, PROBE_TIMEOUT).await);
        assert!(valid("PilotListResponse", &response), "{response}");
        let rows = response["result"]["types"].as_array().unwrap();
        assert_eq!(rows.len(), 201);
        assert_eq!(rows.iter().filter(|row| row["active"] == true).count(), 50);
        assert_eq!(rows[0]["baseline"], true);
        assert!(rows[1..].iter().all(|row| row.get("baseline").is_none()));
        assert!(
            rows.windows(2)
                .all(|pair| pair[0]["type_id"].as_str() < pair[1]["type_id"].as_str())
        );
        assert!(serde_json::to_vec(&response).unwrap().len() < pilot_proto::MAX_MESSAGE_BYTES);
        server.await.unwrap();

        let response = request.response(types.list(&runtime, PROBE_TIMEOUT).await);
        assert_eq!(response["dispatch"], "not_dispatched");
        assert_eq!(response["code"], "runtime_unavailable");
        assert!(valid("PilotListResponse", &response));
    }

    #[tokio::test]
    async fn a_report_retries_the_runtime_probe_after_down_start_with_or_without_types() {
        let fixtures = fixtures();
        for supported in [false, true] {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let runtime =
                HostedHttp::new(origin, "test-lifecycle", "test-delete", "test-trust").unwrap();
            let feature_path = "/hosted/v1/features?placement=1";
            let features = if supported {
                fixtures["features"]["complete"].clone()
            } else {
                fixtures["features"]["before_types"].clone()
            };
            let mut replies = vec![
                (feature_path, 503, Value::Null),
                (feature_path, 200, features),
            ];
            if supported {
                replies.push((PATH, 200, fixtures["runtime_list"].clone()));
            }
            let server = tokio::spawn(fake_runtime(listener, replies));
            let types = Types::default();
            let enrolled = [json!({"profile_id":"agent"})];
            types.refresh(&runtime).await;
            assert!(!types.supported());
            assert_eq!(types.profiles(&enrolled).unwrap(), enrolled);

            types.refresh(&runtime).await;
            assert_eq!(types.supported(), supported);
            let profiles = types.profiles(&enrolled).unwrap();
            assert_eq!(profiles.len(), if supported { 2 } else { 1 });
            assert_eq!(profiles[0], enrolled[0]);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn refresh_keeps_a_good_catalog_through_failures_and_reprobes_a_404() {
        let fixture = fixtures();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime =
            HostedHttp::new(origin, "test-lifecycle", "test-delete", "test-trust").unwrap();
        let features = "/hosted/v1/features?placement=1";
        let legacy = || (features, 200, fixture["features"]["before_types"].clone());
        let current = || (features, 200, fixture["features"]["complete"].clone());
        let replies = vec![
            legacy(),
            current(),
            (PATH, 200, fixture["runtime_list"].clone()),
            (features, 503, Value::Null),
            (PATH, 503, Value::Null),
            current(),
            (PATH, 404, Value::Null),
            legacy(),
        ];
        let server = tokio::spawn(fake_runtime(listener, replies));
        let types = Types::default();
        let enrolled = [json!({"profile_id": "agent"})];
        types.refresh(&runtime).await;
        assert_eq!(types.profiles(&enrolled).unwrap(), enrolled);
        types.refresh(&runtime).await;
        assert!(types.supported());
        let good = types.profiles(&enrolled).unwrap();
        assert_eq!(good.len(), 2);
        types.refresh(&runtime).await;
        assert_eq!(types.profiles(&enrolled).unwrap(), good);
        types.catalog.lock().unwrap().as_mut().unwrap().0 -= CATALOG_TTL;
        assert!(types.profiles(&enrolled).is_none());
        types.refresh(&runtime).await;
        assert!(!types.supported());
        assert_eq!(types.profiles(&enrolled).unwrap(), enrolled);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn inventory_refresh_can_finish_while_a_type_put_is_pending() {
        use std::sync::Arc;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let fixture = fixtures();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime = Arc::new(
            HostedHttp::new(origin, "test-lifecycle", "test-delete", "test-trust").unwrap(),
        );
        let types = Arc::new(Types::default());
        types.supported.store(true, Ordering::Release);
        let body = fixture["runtime_put"].clone();
        let writer = tokio::spawn({
            let (types, runtime) = (Arc::clone(&types), Arc::clone(&runtime));
            async move {
                types
                    .put(
                        &runtime,
                        &body,
                        &Budget::new(&Value::Null, unix_ms(), Instant::now(), RPC_TIMEOUT),
                    )
                    .await
            }
        });
        let (socket, _) = listener.accept().await.unwrap();
        let mut held = BufReader::new(socket);
        let mut line = String::new();
        held.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim_end(), "PUT /hosted/v1/types HTTP/1.1");

        let features = "/hosted/v1/features?placement=1";
        let server = tokio::spawn(fake_runtime(
            listener,
            vec![
                (features, 200, fixture["features"]["complete"].clone()),
                (PATH, 200, fixture["runtime_list"].clone()),
            ],
        ));
        tokio::time::timeout(Duration::from_secs(2), types.refresh(&runtime))
            .await
            .unwrap();
        let enrolled = [json!({"profile_id": "agent"})];
        assert_eq!(types.profiles(&enrolled).unwrap().len(), 2);
        assert!(!writer.is_finished());
        server.await.unwrap();

        let body = fixture["runtime_internet_check_failed"].to_string();
        let reply = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        held.get_mut().write_all(reply.as_bytes()).await.unwrap();
        assert_eq!(
            writer.await.unwrap(),
            Err((ErrorCode::TypeInternetCheckFailed, false))
        );
    }

    #[tokio::test]
    async fn first_catalog_retries_once_with_enrolled_profiles_until_a_good_read() {
        let fixture = fixtures();
        let server = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = format!("http://{}", server.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime = HostedHttp::new(url, "test-lifecycle", "test-delete", "test-trust").unwrap();
        let features = "/hosted/v1/features?placement=1";
        let current = fixture["features"]["complete"].clone();
        let server = tokio::spawn(fake_runtime(
            server,
            vec![
                (features, 200, current.clone()),
                (PATH, 503, Value::Null),
                (PATH, 503, Value::Null),
                (features, 200, current),
                (PATH, 503, Value::Null),
                (PATH, 200, json!({"types": [], "versions": []})),
            ],
        ));
        let types = Types::default();
        let enrolled = [json!({"profile_id": "agent"})];
        types.refresh(&runtime).await;
        assert!(!types.supported());
        assert_eq!(types.profiles(&enrolled).unwrap(), enrolled);
        types.refresh(&runtime).await;
        assert!(types.supported());
        assert_eq!(types.profiles(&enrolled).unwrap(), enrolled);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_404_from_a_type_write_reprobes_features_before_the_next_report() {
        assert_reprobe_after_type_404("PUT").await;
    }

    #[tokio::test]
    async fn a_404_from_a_type_list_reprobes_features_before_the_next_report() {
        assert_reprobe_after_type_404("GET").await;
    }

    async fn assert_reprobe_after_type_404(method: &'static str) {
        let fixture = fixtures();
        let server = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = format!("http://{}", server.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime = HostedHttp::new(url, "test-lifecycle", "test-delete", "test-trust").unwrap();
        let types = Types::default();
        types.cache(Some(fixture["runtime_list"].clone()));
        types.supported.store(true, Ordering::Release);
        let server = tokio::spawn(fake_runtime_requests(
            server,
            vec![
                (
                    method,
                    PATH,
                    404,
                    json!({"code": "not_found", "message": "not found"}),
                ),
                (
                    "GET",
                    "/hosted/v1/features?placement=1",
                    200,
                    fixture["features"]["before_types"].clone(),
                ),
            ],
        ));
        let reply = if method == "PUT" {
            let budget = Budget::new(&Value::Null, unix_ms(), Instant::now(), RPC_TIMEOUT);
            types.put(&runtime, &fixture["runtime_put"], &budget).await
        } else {
            types.list(&runtime, PROBE_TIMEOUT).await
        };
        let expected = if method == "PUT" {
            ErrorCode::NotFound
        } else {
            ErrorCode::RuntimeUnavailable
        };
        assert_eq!(reply, Err((expected, false)));
        assert!(
            !types.supported(),
            "{method} did not reconcile after the 404"
        );
        let enrolled = [json!({"profile_id": "agent"})];
        assert_eq!(types.profiles(&enrolled).unwrap(), enrolled);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn restore_and_status_relay_the_unmodified_disk_size_refusal() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let fixture = fixtures();
        let case = &fixture["restore_under_current"];
        let params = case["runtime_request"].clone();
        let status =
            json!({"attempt": params["create"]["attempt"], "budget": params["create"]["budget"]});
        let refusal = case["disk_mismatch_runtime_result"].clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime =
            HostedHttp::new(origin, "test-lifecycle", "test-delete", "test-trust").unwrap();
        let expected = [
            ("POST /hosted/v1/snapshots/restore HTTP/1.1", params.clone()),
            ("POST /hosted/v1/create-status HTTP/1.1", status.clone()),
        ];
        let response = refusal.to_string();
        let server = tokio::spawn(async move {
            for (path, body) in expected {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), path);
                let mut content_length = None;
                loop {
                    line.clear();
                    socket.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        content_length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let mut bytes = vec![0; content_length.unwrap()];
                socket.read_exact(&mut bytes).await.unwrap();
                assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), body);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response,
                );
                socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let outcome = forward(&runtime, HostedOp::SnapshotRestore, &params, PROBE_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(outcome, refusal);
        let outcome = forward(&runtime, HostedOp::CreateStatus, &status, PROBE_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(outcome, refusal);
        server.await.unwrap();
    }

    #[test]
    fn type_overlay_preserves_inventory_shape_and_retains_old_revisions_for_restore() {
        let fixture = fixtures();
        let mut catalog = fixture["runtime_list"].clone();
        let old_revision = catalog["versions"][0]["revision"]
            .as_str()
            .unwrap()
            .to_owned();
        catalog["types"][0]["revision"] = json!(format!("sha256-{}", "1".repeat(64)));
        let agent = json!({
            "profile_id": "agent", "profile_revision": "enrolled-agent-r1",
            "lease_policy": {"default_seconds":1800,"maximum_seconds":86400},
            "resources":{"slots":1,"cpu_millis":1000,"memory_bytes":1073741824,"disk_bytes":4294967296_u64},
            "binding_tier":"hosted","data_operations":["exec"],"warm_slots":2,
        });
        let enrolled = [agent];
        let types = Types::default();
        assert_eq!(types.profiles(&enrolled).unwrap(), enrolled);
        types.supported.store(true, Ordering::Release);
        assert!(types.profiles(&enrolled).is_none());
        types.cache(Some(catalog.clone()));
        let offered = types.profiles(&enrolled).unwrap();
        assert_eq!(offered.len(), 2);
        assert!(offered.iter().all(|profile| valid("Profile", profile)));
        assert_eq!(offered[0], enrolled[0]);
        assert_eq!(offered[1]["resources"]["cpu_millis"], 2000);
        assert_eq!(
            types.profile(&enrolled, "browser", &old_revision, false),
            Err((ErrorCode::Forbidden, false))
        );
        assert!(
            types
                .profile(&enrolled, "browser", &old_revision, true)
                .is_ok()
        );

        let current = catalog["types"][0]["revision"].as_str().unwrap().to_owned();
        catalog["types"][0]["active"] = json!(false);
        types.cache(Some(catalog.clone()));
        assert!(
            types
                .current_for_restore(&enrolled, "browser", &current)
                .is_ok()
        );
        assert_eq!(
            types.current_for_restore(&enrolled, "browser", &old_revision),
            Err((ErrorCode::Forbidden, false))
        );

        let stopped = fixture["baseline"]["stop"].clone();
        catalog["types"].as_array_mut().unwrap().push(json!({
            "type_id": "agent", "active": false, "version": stopped["version"],
            "revision": stopped["revision"], "baseline": true, "internet_closed_version": 0
        }));
        catalog["types"][0]["active"] = json!(false);
        types.cache(Some(catalog));
        assert!(types.profiles(&enrolled).unwrap().is_empty());
        assert!(
            types
                .profile(&enrolled, "agent", "enrolled-agent-r1", true)
                .is_ok()
        );
    }
}

#[cfg(all(test, unix))]
mod live_tests;
