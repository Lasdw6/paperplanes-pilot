use super::*;
use pilot_guard::{FleetApproval, FleetPasskey};
use std::{collections::BTreeMap, fs::File};

const PATH: &str = "/hosted/v1/types";
const APPROVAL_PINS: &str = "/etc/paperplanes-host-ops/approval-passkeys.json";
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Default)]
pub(super) struct Types {
    supported: AtomicBool,
    probe_failed: AtomicBool,
    catalog: Mutex<Option<Value>>,
    refresh: AsyncMutex<()>,
}

impl Types {
    pub(super) fn supported(&self) -> bool {
        self.supported.load(Ordering::Acquire)
    }

    fn cache(&self, catalog: Option<Value>) {
        if let Ok(mut cache) = self.catalog.lock() {
            *cache = catalog;
        }
    }

    pub(super) fn profiles(&self, enrolled: &[Value]) -> Option<Vec<Value>> {
        if !self.supported() {
            return (!self.probe_failed.load(Ordering::Acquire)).then(|| enrolled.to_vec());
        }
        let cache = self.catalog.lock().ok()?;
        let catalog = cache.as_ref()?;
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
            let catalog = cache
                .as_ref()
                .ok_or((ErrorCode::RuntimeUnavailable, false))?;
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

impl Hosted {
    pub(crate) async fn probe_types(&self) {
        let probe = self
            .runtime
            .send(
                Method::GET,
                "/hosted/v1/features",
                HostedCredential::Lifecycle,
                &Value::Null,
                PROBE_TIMEOUT,
            )
            .await;
        let supported = match probe {
            Ok(features) => features["capabilities"]
                .as_array()
                .map(|features| features.iter().any(|feature| feature == "sandbox_types")),
            Err(HostedHttpError::Status(
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED,
            )) => Some(false),
            Err(_) => None,
        };
        self.types
            .probe_failed
            .store(supported.is_none(), Ordering::Release);
        if let Some(supported) = supported {
            self.types.supported.store(supported, Ordering::Release);
        }
        self.types.cache(None);
        self.refresh_types().await;
    }

    pub(crate) async fn refresh_types(&self) {
        if self.types.supported() {
            let _serial = self.types.refresh.lock().await;
            self.read_types(PROBE_TIMEOUT).await;
        }
    }

    async fn read_types(&self, timeout: Duration) {
        let catalog = self
            .runtime
            .send(
                Method::GET,
                PATH,
                HostedCredential::Lifecycle,
                &Value::Null,
                timeout,
            )
            .await
            .ok()
            .filter(|catalog| valid("RuntimeList", catalog));
        self.types.cache(catalog);
    }

    pub(super) async fn put_type(
        &self,
        mut body: Value,
        budget: &Budget,
        cancellation: &Cancellation,
    ) -> HostedOutcome {
        if !self.types.supported() {
            return Err((ErrorCode::UnsupportedOp, false));
        }
        let _serial = tokio::time::timeout(budget.remaining()?, self.types.refresh.lock())
            .await
            .map_err(|_| (ErrorCode::DeadlineExceeded, false))?;
        if cancellation.is_cancelled() {
            return Err((ErrorCode::Cancelled, false));
        }
        if let Some(proof) = body.get("approval") {
            // Runtime decides when proof is required and checks its durable
            // closed-version watermark in the same mutation as the type.
            let closed = self.types.catalog.lock().ok().and_then(|catalog| {
                catalog.as_ref()?["types"].as_array()?.iter()
                    .find(|current| current["type_id"] == body["type_id"])?["internet_closed_version"].as_u64()
            }).unwrap_or_default();
            verify_proof(
                proof,
                &body,
                &self.enrollment.account_id,
                closed,
                verify_pinned,
            )?;
        }
        body["account_id"] = json!(self.enrollment.account_id);
        body["host_id"] = json!(self.enrollment.host_id);
        let result = self
            .runtime
            .send(
                Method::PUT,
                PATH,
                HostedCredential::Lifecycle,
                &body,
                budget.remaining()?,
            )
            .await
            .map_err(refusal)?;
        if !valid("PutResult", &result)
            || ["type_id", "revision", "version", "active", "baseline"]
                .into_iter()
                .any(|key| result.get(key) != body.get(key))
            || serde_json::to_vec(&result)
                .is_ok_and(|bytes| self.runtime.contains_credential(&bytes))
        {
            self.types.cache(None);
            return Err((ErrorCode::ResultUnavailable, true));
        }
        if let Ok(remaining) = budget.remaining() {
            self.read_types(remaining.min(PROBE_TIMEOUT)).await;
        } else {
            self.types.cache(None);
        }
        Ok(result)
    }
}

fn verify_pinned(proof: &FleetApproval) -> bool {
    File::open(APPROVAL_PINS)
        .and_then(FleetPasskey::read_pins)
        .is_ok_and(|pins| proof.verifies(&pins))
}

fn verify_proof(
    proof: &Value,
    body: &Value,
    account: &str,
    closed: u64,
    verifies: impl FnOnce(&FleetApproval) -> bool,
) -> Result<(), (ErrorCode, bool)> {
    let invalid = (ErrorCode::TypeApprovalInvalid, false);
    let proof: FleetApproval = serde_json::from_value(proof.clone()).map_err(|_| invalid)?;
    let manifest = strict_json(proof.manifest.as_bytes()).ok_or(invalid)?;
    if !valid("InternetApprovalManifest", &manifest)
        || manifest["account_id"] != account
        || manifest["type_id"] != body["type_id"]
        || body["spec"]["internet"] != "open"
        || manifest["version"].as_u64().unwrap() <= closed
        || manifest["version"].as_u64() > body["version"].as_u64()
        || !verifies(&proof)
    {
        return Err(invalid);
    }
    Ok(())
}

fn refusal(error: HostedHttpError) -> (ErrorCode, bool) {
    match error {
        HostedHttpError::TypeRefusal(error) if valid("RuntimeError", &error) => {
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
mod tests {
    use super::*;

    fn fixtures() -> Value {
        serde_json::from_str(include_str!(
            "../../../../contracts/pilot-protocol/v1/hosted-types.fixtures.json"
        ))
        .unwrap()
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

    #[test]
    fn owner_assertion_binds_the_type_and_close_version() {
        let fixture = fixtures();
        let proof = &fixture["internet_approval"]["proof"];
        let read_keys = |name| {
            FleetPasskey::read_pins(
                serde_json::to_vec(&fixture["internet_approval"][name])
                    .unwrap()
                    .as_slice(),
            )
            .unwrap()
        };
        let pins = read_keys("pins");
        let wrong_pins = read_keys("wrong_pins");
        let body = &fixture["runtime_put_open"];
        let valid_proof = |proof: &FleetApproval| proof.verifies(&pins);
        let invalid = Err((ErrorCode::TypeApprovalInvalid, false));
        assert_eq!(
            verify_proof(proof, body, "test-account", 3, valid_proof),
            Ok(())
        );
        assert_eq!(
            verify_proof(proof, body, "unrelated-account", 3, valid_proof),
            invalid
        );
        assert_eq!(
            verify_proof(proof, body, "test-account", 4, valid_proof),
            invalid
        );
        assert_eq!(
            verify_proof(proof, body, "test-account", 3, |proof| proof
                .verifies(&wrong_pins)),
            invalid
        );
        let mut body = body.clone();
        body["version"] = json!(3);
        assert_eq!(
            verify_proof(proof, &body, "test-account", 0, valid_proof),
            invalid
        );
        body["version"] = json!(5);
        body["type_id"] = json!("different-type");
        assert_eq!(
            verify_proof(proof, &body, "test-account", 0, valid_proof),
            invalid
        );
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
