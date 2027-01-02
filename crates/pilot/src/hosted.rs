mod authority;
pub(crate) mod capacity;
mod create_failure;
#[cfg(unix)]
mod datacenter;
mod elastic;
mod enrollment;
mod features;
pub(crate) mod health;
pub(crate) mod operations;
mod placement;
mod power;
pub(crate) mod recovery;
pub(super) mod schema;
mod state;
mod state_authorization;
mod types;

pub use authority::authority_message;
pub use enrollment::EnrollmentError;
use enrollment::{Enrollment, verified_claims};
use pilot_link::{
    BACKUP_CAPABILITY, CAPACITY_CAPABILITY, HEALTH_CAPABILITY, HostAuthorityChallenge, HostedHello,
    HostedOp, HostedOutcome, HostedRequest, IMAGE_CHECK_CAPABILITY, OPERATIONS_CAPABILITY,
    SIGNED_RELEASES_CAPABILITY,
};
use pilot_proto::{ErrorCode, Identity, MAX_SAFE_JSON_INTEGER, Op, Params, unix_ms};
use reqwest::{Method, StatusCode};
use runtime_client::{HostedCredential, HostedHttp, HostedHttpError, Runtime};
use schema::strict_json;
use schema::valid;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use state::StateFile;
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex as AsyncMutex;

const AUTHORIZATION_CLOCK_SKEW: u64 = 5;
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const RESTORE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Only a data center server with a Paperplanes address offers this.
const ENDPOINT_CAPABILITY: &str = "datacenter_endpoint_v1";
const CAPABILITIES: &[&str] = &[
    pilot_link::TYPES_CAPABILITY,
    "hosted.lifecycle.v1",
    "hosted.inventory.v1",
    "hosted.disk-release.v1",
    "hosted.revocation.v1",
    authority::CAPABILITY,
    "hosted.customer_delete.v1",
    "hosted.signers.v1",
    pilot_link::SIGNER_REPORT_CAPABILITY,
    pilot_link::SIGNER_FENCE_CAPABILITY,
    HEALTH_CAPABILITY,
    BACKUP_CAPABILITY,
    CAPACITY_CAPABILITY,
    IMAGE_CHECK_CAPABILITY,
    OPERATIONS_CAPABILITY,
    SIGNED_RELEASES_CAPABILITY,
];

fn authorization_fresh(issued: u64, expires: u64, now: u64) -> bool {
    expires <= MAX_SAFE_JSON_INTEGER
        && issued <= now + AUTHORIZATION_CLOCK_SKEW
        && now < expires
        && (1..=30).contains(&expires.saturating_sub(issued))
}

fn issuer_clock_skew_ms(issued: u64, received_ms: u64) -> i64 {
    let max = i128::from(MAX_SAFE_JSON_INTEGER);
    (i128::from(issued) * 1000 - i128::from(received_ms)).clamp(-max, max) as i64
}

struct SignerAck {
    digest: String,
    kid: String,
    since: Instant,
}

// Bootstrap tokens live for up to five minutes. Allow an additional minute
// for earlier reports, in-flight requests and clock skew.
const SIGNER_RETIREMENT_DELAY: Duration = Duration::from_secs(360);

fn admits_reported_signer_version(
    expected: Option<u64>,
    installed: Option<u64>,
    bound_create: bool,
) -> bool {
    expected.is_none() || (bound_create && expected == installed)
}

fn retains_signer_keys(
    old: &[Value],
    next: &[Value],
    ack: Option<&SignerAck>,
    digest: &str,
) -> bool {
    let retains = |entry: &Value| next.contains(entry);
    old.iter().all(retains)
        || ack.is_some_and(|ack| {
            ack.digest == digest
                && ack.since.elapsed() >= SIGNER_RETIREMENT_DELAY
                && old
                    .iter()
                    .any(|entry| entry["kid"] == ack.kid && retains(entry))
        })
}

struct DeleteAuthorization {
    id: uuid::Uuid,
    key_id: String,
    issued: u64,
    expires: u64,
}

pub struct Hosted {
    enrollment: Enrollment,
    authority: authority::Authority,
    runtime: HostedHttp,
    state: Mutex<StateFile>,
    incarnation: String,
    data_ready: AtomicBool,
    clock_skew_ms: AtomicI64,
    security: AsyncMutex<()>,
    signer_ack: Mutex<Option<SignerAck>>,
    pub(crate) mutation: AsyncMutex<()>,
    /// Sandboxes with a release or confirmation that still runs.
    running_orders: Mutex<HashSet<uuid::Uuid>>,
    types: types::Types,
    datacenter: bool,
    activated_epoch: AtomicU64,
    capacity: capacity::Reader,
}

impl Hosted {
    pub fn check_pinned_enrollment(
        path: &Path,
        account_id: String,
        sha256: &str,
    ) -> Result<(), EnrollmentError> {
        let identity = Identity {
            account_id,
            pilot_id: String::new(),
        };
        Enrollment::read(path, &identity, Some(sha256)).map(|_| ())
    }

    pub fn state_identity_directory(path: &Path) -> PathBuf {
        path.with_added_extension("state")
    }

    fn state_identity_path(path: &Path) -> PathBuf {
        Self::state_identity_directory(path).join("identity.json")
    }

    pub fn authority_key_path(enrollment: &Path) -> PathBuf {
        enrollment.with_added_extension("authority.der")
    }

    #[cfg(unix)]
    pub fn checked_authority_key(path: &Path) -> Result<Vec<u8>, EnrollmentError> {
        let encoded = authority::Authority::read(path)?;
        authority::Authority::from_der(&encoded)?;
        Ok(encoded)
    }

    pub fn check_enrollment(path: &Path, identity: &Identity) -> Result<(), EnrollmentError> {
        authority::Authority::load(path)?;
        let (enrollment, _) = Enrollment::read(path, identity, None)?;
        enrollment.http(None)?;
        StateFile::check(&enrollment, identity, &Self::state_identity_path(path))?;
        Ok(())
    }

    pub async fn init_state(
        path: &Path,
        config: &pilot_guard::Config,
        pin: Option<&str>,
        re_enroll: bool,
        tls: impl FnOnce() -> Result<rustls::ClientConfig, pilot_link::TlsError>,
    ) -> Result<(), EnrollmentError> {
        let authority = authority::Authority::load(path)?;
        let identity = &config.identity;
        let (enrollment, _) = Enrollment::read(path, identity, pin)?;
        enrollment.http(None)?;
        StateFile::initialize(
            &enrollment,
            identity,
            &Self::state_identity_path(path),
            pin.is_some(),
            re_enroll,
            unix_ms() / 1000,
            async || {
                let pin = pin.ok_or(EnrollmentError::InitialPinRequired)?;
                let tls = tls().map_err(EnrollmentError::AuthorizationCredentials)?;
                state_authorization::authorize(
                    &config.console.url,
                    tls,
                    identity,
                    &enrollment,
                    &authority,
                    pin,
                    re_enroll,
                )
                .await
            },
        )
        .await
    }

    pub fn recover_state(
        path: &Path,
        identity: &Identity,
        backup: &Path,
        fence_through: Option<u64>,
    ) -> Result<(), EnrollmentError> {
        let (enrollment, _) = Enrollment::read(path, identity, None)?;
        enrollment.http(None)?;
        StateFile::recover(
            &enrollment,
            identity,
            &Self::state_identity_path(path),
            backup,
            unix_ms() / 1000,
            fence_through,
        )
    }

    #[cfg(unix)]
    pub fn pinned_enrollment(
        path: &Path,
        identity: &Identity,
        pin: &str,
    ) -> Result<(Vec<u8>, usize), EnrollmentError> {
        let (enrollment, bytes) = Enrollment::read(path, identity, Some(pin))?;
        enrollment.http(None)?;
        Ok((bytes, enrollment.max_sandboxes as usize))
    }

    pub fn load(
        path: &Path,
        identity: &Identity,
        legacy: &impl Runtime,
    ) -> Result<Self, EnrollmentError> {
        let authority = authority::Authority::load(path)?;
        let (enrollment, _) = Enrollment::read(path, identity, None)?;
        let runtime = enrollment.http(Some(legacy))?;
        let state = StateFile::open(&enrollment, identity, &Self::state_identity_path(path))?;
        Ok(Self {
            enrollment,
            authority,
            runtime,
            state: Mutex::new(state),
            incarnation: uuid::Uuid::new_v4().to_string(),
            data_ready: AtomicBool::new(false),
            clock_skew_ms: AtomicI64::new(0),
            security: AsyncMutex::new(()),
            signer_ack: Mutex::new(None),
            mutation: AsyncMutex::new(()),
            running_orders: Mutex::default(),
            types: types::Types::default(),
            #[cfg(unix)]
            datacenter: datacenter::managed(),
            #[cfg(not(unix))]
            datacenter: false,
            activated_epoch: AtomicU64::new(0),
            capacity: capacity::Reader::default(),
        })
    }

    pub(crate) fn hello(&self) -> HostedHello<'_> {
        // The contract pin is immutable for this wire revision.
        static REVISION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            serde_json::from_str::<Value>(include_str!(
                "../../../contracts/pilot-protocol/v1/runtime-pin.json"
            ))
            .expect("runtime contract pin")["revision"]
                .as_str()
                .expect("runtime contract revision")
                .to_owned()
        });
        let mut capabilities = CAPABILITIES[usize::from(!self.types.supported())
            ..CAPABILITIES.len()
                - if operations::signed_releases_enabled() {
                    0
                } else if operations::enabled() {
                    1
                } else {
                    2
                }]
            .to_vec();
        let placement_boot_id = self.placement_boot_id();
        if placement_boot_id.is_some() {
            capabilities.push(pilot_link::PLACEMENT_CAPABILITY);
            capabilities.push(pilot_link::PLACEMENT_CONFIRMATION_CAPABILITY);
        }
        if self.power_enabled() {
            capabilities.push(pilot_link::POWER_CAPABILITY);
            let features = self.types.features();
            if features.sleep_enabled {
                capabilities.push(pilot_link::POWER_ENABLED_CAPABILITY);
            }
            if features.cannot_sleep {
                capabilities.push(pilot_link::CANNOT_SLEEP_CAPABILITY);
            }
            if features.sleep_storage {
                capabilities.push(pilot_link::SLEEP_STORAGE_CAPABILITY);
            }
        }
        if self.types.features().elastic {
            capabilities.push(pilot_link::ELASTIC_CAPABILITY);
        }
        #[cfg(unix)]
        if self.datacenter && datacenter::managed_address() {
            capabilities.push(ENDPOINT_CAPABILITY);
        }
        if self.types.offers_type_sleep() {
            capabilities.push(pilot_link::TYPE_SLEEP_CAPABILITY);
        }
        HostedHello {
            host_id: &self.enrollment.host_id,
            runtime_revision: &REVISION,
            revocation_sequence: self.revocation_sequence().unwrap_or(0),
            placement_boot_id,
            capabilities,
        }
    }

    pub(crate) fn authority_proof(
        &self,
        request: &HostAuthorityChallenge,
        epoch: u64,
        nonce: &str,
    ) -> Option<Value> {
        let state = self.state.lock().ok()?;
        let current = state.get().filter(|state| state.epoch == epoch)?;
        self.authority.proof(
            request,
            &self.enrollment.account_id,
            &self.enrollment.host_id,
            epoch,
            nonce,
            current.revocation_sequence(),
        )
    }

    pub(crate) fn clean_request_id(&self, id: &str) -> bool {
        !self.runtime.contains_credential(id.as_bytes())
    }

    pub(crate) fn begin(&self, epoch: u64) -> bool {
        self.data_ready.store(false, Ordering::Release);
        self.state.lock().is_ok_and(|mut file| {
            file.get().is_some_and(|state| epoch > state.epoch)
                && file.update(|state| state.epoch = epoch).is_ok()
        })
    }

    pub(crate) fn revocation_sequence(&self) -> Option<u64> {
        self.state
            .lock()
            .ok()?
            .get()
            .map(state::State::revocation_sequence)
    }

    pub(crate) fn verify_watermark(
        &self,
        epoch: u64,
        nonce: &str,
        through: u64,
        proof: &str,
    ) -> bool {
        self.data_ready.load(Ordering::Acquire)
            && self.revocation_sequence() == Some(through)
            && self.authority_times(
                proof,
                "pp-revocation-watermark+jwt",
                "paperplanes.pilot.reconcile.v1",
                &json!({
                    "account_id": self.enrollment.account_id, "host_id": self.enrollment.host_id,
                    "session_epoch": epoch, "nonce": nonce, "sequence": through,
                }),
            )
            .is_some_and(|(issued, expires)| {
                let now = unix_ms();
                self.clock_skew_ms
                    .store(issuer_clock_skew_ms(issued, now), Ordering::Relaxed);
                authorization_fresh(issued, expires, now / 1000)
            })
    }

    fn authority_times(
        &self,
        proof: &str,
        typ: &str,
        audience: &str,
        expected: &Value,
    ) -> Option<(u64, u64)> {
        let claims = verified_claims(proof, typ, |kid| {
            self.enrollment.customer_delete_keys.get(kid)
        })?;
        (self.bound(&claims)
            && claims["iss"] == self.enrollment.delete_issuer
            && claims["aud"] == audience
            && expected
                .as_object()
                .unwrap()
                .iter()
                .all(|(key, value)| claims[key] == *value))
        .then_some((claims["iat"].as_u64()?, claims["exp"].as_u64()?))
    }

    pub fn legacy_allowed(op: Op) -> bool {
        !matches!(
            op,
            Op::SandboxesExec | Op::SandboxesFilesRead | Op::SandboxesFilesWrite
        )
    }

    pub(crate) fn permits_legacy(&self, op: Op, params: &Params) -> bool {
        Self::legacy_allowed(op)
            && match params {
                Params::Create(params) => self.profile(&params.profile_id).is_none(),
                _ => true,
            }
    }

    pub(crate) fn report(
        &self,
        epoch: u64,
        sequence: u64,
        runtime_healthy: bool,
        active: u64,
        capacity: Option<capacity::Report>,
    ) -> Value {
        let now = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .expect("UTC timestamp");
        let ready = self.data_ready.load(Ordering::Acquire);
        let profiles = self.types.profiles(&self.enrollment.profiles);
        let healthy = runtime_healthy && ready && profiles.is_some();
        let draining = self
            .state
            .lock()
            .ok()
            .and_then(|file| file.get().map(|state| state.draining))
            .unwrap_or(true);
        let mut report = json!({
            "type": "host.inventory.report",
            "kind": "snapshot",
            "host_id": self.enrollment.host_id,
            "session_epoch": epoch,
            "sequence": sequence,
            "observed_at": now,
            "incarnation": self.incarnation,
            "placement": self.enrollment.placement,
            "profiles": profiles.unwrap_or_default(),
            "endpoint": { "data_origin": self.enrollment.data_origin, "ready": ready },
            "health": if healthy { "ready" } else { "degraded" },
            "draining": draining,
            "clock_skew_ms": self.clock_skew_ms.load(Ordering::Relaxed),
            "headroom": {
                "slots": if healthy { u64::from(self.enrollment.max_sandboxes).saturating_sub(active) } else { 0 },
                "cpu_millis": 0,
                "memory_bytes": 0,
                "disk_bytes": 0
            },
            "active_reservations": active,
        });
        if healthy && let Some(capacity) = capacity {
            report["capacity"] = json!(capacity.capacity);
            report["headroom"] = json!(capacity.headroom);
            if let Some(power) = capacity.power {
                report["power"] = power;
            }
        }
        report
    }

    pub(crate) async fn capacity(&self, power: bool) -> Option<capacity::Report> {
        let profile = match self.enrollment.profiles.as_slice() {
            [profile] => profile,
            _ => self.profile("default")?,
        };
        let resources = serde_json::from_value(profile.get("resources")?.clone()).ok()?;
        self.capacity
            .read(&self.runtime, resources, power && self.power_enabled())
            .await
    }

    pub(crate) fn image_check(&self) -> Option<&'static str> {
        self.capacity.image_check()
    }

    pub(crate) async fn image_check_ended(&self) {
        while self.image_check() == Some("checking") {
            tokio::time::sleep(Duration::from_secs(1)).await;
            self.capacity(false).await;
        }
    }

    pub(crate) fn active_signer_set(&self) -> Option<String> {
        if !self.data_ready.load(Ordering::Acquire) {
            return None;
        }
        self.state.lock().ok()?.get()?.signed_set.clone()
    }

    pub(crate) fn ack_signer_report(&self, digest: &str, kid: &str) {
        let Some(signed) = self.active_signer_set() else {
            return;
        };
        if hex::encode(Sha256::digest(signed.as_bytes())) != digest {
            return;
        }
        let Some(claims) = self.enrollment.signer_claims(&signed) else {
            return;
        };
        if !claims["signers"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|key| key["kid"] == kid))
        {
            return;
        }
        if let Ok(mut ack) = self.signer_ack.lock()
            && !ack
                .as_ref()
                .is_some_and(|ack| ack.digest == digest && ack.kid == kid)
        {
            *ack = Some(SignerAck {
                digest: digest.into(),
                kid: kid.into(),
                since: Instant::now(),
            });
        }
    }

    pub(crate) async fn prepare_data(&self) -> bool {
        if self.data_ready.load(Ordering::Acquire) {
            return true;
        }
        let _lane = self.security.lock().await;
        let state = self.state.lock().ok().and_then(|file| file.get().cloned());
        let Some(state) = state else { return false };
        let initial = &self.enrollment.initial_signer_set;
        let saved = state.signed_set.as_deref().filter(|saved| {
            self.enrollment.signer_version(saved) >= self.enrollment.signer_version(initial)
        });
        let params = json!({
            "account_id": self.enrollment.account_id, "host_id": self.enrollment.host_id,
            "signed_set": saved.unwrap_or(initial),
        });
        if self
            .install_signers(&params, Duration::from_secs(5))
            .await
            .is_err()
        {
            return false;
        }
        // Verify the last durable receipt against the running runtime. A reset
        // or incomplete restore must not reopen admissions with a stale cutoff.
        if let Some(revocation) = &state.last_revocation
            && !self
                .forward(HostedOp::RevokeAccess, revocation, Duration::from_secs(5))
                .await
                .is_ok_and(|result| {
                    self.matches_result(HostedOp::RevokeAccess, revocation, &result)
                })
        {
            return false;
        }
        self.data_ready.store(true, Ordering::Release);
        true
    }

    async fn install_signers(&self, params: &Value, timeout: Duration) -> HostedOutcome {
        let signed = params["signed_set"]
            .as_str()
            .ok_or((ErrorCode::InvalidParams, false))?;
        let version = self
            .enrollment
            .signer_version(signed)
            .ok_or((ErrorCode::Forbidden, false))?;
        let saved = self
            .state
            .lock()
            .map_err(|_| (ErrorCode::Internal, false))?
            .get()
            .ok_or((ErrorCode::Internal, false))?
            .signed_set
            .clone();
        if let Some(saved) = saved.as_deref() {
            let prior = self
                .enrollment
                .signer_version(saved)
                .ok_or((ErrorCode::Internal, false))?;
            if version < prior || (version == prior && signed != saved) {
                return Err((ErrorCode::Forbidden, false));
            }
            if version > prior {
                let old = self
                    .enrollment
                    .signer_claims(saved)
                    .ok_or((ErrorCode::Forbidden, false))?;
                let next = self
                    .enrollment
                    .signer_claims(signed)
                    .ok_or((ErrorCode::Forbidden, false))?;
                let ack = self
                    .signer_ack
                    .lock()
                    .map_err(|_| (ErrorCode::Internal, false))?;
                if !retains_signer_keys(
                    old["signers"].as_array().unwrap(),
                    next["signers"].as_array().unwrap(),
                    ack.as_ref(),
                    &hex::encode(Sha256::digest(saved.as_bytes())),
                ) {
                    return Err((ErrorCode::Forbidden, false));
                }
            }
        }
        let result = self
            .forward(HostedOp::InstallSigners, params, timeout)
            .await?;
        if !self.bound(&result) || result["version"].as_u64() != Some(version) {
            return Err((ErrorCode::ResultUnavailable, true));
        }
        if saved.as_deref() != Some(signed) {
            self.commit(|state| state.signed_set = Some(signed.into()))?;
        }
        Ok(result)
    }

    pub(crate) async fn execute(
        &self,
        request: &HostedRequest,
        received_ms: u64,
        received_at: Instant,
        cancelled: impl Fn() -> bool,
        legacy: &impl Runtime,
        audit_dispatch: impl FnOnce(Option<String>) -> Result<(), ErrorCode>,
    ) -> HostedOutcome {
        let op = request.op;
        if self
            .state
            .lock()
            .ok()
            .and_then(|file| file.get().map(|state| state.epoch))
            != Some(request.session_epoch)
        {
            return Err((ErrorCode::Cancelled, false));
        }
        let params_raw = request.params.get().as_bytes();
        if self.runtime.contains_credential(params_raw)
            || legacy.contains_credential(params_raw)
            || self.runtime.contains_credential(request.id.as_bytes())
            || legacy.contains_credential(request.id.as_bytes())
        {
            return Err((ErrorCode::InvalidParams, false));
        }
        let params = strict_json(params_raw).ok_or((ErrorCode::InvalidParams, false))?;
        let mut wire = json!({
            "type": request.kind, "session_epoch": request.session_epoch,
            "id": request.id, "op": op.as_str(), "params": params,
        });
        if let Some(operation) = placement::Operation::from_op(op) {
            if request.signer_set_version.is_some() {
                return Err((ErrorCode::InvalidParams, false));
            }
            let result = self
                .place_order(
                    operation,
                    &wire,
                    Budget::new(&params["budget"], received_ms, received_at, RESTORE_TIMEOUT),
                    cancelled,
                    legacy,
                    audit_dispatch,
                )
                .await?;
            return Ok(result);
        }
        if matches!(op, HostedOp::TypePut | HostedOp::TypeList) {
            let budget = Budget::new(&Value::Null, received_ms, received_at, RPC_TIMEOUT);
            let remaining = budget.remaining()?;
            let schema = if op == HostedOp::TypePut {
                "PilotPutRequest"
            } else {
                "PilotListRequest"
            };
            if request.signer_set_version.is_some() || !valid(schema, &wire) {
                return Err((ErrorCode::InvalidParams, false));
            }
            audit_dispatch(None).map_err(|code| (code, false))?;
            if op == HostedOp::TypePut {
                return self.put_type(params, &budget, cancelled).await;
            }
            if cancelled() {
                return Err((ErrorCode::Cancelled, false));
            }
            return self.types.list(&self.runtime, remaining).await;
        }
        if op == HostedOp::Elastic {
            if request.signer_set_version.is_some() {
                return Err((ErrorCode::InvalidParams, false));
            }
            return self
                .execute_elastic(
                    &params,
                    Budget::new(
                        &params["request"]["budget"],
                        received_ms,
                        received_at,
                        elastic::OP_TIMEOUT,
                    ),
                    cancelled,
                    legacy,
                    audit_dispatch,
                )
                .await;
        }
        if let Some(operation) = power::Operation::from_op(op) {
            if request.signer_set_version.is_some() {
                return Err((ErrorCode::InvalidParams, false));
            }
            return self
                .execute_power(
                    operation,
                    &wire,
                    Budget::new(&Value::Null, received_ms, received_at, power::OP_TIMEOUT),
                    cancelled,
                    legacy,
                    audit_dispatch,
                )
                .await;
        }
        let power_list = op == HostedOp::List && params.get("include_power").is_some();
        if power_list && !self.power_enabled()
            || params.get("include_cannot_sleep").is_some() && !self.types.features().cannot_sleep
        {
            return Err((ErrorCode::UnsupportedOp, false));
        }
        if op == HostedOp::List
            && !power_list
            && params["include_disk_released"] == true
            && let Some(params) = wire["params"].as_object_mut()
        {
            params.remove("include_disk_released");
        }
        let switches_revision =
            op == HostedOp::SnapshotRestore && params["source"].get("profile_revision").is_some();
        if switches_revision && !self.types.supported() {
            return Err((ErrorCode::UnsupportedOp, false));
        }
        let schema = if power_list {
            "PowerListRequest".into()
        } else if switches_revision {
            "PilotRestoreTypeRevisionRequest".into()
        } else {
            format!("{}.request", op.as_str())
        };
        if !valid(&schema, &wire) {
            return Err((ErrorCode::InvalidParams, false));
        }
        let mut body = if matches!(op, HostedOp::Delete | HostedOp::RevokeAccess) {
            params["request"].clone()
        } else {
            params.clone()
        };
        let identity = match op {
            HostedOp::Create | HostedOp::CreateStatus => &body["attempt"],
            HostedOp::SnapshotRestore => &body["create"]["attempt"],
            HostedOp::Get | HostedOp::Patch | HostedOp::Delete => &body["target"],
            _ => &body,
        };
        if !self.bound(identity) {
            return Err((ErrorCode::Forbidden, false));
        }
        let is_restore = op == HostedOp::SnapshotRestore;
        if op == HostedOp::Create || is_restore {
            #[cfg(unix)]
            if !self.datacenter_open(request.session_epoch) {
                return Err((ErrorCode::RuntimeUnavailable, false));
            }
            self.check_profile(
                if is_restore { &body["create"] } else { &body },
                is_restore,
                switches_revision,
            )?;
            if !self.data_ready.load(Ordering::Acquire) {
                return Err((ErrorCode::RuntimeUnavailable, false));
            }
        }
        let _mutation = match op {
            HostedOp::Create | HostedOp::Patch | HostedOp::Delete | HostedOp::SetDrain => Some(
                self.mutation
                    .try_lock()
                    .map_err(|_| (ErrorCode::Busy, false))?,
            ),
            _ => None,
        };
        let mut access = match op {
            HostedOp::InstallSigners | HostedOp::RevokeAccess => Some(self.security.lock().await),
            HostedOp::Create if request.signer_set_version.is_some() => {
                Some(self.security.lock().await)
            }
            _ => None,
        };
        if request.signer_set_version.is_some() {
            let installed = self
                .active_signer_set()
                .and_then(|signed| self.enrollment.signer_version(&signed));
            if !admits_reported_signer_version(
                request.signer_set_version,
                installed,
                op == HostedOp::Create && body["binding"].is_object(),
            ) {
                return Err((ErrorCode::Forbidden, false));
            }
        }
        if op == HostedOp::RevokeAccess {
            if body["kind"] == "trust_root"
                || !self
                    .authority_times(
                        params["authorization"].as_str().unwrap_or_default(),
                        "pp-host-revocation+jwt",
                        "paperplanes.pilot.revocation.v1",
                        &body,
                    )
                    .is_some_and(|(issued, expires)| {
                        authorization_fresh(issued, expires, unix_ms() / 1000)
                    })
            {
                return Err((ErrorCode::Forbidden, false));
            }
            let through = self
                .revocation_sequence()
                .ok_or((ErrorCode::Internal, false))?;
            if body["sequence"].as_u64().unwrap() > through + 1 {
                return Err((ErrorCode::InvalidParams, false));
            }
        }
        let delete_authorization = if op == HostedOp::Delete {
            Some(
                self.authorize_delete(&params)
                    .filter(|proof| {
                        authorization_fresh(proof.issued, proof.expires, unix_ms() / 1000)
                    })
                    .ok_or((ErrorCode::Forbidden, false))?,
            )
        } else {
            None
        };
        let key_id = delete_authorization
            .as_ref()
            .map(|proof| proof.key_id.clone())
            .or_else(|| body["originating_key_id"].as_str().map(str::to_owned));
        let budget_wire = if is_restore {
            &body["create"]["budget"]
        } else {
            &body["budget"]
        };
        let budget = Budget::new(
            budget_wire,
            received_ms,
            received_at,
            if is_restore {
                RESTORE_TIMEOUT
            } else {
                RPC_TIMEOUT
            },
        );
        budget.remaining()?;
        audit_dispatch(key_id).map_err(|code| (code, false))?;
        tokio::task::yield_now().await;
        if cancelled() {
            return Err((ErrorCode::Cancelled, false));
        }
        if let Some(proof) = delete_authorization {
            let consumed = self
                .state
                .lock()
                .map_err(|_| (ErrorCode::Internal, false))?
                .consume_delete(proof.id, proof.issued, proof.expires, unix_ms() / 1000)
                .map_err(|_| (ErrorCode::Internal, false))?;
            if !consumed || unix_ms() / 1000 >= proof.expires {
                return Err((ErrorCode::Forbidden, false));
            }
        }
        let remaining = budget.remaining()?;
        if let Some(deadline) = budget.deadline_ms {
            let wire =
                json!({"deadline_ms": deadline, "remaining_ms": remaining.as_millis() as u64});
            if is_restore {
                body["create"]["budget"] = wire;
            } else {
                body["budget"] = wire;
            }
        }
        if op == HostedOp::InstallSigners {
            return self.install_signers(&body, remaining).await;
        }
        if op == HostedOp::RevokeAccess {
            let state = self
                .state
                .lock()
                .map_err(|_| (ErrorCode::Internal, false))?;
            let current = state.get().ok_or((ErrorCode::Internal, false))?;
            if let Some(previous) = &current.last_revocation {
                self.remember_signer_revocation(previous, false)?;
            }
            if body["sequence"].as_u64() > Some(current.revocation_sequence()) {
                // The runtime may apply the revocation even if its reply is lost.
                self.remember_signer_revocation(&body, false)?;
            }
        }
        if op == HostedOp::Create {
            // A create can take as long as its sandbox needs to start, and taking access away
            // never waits for that. Which of the two the runtime gets first does not matter: it
            // checks the customer's key, grant and binding again when the sandbox is ready, and
            // the signer at every access.
            access.take();
        }
        let mut result = self
            .forward_bounded(op, &mut body, &budget, remaining)
            .await?;
        if op == HostedOp::CreateStatus && !request.placement {
            // This Console does not know the snapshot reasons of a placement.
            create_failure::generalize(&mut result, false);
        }
        if !self.matches_result(op, &body, &result)
            || serde_json::to_vec(&result).is_ok_and(|bytes| {
                self.runtime.contains_credential(&bytes) || legacy.contains_credential(&bytes)
            })
        {
            return Err((ErrorCode::ResultUnavailable, true));
        }
        if op == HostedOp::CreateStatus
            && result["state"] == "ready"
            && result["sandbox"]["target"]["generation"]
                .as_u64()
                .is_some_and(|generation| generation > 1)
        {
            result["sandbox"] = self
                .placed_sandbox(&result["sandbox"], &budget, legacy)
                .await?;
        }
        match op {
            HostedOp::RevokeAccess => {
                self.remember_signer_revocation(&body, true)?;
                let sequence = result["sequence"].as_u64().unwrap();
                let applied = self
                    .revocation_sequence()
                    .ok_or((ErrorCode::Internal, true))?;
                if sequence > applied {
                    self.commit(|state| state.last_revocation = Some(body))?;
                }
            }
            HostedOp::SetDrain => {
                self.commit(|state| state.draining = result["draining"].as_bool().unwrap())?
            }
            _ => {}
        }
        Ok(result)
    }

    fn remember_signer_revocation(
        &self,
        record: &Value,
        dispatched: bool,
    ) -> Result<(), (ErrorCode, bool)> {
        if let Some(kid) = revoked_signer(record) {
            let path = self.enrollment.signer_revocation_path(kid);
            let failed = (ErrorCode::Internal, dispatched);
            if !path.try_exists().map_err(|_| failed)? {
                state::write(&path, b"revoked\n", false).map_err(|_| failed)?;
            }
        }
        Ok(())
    }

    fn profile(&self, id: &str) -> Option<&Value> {
        self.enrollment
            .profiles
            .iter()
            .find(|profile| profile["profile_id"] == id)
    }

    fn check_profile(
        &self,
        body: &Value,
        restoring: bool,
        switches_revision: bool,
    ) -> Result<(), (ErrorCode, bool)> {
        let id = body["profile_id"].as_str().unwrap();
        let revision = body["profile_revision"].as_str().unwrap();
        let profile = if switches_revision {
            self.types
                .current_for_restore(&self.enrollment.profiles, id, revision)?
        } else {
            self.types
                .profile(&self.enrollment.profiles, id, revision, restoring)?
        };
        if profile["profile_revision"] != body["profile_revision"]
            || !body["binding"]["customer_intent"].is_null()
            || body["binding"]["operations"]
                .as_array()
                .is_some_and(|requested| {
                    let supported = profile["data_operations"].as_array().unwrap();
                    requested.iter().any(|op| !supported.contains(op))
                })
        {
            return Err((ErrorCode::Forbidden, false));
        }
        // The runtime owns atomic slot, lease and disk checks. Forward even when
        // it is full so the durable attempt can return a previous create outcome.
        Ok(())
    }

    fn bound(&self, value: &Value) -> bool {
        value["account_id"] == self.enrollment.account_id
            && value["host_id"] == self.enrollment.host_id
    }

    fn sandbox(&self, value: &Value) -> bool {
        self.bound(&value["target"])
            && value["data_origin"] == self.enrollment.data_origin
            && value["metadata"].get("ppr.ignore").is_none()
    }

    fn matches_result(&self, op: HostedOp, request: &Value, result: &Value) -> bool {
        match op {
            HostedOp::TypePut
            | HostedOp::TypeList
            | HostedOp::Elastic
            | HostedOp::Place
            | HostedOp::Confirm
            | HostedOp::Supersede
            | HostedOp::SleepPolicy
            | HostedOp::Sleep
            | HostedOp::Wake => false,
            HostedOp::Create | HostedOp::CreateStatus => {
                result["attempt"] == request["attempt"]
                    && (result["state"] != "ready"
                        || (self.sandbox(&result["sandbox"])
                            && (op != HostedOp::Create
                                || (result["sandbox"]["profile_id"] == request["profile_id"]
                                    && result["sandbox"]["profile_revision"]
                                        == request["profile_revision"]))))
            }
            HostedOp::SnapshotRestore => {
                self.matches_result(HostedOp::Create, &request["create"], result)
            }
            HostedOp::SnapshotGet => {
                result["source"]["id"] == request["sandbox_id"]
                    && result["id"] == request["snapshot_id"]
            }
            HostedOp::SnapshotList => true,
            HostedOp::Get => self.sandbox(result) && result["target"] == request["target"],
            HostedOp::List => result["items"].as_array().unwrap().iter().all(|item| {
                self.sandbox(item)
                    && (item.get("generation").is_none()
                        || item["generation"] == item["target"]["generation"])
            }),
            HostedOp::Patch => {
                result["mutation_id"] == request["mutation_id"]
                    && (result["state"] != "applied"
                        || (self.sandbox(&result["sandbox"])
                            && result["sandbox"]["target"] == request["target"]))
            }
            HostedOp::Delete => {
                result["operation_id"] == request["operation_id"]
                    && (result["state"] != "absent" || result["target"] == request["target"])
            }
            HostedOp::SetDrain => {
                self.bound(result)
                    && result["mutation_id"] == request["mutation_id"]
                    && result["draining"] == request["draining"]
            }
            HostedOp::RevokeAccess => {
                self.bound(result) && result["sequence"] == request["sequence"]
            }
            HostedOp::InstallSigners => {
                unreachable!("signer acknowledgments checked with the signed version")
            }
        }
    }

    fn authorize_delete(&self, params: &Value) -> Option<DeleteAuthorization> {
        let claims = verified_claims(
            params["authorization"].as_str()?,
            "pp-customer-delete+jwt",
            |kid| self.enrollment.customer_delete_keys.get(kid),
        )?;
        let body = &params["request"];
        let target = &body["target"];
        if !valid("DeleteAuthorizationClaims", &claims)
            || claims["iss"] != self.enrollment.delete_issuer
            || !self.bound(&claims)
            || claims["sandbox_id"] != target["sandbox_id"]
            || claims["generation"] != target["generation"]
            || claims["operation_id"] != body["operation_id"]
            || claims["originating_key_id"] != body["originating_key_id"]
        {
            return None;
        }
        Some(DeleteAuthorization {
            id: uuid::Uuid::parse_str(claims["jti"].as_str()?).ok()?,
            key_id: claims["key_id"].as_str()?.to_owned(),
            issued: claims["iat"].as_u64()?,
            expires: claims["exp"].as_u64()?,
        })
    }

    fn commit(&self, change: impl FnOnce(&mut state::State)) -> Result<(), (ErrorCode, bool)> {
        let result = self
            .state
            .lock()
            .map_err(|_| (ErrorCode::Internal, true))?
            .update(change)
            .map_err(|_| (ErrorCode::Internal, true));
        if result.is_err() {
            self.data_ready.store(false, Ordering::Release);
        }
        result
    }

    async fn forward_bounded(
        &self,
        op: HostedOp,
        body: &mut Value,
        budget: &Budget,
        mut remaining: Duration,
    ) -> HostedOutcome {
        loop {
            let result = self.forward(op, body, remaining).await;
            if op != HostedOp::List || result != Err((ErrorCode::ResultUnavailable, true)) {
                return result;
            }
            // Inventory is read-only. Shorten an oversized page without changing
            // its starting cursor or spending more than the original budget.
            let limit = body["limit"].as_u64().unwrap();
            if limit == 1 {
                return result;
            }
            body["limit"] = json!(limit / 2);
            remaining = budget.remaining()?;
        }
    }

    async fn forward(&self, op: HostedOp, body: &Value, timeout: Duration) -> HostedOutcome {
        forward(&self.runtime, op, body, timeout).await
    }
}

async fn forward(
    runtime: &HostedHttp,
    op: HostedOp,
    body: &Value,
    timeout: Duration,
) -> HostedOutcome {
    use HostedCredential::{CustomerDelete, Lifecycle, TrustAdmin};
    let (method, path, credential) = match op {
        HostedOp::Create => (Method::POST, "/hosted/v1/sandboxes", Lifecycle),
        HostedOp::CreateStatus => (Method::POST, "/hosted/v1/create-status", Lifecycle),
        HostedOp::SnapshotList => (Method::POST, "/hosted/v1/snapshots/list", Lifecycle),
        HostedOp::SnapshotGet => (Method::POST, "/hosted/v1/snapshots/get", Lifecycle),
        HostedOp::SnapshotRestore => (Method::POST, "/hosted/v1/snapshots/restore", Lifecycle),
        HostedOp::Get => (Method::POST, "/hosted/v1/sandboxes/get", Lifecycle),
        HostedOp::List => (Method::POST, "/hosted/v1/sandboxes/list", Lifecycle),
        HostedOp::Patch => (Method::PATCH, "/hosted/v1/sandboxes", Lifecycle),
        HostedOp::SetDrain => (Method::PUT, "/hosted/v1/drain", Lifecycle),
        HostedOp::RevokeAccess => (Method::POST, "/hosted/v1/revocations", Lifecycle),
        HostedOp::Delete => (Method::POST, "/hosted/v1/sandboxes/delete", CustomerDelete),
        HostedOp::InstallSigners => (Method::PUT, "/hosted/v1/signer-set", TrustAdmin),
        HostedOp::TypePut
        | HostedOp::TypeList
        | HostedOp::Elastic
        | HostedOp::Place
        | HostedOp::Confirm
        | HostedOp::Supersede
        | HostedOp::SleepPolicy
        | HostedOp::Sleep
        | HostedOp::Wake => return Err((ErrorCode::UnsupportedOp, false)),
    };
    let extended = op == HostedOp::List && body["include_disk_released"] == true;
    let powered = op == HostedOp::List && body["include_power"] == true;
    let reasons = powered && body["include_cannot_sleep"] == true;
    let mut runtime_body;
    let (path, body) = if extended || powered {
        runtime_body = body.clone();
        let params = runtime_body
            .as_object_mut()
            .expect("validated list request");
        params.remove("include_power");
        params.remove("include_disk_released");
        params.remove("include_cannot_sleep");
        let path = match (extended, powered) {
            (true, true) if reasons => {
                "/hosted/v1/sandboxes/list?power=1&cannot_sleep=1&disk_released=1"
            }
            (true, true) => "/hosted/v1/sandboxes/list?power=1&disk_released=1",
            (false, true) if reasons => "/hosted/v1/sandboxes/list?power=1&cannot_sleep=1",
            (false, true) => "/hosted/v1/sandboxes/list?power=1",
            _ => "/hosted/v1/sandboxes/list?disk_released=1",
        };
        (path, &runtime_body)
    } else {
        (path, body)
    };
    let mut result = runtime
        .send(method, path, credential, body, timeout)
        .await
        .map_err(|error| match error {
            HostedHttpError::Status(StatusCode::NOT_FOUND) | HostedHttpError::SandboxNotFound
                if matches!(op, HostedOp::Get | HostedOp::SnapshotGet) =>
            {
                (ErrorCode::NotFound, false)
            }
            HostedHttpError::Status(StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) => {
                (ErrorCode::InvalidParams, false)
            }
            HostedHttpError::Status(StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED) => {
                (ErrorCode::Forbidden, false)
            }
            // The delete was not accepted, so the Console may order it again.
            HostedHttpError::SandboxBusy => (ErrorCode::Busy, false),
            // An earlier try of this delete may have been accepted.
            HostedHttpError::BootConfirmationRequired => {
                (ErrorCode::BootConfirmationRequired, true)
            }
            HostedHttpError::InvalidResponse => (ErrorCode::ResultUnavailable, true),
            _ => (ErrorCode::RuntimeUnavailable, true),
        })?;
    if op == HostedOp::SnapshotGet {
        recovery::fit_backup(&mut result);
    }
    if matches!(
        op,
        HostedOp::Create | HostedOp::CreateStatus | HostedOp::SnapshotRestore
    ) {
        // A create or restore-as-copy never places a sandbox. A status can be about a placement.
        create_failure::generalize(&mut result, op == HostedOp::CreateStatus);
    }
    let mut reply = json!({
        "type": "hosted.response", "session_epoch": 1, "id": "reply",
        "op": op.as_str(), "status": "ok", "result": result,
    });
    if powered {
        return valid("PowerListResponse", &reply)
            .then_some(result)
            .ok_or((ErrorCode::ResultUnavailable, true));
    }
    if extended && let Some(items) = reply["result"]["items"].as_array_mut() {
        for item in items {
            if let Some(item) = item.as_object_mut()
                && item
                    .remove("disk_released")
                    .is_some_and(|released| released != true)
            {
                return Err((ErrorCode::ResultUnavailable, true));
            }
        }
    }
    let disk_size_mismatch = (op == HostedOp::CreateStatus
        || (op == HostedOp::SnapshotRestore && body["source"].get("profile_revision").is_some()))
        && valid("RestoreDiskSizeMismatchOutcome", &reply["result"]);
    let snapshot_failure =
        op == HostedOp::CreateStatus && valid("PlacementSnapshotFailure", &reply["result"]);
    if !disk_size_mismatch
        && !snapshot_failure
        && !valid(&format!("{}.response", op.as_str()), &reply)
    {
        return Err((ErrorCode::ResultUnavailable, true));
    }
    Ok(result)
}

fn revoked_signer(record: &Value) -> Option<&str> {
    (record["kind"] == "signer")
        .then(|| record["subject_id"].as_str())
        .flatten()
}

fn mutation_failure(error: HostedHttpError) -> (ErrorCode, bool) {
    match error {
        HostedHttpError::Status(StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) => {
            (ErrorCode::InvalidParams, false)
        }
        HostedHttpError::Status(StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED) => {
            (ErrorCode::Forbidden, false)
        }
        HostedHttpError::Status(StatusCode::CONFLICT) => (ErrorCode::RuntimeConflict, true),
        // The order was not carried out, so the Console may send it again.
        HostedHttpError::SandboxBusy => (ErrorCode::Busy, false),
        HostedHttpError::NoRoomToWake => (ErrorCode::RuntimeCapacityExceeded, false),
        HostedHttpError::WakeStorageUnavailable => (ErrorCode::BackupUnavailable, false),
        HostedHttpError::SleepUnavailable => (ErrorCode::SleepUnavailable, false),
        HostedHttpError::SandboxInUse(code) => (code, false),
        HostedHttpError::SandboxAwake => (ErrorCode::SandboxAwake, false),
        HostedHttpError::SandboxNotBackedUp(gap) => (ErrorCode::SandboxNotBackedUp(gap), false),
        HostedHttpError::PlacementReleased => (ErrorCode::PlacementReleased, false),
        HostedHttpError::InvalidResponse => (ErrorCode::ResultUnavailable, true),
        _ => (ErrorCode::RuntimeUnavailable, true),
    }
}

struct Budget {
    deadline_ms: Option<u64>,
    expires: Instant,
}

impl Budget {
    fn new(wire: &Value, received_ms: u64, received_at: Instant, maximum: Duration) -> Self {
        let deadline_ms = wire["deadline_ms"].as_u64();
        let remaining_ms = wire["remaining_ms"]
            .as_u64()
            .unwrap_or(maximum.as_millis() as u64);
        let wall_budget = deadline_ms.map_or(remaining_ms, |deadline| {
            deadline.saturating_sub(received_ms)
        });
        let available = Duration::from_millis(remaining_ms.min(wall_budget)).min(maximum);
        Self {
            deadline_ms,
            expires: received_at + available,
        }
    }

    fn remaining(&self) -> Result<Duration, (ErrorCode, bool)> {
        let local = self.expires.saturating_duration_since(Instant::now());
        let remaining = self.deadline_ms.map_or(local, |deadline| {
            local.min(Duration::from_millis(deadline.saturating_sub(unix_ms())))
        });
        if remaining.as_millis() == 0 {
            Err((ErrorCode::DeadlineExceeded, false))
        } else {
            Ok(remaining)
        }
    }
}

#[cfg(test)]
mod recorded_tests;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fences_a_stale_report_and_retains_old_keys_until_the_overlap_is_acknowledged() {
        let old = json!({"kid":"old","public_jwk":{"x":"original"}});
        let new = json!({"kid":"new","public_jwk":{"x":"rotated"}});
        let overlap = [old.clone(), new.clone()];
        assert!(retains_signer_keys(
            std::slice::from_ref(&old),
            &overlap,
            None,
            "v1"
        ));
        assert!(!admits_reported_signer_version(Some(1), Some(2), true));
        assert!(!admits_reported_signer_version(Some(2), None, true));
        assert!(!admits_reported_signer_version(Some(2), Some(2), false));
        assert!(admits_reported_signer_version(Some(2), Some(2), true));

        let mut ack = SignerAck {
            kid: "new".into(),
            digest: "v2".into(),
            since: Instant::now(),
        };
        let next = std::slice::from_ref(&new);
        assert!(!retains_signer_keys(&overlap, next, None, "v2"));
        assert!(!retains_signer_keys(&overlap, next, Some(&ack), "v2"));
        ack.since -= SIGNER_RETIREMENT_DELAY;
        assert!(!retains_signer_keys(&overlap, next, Some(&ack), "stale"));
        assert!(retains_signer_keys(&overlap, next, Some(&ack), "v2"));
        assert!(!retains_signer_keys(
            &overlap,
            std::slice::from_ref(&old),
            Some(&ack),
            "v2"
        ));
    }

    #[test]
    fn validates_both_console_signup_bundles_and_rejects_a_cross_tenant_signer_set() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        #[cfg(windows)]
        use sha2::{Digest, Sha256};
        let fixture = include_str!("../../../contracts/onboarding-tenant-trust.ndjson");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("enrollment.json");
        let mut documents = Vec::new();
        for line in fixture.lines() {
            let row: Value = serde_json::from_str(line).unwrap();
            let bytes = STANDARD.decode(row["bundle"].as_str().unwrap()).unwrap();
            let fingerprint = row["sha256"].as_str().unwrap();
            #[cfg(windows)]
            let (bytes, windows_fingerprint) = {
                assert_eq!(hex::encode(Sha256::digest(&bytes)), fingerprint);
                let mut document: Value = serde_json::from_slice(&bytes).unwrap();
                for field in [
                    "state_file",
                    "lifecycle_token_file",
                    "customer_delete_token_file",
                    "trust_admin_token_file",
                ] {
                    let relative = document[field].as_str().unwrap().trim_start_matches('/');
                    document[field] = json!(directory.path().join(relative));
                }
                let bytes = serde_json::to_vec(&document).unwrap();
                let fingerprint = hex::encode(Sha256::digest(&bytes));
                (bytes, fingerprint)
            };
            #[cfg(windows)]
            let fingerprint = windows_fingerprint.as_str();
            std::fs::write(&path, &bytes).unwrap();
            Hosted::check_pinned_enrollment(
                &path,
                row["account_id"].as_str().unwrap().into(),
                fingerprint,
            )
            .unwrap();
            documents.push(serde_json::from_slice::<Value>(&bytes).unwrap());
        }
        assert_eq!(documents.len(), 2);
        let mut crossed = documents[1].clone();
        crossed["initial_signer_set"] = documents[0]["initial_signer_set"].clone();
        let bytes = serde_json::to_vec(&crossed).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(
            Hosted::check_pinned_enrollment(
                &path,
                crossed["account_id"].as_str().unwrap().into(),
                &hex::encode(Sha256::digest(bytes))
            )
            .is_err()
        );
    }

    #[test]
    fn accepts_the_backup_coordination_report_without_storage_credentials() {
        let report = json!({
            "degraded": true,
            "reconciliation": {"status": "ok", "degraded": false, "consecutive_failures": 0},
            "backup": {
                "status": "failed", "degraded": true, "consecutive_failures": 2,
                "coordination": {"gc_blocks_transfers": true,
                    "oldest_registration": {"holder": uuid::Uuid::new_v4(), "age_seconds": 21601}},
                "hosted": true,
                "settings": {"interval_seconds": 300, "on_pause": true, "on_stop": true, "retention_days": 7}
            }
        });
        assert_eq!(recovery::report(&report).as_ref(), Some(&report));
        let mut unconfirmed = report.clone();
        unconfirmed["backup"]["coordination"]["gc_unconfirmed_write"] = json!(true);
        assert_eq!(recovery::report(&unconfirmed).as_ref(), Some(&report));
        unconfirmed["backup"]["coordination"]["gc_unconfirmed_write"] = json!("true");
        assert_eq!(recovery::report(&unconfirmed), None);
        let mut unexpected = report.clone();
        unexpected["backup"]["credentials"] = json!("unexpected");
        assert_eq!(recovery::report(&unexpected), Some(report));
    }

    #[tokio::test]
    async fn backup_details_pass_without_fields_the_console_does_not_know() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let runtime = HostedHttp::new(
            origin.parse().unwrap(),
            "test-lifecycle",
            "test-delete",
            "test-trust",
        )
        .unwrap();
        let (id, source) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let known = json!({
            "id": id, "status": "complete", "captured_at_ms": 1, "uploaded_bytes": 2,
            "source": {"id": source, "profile_id": "agent", "template_id": "agent", "node_id": "node",
                "state": "running", "labels": {"any.name": "kept"}, "created_at_ms": 1}
        });
        let changed = |path: &str, value: Value| {
            let mut backup = known.clone();
            let (parent, name) = path.rsplit_once('/').unwrap();
            backup.pointer_mut(parent).unwrap()[name] = value;
            backup
        };
        let rejected = Err((ErrorCode::ResultUnavailable, true));
        let cases = [
            (known.clone(), Ok(known.clone())),
            (
                changed("/restore_bytes", json!(9)),
                Ok(changed("/restore_bytes", json!(9))),
            ),
            (changed("/restore_bytes", json!(-1)), rejected.clone()),
            (
                changed("/generation", json!(2)),
                Ok(changed("/generation", json!(2))),
            ),
            (changed("/generation", json!(0)), rejected.clone()),
            (changed("/checked_at_ms", json!(3)), Ok(known.clone())),
            (
                changed("/source/new_field", json!({"a": 1})),
                Ok(known.clone()),
            ),
            // An unknown value can change the meaning, so it is never left out.
            (changed("/status", json!("new_status")), rejected.clone()),
            (changed("/error", json!("new_error")), rejected.clone()),
            (changed("/source/state", json!("new_state")), rejected),
        ];
        let replies = cases
            .iter()
            .map(|(reply, _)| ("POST", "/hosted/v1/snapshots/get", 200, reply.clone()))
            .collect();
        let fake = tokio::spawn(types::tests::fake_runtime_requests(listener, replies));
        let query =
            json!({"account_id": "a", "host_id": "h", "sandbox_id": source, "snapshot_id": id});
        for (reply, expected) in cases {
            let result = forward(&runtime, HostedOp::SnapshotGet, &query, RPC_TIMEOUT).await;
            assert_eq!(result, expected, "{reply}");
        }
        fake.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires two local runtime hosts and an isolated MinIO fixture"]
    async fn hosted_backup_minio_relay() {
        let variable = |name| std::env::var(name).expect(name);
        let snapshot = variable("PP_TEST_SNAPSHOT");
        let source = variable("PP_TEST_SOURCE");
        let account = variable("PP_TEST_ACCOUNT");
        let target = variable("PP_TEST_REPLACEMENT");
        let legacy_origin = variable("PP_TEST_REPLACEMENT_HEALTH").parse().unwrap();
        let management = variable("PP_TEST_REPLACEMENT_MANAGEMENT").parse().unwrap();
        let health = runtime_client::HttpRuntime::probe_health(&legacy_origin)
            .await
            .unwrap();
        assert!(recovery::report(&health.recovery.expect("recovery health")).is_some());
        let runtime = HostedHttp::new(
            management,
            &variable("PP_TEST_LIFECYCLE_TOKEN"),
            "isolated-unused-delete-token",
            "isolated-unused-trust-token",
        )
        .unwrap();
        let mut query = json!({"account_id": account, "host_id": target, "sandbox_id": source});
        let list = forward(&runtime, HostedOp::SnapshotList, &query, RPC_TIMEOUT)
            .await
            .unwrap();
        assert!(
            list["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|id| id == &snapshot)
        );
        query["snapshot_id"] = json!(snapshot);
        let metadata = forward(&runtime, HostedOp::SnapshotGet, &query, RPC_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(metadata["source"]["id"], source);
        assert_eq!(metadata["status"], "complete");

        let mut request = json!({
            "create": {
                "attempt": {"account_id": account, "host_id": target,
                    "operation_id": uuid::Uuid::new_v4(), "attempt_key": uuid::Uuid::new_v4()},
                "budget": {"deadline_ms": unix_ms() + 120_000, "remaining_ms": 120_000},
                "profile_id": "agent", "profile_revision": "r1", "metadata": {}
            },
            "source": {"sandbox_id": source, "snapshot_id": snapshot}
        });
        let restored = forward(
            &runtime,
            HostedOp::SnapshotRestore,
            &request,
            RESTORE_TIMEOUT,
        )
        .await
        .unwrap();
        assert_eq!(restored["state"], "ready", "{restored}");
        assert_eq!(restored["sandbox"]["target"]["host_id"], target);
        assert_ne!(restored["sandbox"]["target"]["sandbox_id"], source);
        println!(
            "RESTORED_SANDBOX={}",
            restored["sandbox"]["target"]["sandbox_id"]
                .as_str()
                .unwrap()
        );

        query["account_id"] = json!("other-account");
        let mut list_query = query.clone();
        list_query.as_object_mut().unwrap().remove("snapshot_id");
        assert_eq!(
            forward(&runtime, HostedOp::SnapshotList, &list_query, RPC_TIMEOUT).await,
            Err((ErrorCode::Forbidden, false))
        );
        assert_eq!(
            forward(&runtime, HostedOp::SnapshotGet, &query, RPC_TIMEOUT).await,
            Err((ErrorCode::Forbidden, false))
        );
        request["create"]["attempt"]["account_id"] = json!("other-account");
        assert_eq!(
            forward(
                &runtime,
                HostedOp::SnapshotRestore,
                &request,
                RESTORE_TIMEOUT
            )
            .await,
            Err((ErrorCode::Forbidden, false))
        );
    }

    #[test]
    fn reports_signed_issuer_time_relative_to_the_host_clock() {
        assert_eq!(issuer_clock_skew_ms(105, 103_250), 1_750);
        assert_eq!(issuer_clock_skew_ms(105, 107_500), -2_500);
        assert_eq!(
            issuer_clock_skew_ms(u64::MAX, 0),
            MAX_SAFE_JSON_INTEGER as i64
        );
    }

    #[test]
    fn remaining_budget_is_consumed_from_frame_receipt() {
        let now = unix_ms();
        let wire = json!({"deadline_ms": now + 10000, "remaining_ms": 100});
        let queued = Instant::now() - Duration::from_millis(101);
        assert_eq!(
            Budget::new(&wire, now, queued, RPC_TIMEOUT).remaining(),
            Err((ErrorCode::DeadlineExceeded, false))
        );
        let wire = json!({"deadline_ms": now - 1, "remaining_ms": 10000});
        assert_eq!(
            Budget::new(&wire, now, Instant::now(), RPC_TIMEOUT).remaining(),
            Err((ErrorCode::DeadlineExceeded, false))
        );
    }
}
