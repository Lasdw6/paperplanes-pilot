use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use pilot_audit::{
    ApprovalCheck, Audit, Event, GuardDecision, HostedRecord, IngressCounts, IngressEvent,
    IngressRecord, Record,
};
use pilot_guard::Guard;
use pilot_link::{
    Cancellation, Handler, HandlerError, HostAuthorityChallenge, HostedHello, HostedRequest,
    Received,
};
use pilot_proto::{
    ApprovalToken, ErrorCode, Identity, MAX_EXEC_TIMEOUT_MS, MAX_MESSAGE_BYTES,
    MAX_SAFE_JSON_INTEGER, Op, Outcome, Params, Request, Response, unix_ms, valid_identifier,
};
use runtime_client::{Runtime, RuntimeError, Sandbox, SandboxState};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{sync::Mutex, time::Instant};
use tokio::sync::Mutex as AsyncMutex;

#[cfg(unix)]
pub mod admin;
mod fleet;
mod hosted;
#[doc(hidden)]
pub use hosted::schema::strict_json;
pub use hosted::{EnrollmentError as HostedEnrollmentError, Hosted, authority_message};

pub struct Pilot<R> {
    identity: Identity,
    guard: AsyncMutex<Guard>,
    runtime: R,
    audit: Mutex<Audit>,
    hosted: Option<Hosted>,
}

struct Call {
    id: Option<String>,
    op: Option<Op>,
    received_at_ms: u64,
    started: Instant,
    guard: GuardDecision,
    approval: ApprovalCheck,
}

impl Call {
    fn new(received: &Received, runtime: &impl Runtime) -> Self {
        let request: Value = serde_json::from_str(received.request.get()).unwrap_or(Value::Null);
        let id = request
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| valid_identifier(id) && !runtime.contains_credential(id.as_bytes()))
            .map(str::to_owned);
        let op = request
            .get("op")
            .and_then(Value::as_str)
            .and_then(Op::parse);
        Self {
            id,
            op,
            received_at_ms: received.unix_ms,
            started: received.instant,
            guard: GuardDecision::NotEvaluated,
            approval: if op.is_some_and(Op::always_human) {
                ApprovalCheck::NotEvaluated
            } else {
                ApprovalCheck::NotRequired
            },
        }
    }
}

impl<R: Runtime> Pilot<R> {
    pub fn new(identity: Identity, guard: Guard, runtime: R, audit: Audit) -> Self {
        Self {
            identity,
            guard: AsyncMutex::new(guard),
            runtime,
            audit: Mutex::new(audit),
            hosted: None,
        }
    }

    pub fn with_hosted(mut self, path: &std::path::Path) -> Result<Self, HostedEnrollmentError> {
        self.hosted = Some(Hosted::load(path, &self.identity, &self.runtime)?);
        Ok(self)
    }

    pub async fn journal_status(&self) -> &'static str {
        self.guard.lock().await.journal_status()
    }

    fn audit(
        &self,
        call: &Call,
        event: Event,
        error: Option<ErrorCode>,
    ) -> Result<(), HandlerError> {
        self.audit
            .lock()
            .map_err(|_| HandlerError)?
            .record(&Record {
                event,
                account_id: &self.identity.account_id,
                pilot_id: &self.identity.pilot_id,
                request_id: call.id.as_deref(),
                op: call.op,
                received_at_ms: call.received_at_ms,
                guard: call.guard,
                approval: call.approval,
                error,
                duration_ms: call.started.elapsed().as_millis() as u64,
            })
            .map_err(|_| HandlerError)
    }

    fn finish(
        &self,
        call: Call,
        result: Result<Value, ErrorCode>,
    ) -> Result<Response, HandlerError> {
        let result = result.and_then(|value| {
            // The remaining space covers the bounded request id and response envelope.
            if serde_json::to_vec(&value)
                .map_err(|_| ErrorCode::Internal)?
                .len()
                > MAX_MESSAGE_BYTES - 512
            {
                return Err(ErrorCode::ResultUnavailable);
            }
            Ok(value)
        });
        let error = result.as_ref().err().copied();
        if error != Some(ErrorCode::RateLimited) {
            self.audit(&call, Event::Complete, error)?;
        }
        Ok(Response {
            id: call.id,
            outcome: match result {
                Ok(result) => Outcome::Ok { result },
                Err(code) => Outcome::Error { code },
            },
        })
    }

    async fn execute(
        &self,
        call: &mut Call,
        received: Received,
        cancellation: &Cancellation,
    ) -> Result<Value, ErrorCode> {
        let mut guard = self.guard.lock().await;
        guard
            .admit_request(call.started)
            .inspect_err(|_| call.guard = GuardDecision::Denied)?;
        if call.id.is_none() {
            return Err(ErrorCode::InvalidRequest);
        }
        let request: Request =
            serde_json::from_str(received.request.get()).map_err(|_| ErrorCode::InvalidRequest)?;
        if request.deadline_ms > MAX_SAFE_JSON_INTEGER {
            return Err(ErrorCode::InvalidRequest);
        }
        let op = Op::parse(&request.op).ok_or(ErrorCode::UnsupportedOp)?;
        let params = Params::parse(op, &request.params)?;
        check_deadline(request.deadline_ms)?;
        if let Some(hosted) = &self.hosted
            && !hosted.permits_legacy(op, &params)
        {
            call.guard = GuardDecision::Denied;
            return Err(ErrorCode::Forbidden);
        }
        guard
            .authorize_op(op, &params)
            .inspect_err(|_| call.guard = GuardDecision::Denied)?;
        call.guard = GuardDecision::Allowed;

        if let Params::AutomaticCapacity(command) = &params {
            if !self.fleet_operations() {
                return Err(ErrorCode::Forbidden);
            }
            drop(guard);
            return fleet::controller_socket(
                "automatic-capacity.sock",
                command,
                request.deadline_ms,
            )
            .await;
        }

        if matches!(op, Op::FleetCapabilities | Op::FleetPreflight) {
            if !self.fleet_operations() {
                return Err(ErrorCode::Forbidden);
            }
            let mut granted: Vec<&str> =
                guard.capabilities().iter().map(|op| op.as_str()).collect();
            granted.push("fleet.operations.v1");
            drop(guard);
            let mut result = fleet::diagnostics(op, &params, request.deadline_ms).await?;
            if op == Op::FleetCapabilities {
                result["pilot_version"] = json!(env!("CARGO_PKG_VERSION"));
                result["granted_operations"] = json!(granted);
            }
            return Ok(result);
        }

        let _mutation = match &self.hosted {
            Some(hosted) if op.mutates() => {
                Some(hosted.mutation.try_lock().map_err(|_| ErrorCode::Busy)?)
            }
            _ => None,
        };

        let verifies_approval =
            op.always_human() || matches!(request.approval, Some(ApprovalToken::WebAuthn(_)));
        let (nonce, _approval_key_lock) = if verifies_approval {
            let verification =
                guard.verify_current_approval(op, &params, request.approval.as_ref(), unix_ms());
            call.approval = match verification {
                Ok(_) => ApprovalCheck::Verified,
                Err(ErrorCode::ApprovalRequired) => ApprovalCheck::Missing,
                Err(ErrorCode::ApprovalInvalid) => ApprovalCheck::Invalid,
                Err(ErrorCode::ApprovalExpired) => ApprovalCheck::Expired,
                Err(ErrorCode::ApprovalReplayed) => ApprovalCheck::Replayed,
                Err(_) => ApprovalCheck::Unavailable,
            };
            let (nonce, lock) = verification?;
            (Some(nonce), lock)
        } else {
            (None, None)
        };

        if let Params::Create(_) = &params {
            guard
                .check_capacity(0)
                .inspect_err(|_| call.guard = GuardDecision::Denied)?;
            let existing = self.runtime.list_sandboxes().await.map_err(map_runtime)?;
            guard
                .check_capacity(existing.len())
                .inspect_err(|_| call.guard = GuardDecision::Denied)?;
        }
        if op != Op::SandboxesGet
            && let Some(id) = params.sandbox_target()
        {
            self.visible_sandbox(call, id).await?;
        }

        check_deadline(request.deadline_ms)?;
        if op.mutates() {
            check_cancellation(cancellation)?;
        }
        if let Some(nonce) = nonce {
            if approval_expired(request.approval.as_ref()) {
                call.approval = ApprovalCheck::Expired;
                return Err(ErrorCode::ApprovalExpired);
            }
            guard
                .consume_approval(nonce)
                .inspect_err(|_| call.approval = ApprovalCheck::Unavailable)?;
            call.approval = ApprovalCheck::Consumed;
        }
        if op.mutates() {
            self.audit(call, Event::Dispatch, None)
                .map_err(|_| ErrorCode::Internal)?;
            // Let the link observe a disconnect that arrived during journal or audit I/O.
            tokio::task::yield_now().await;
            check_deadline(request.deadline_ms)?;
            if verifies_approval {
                if approval_expired(request.approval.as_ref()) {
                    return Err(ErrorCode::ApprovalExpired);
                }
                if guard.journal_status() != "healthy" {
                    call.approval = ApprovalCheck::Unavailable;
                    return Err(ErrorCode::Internal);
                }
            }
        }
        self.dispatch(call, op, params, cancellation).await
    }

    async fn visible_sandbox(&self, call: &mut Call, id: &str) -> Result<Sandbox, ErrorCode> {
        let sandbox = self.runtime.get_sandbox(id).await.map_err(map_runtime)?;
        if sandbox.summary.id != id {
            return Err(ErrorCode::ResultUnavailable);
        }
        if sandbox.ignored {
            call.guard = GuardDecision::Denied;
            return Err(ErrorCode::NotFound);
        }
        Ok(sandbox)
    }

    async fn dispatch(
        &self,
        call: &mut Call,
        op: Op,
        params: Params,
        cancellation: &Cancellation,
    ) -> Result<Value, ErrorCode> {
        let result = match (op, params) {
            (Op::Health, Params::Empty(_)) => {
                json!(self.runtime.health().await.map_err(map_runtime)?)
            }
            (Op::SandboxesList, Params::Empty(_)) => {
                let sandboxes = self.runtime.list_sandboxes().await.map_err(map_runtime)?;
                let visible: Vec<_> = sandboxes
                    .into_iter()
                    .filter(|sandbox| {
                        !sandbox.ignored && sandbox.summary.state != SandboxState::Dead
                    })
                    .map(|sandbox| sandbox.summary)
                    .collect();
                json!({ "sandboxes": visible })
            }
            (Op::SandboxesGet, Params::Sandbox(params)) => {
                let sandbox = self.visible_sandbox(call, &params.sandbox_id).await?;
                // The v0 summary cannot represent retained disks. Keep the
                // target available for approval-gated deletion and report a
                // missing sandbox only when the runtime verifies absence.
                if sandbox.summary.state == SandboxState::Dead {
                    return Err(ErrorCode::ResultUnavailable);
                }
                json!(sandbox.summary)
            }
            (Op::SandboxesCreate, Params::Create(params)) => {
                let key_input = serde_json::to_vec(&("pilot.v0.create", &self.identity, &call.id))
                    .map_err(|_| ErrorCode::Internal)?;
                let key = hex::encode(Sha256::digest(key_input));
                check_cancellation(cancellation)?;
                let sandbox = self
                    .runtime
                    .create_sandbox(&params.profile_id, &key)
                    .await
                    .map_err(map_runtime)?;
                if sandbox.ignored {
                    return Err(ErrorCode::ResultUnavailable);
                }
                json!(sandbox.summary)
            }
            (Op::SandboxesPause, Params::Sandbox(params)) => {
                check_cancellation(cancellation)?;
                self.runtime
                    .pause_sandbox(&params.sandbox_id)
                    .await
                    .map_err(map_runtime)?;
                json!({})
            }
            (Op::SandboxesResume, Params::Sandbox(params)) => {
                check_cancellation(cancellation)?;
                self.runtime
                    .resume_sandbox(&params.sandbox_id)
                    .await
                    .map_err(map_runtime)?;
                json!({})
            }
            (Op::SandboxesDelete, Params::Sandbox(params)) => {
                check_cancellation(cancellation)?;
                self.runtime
                    .delete_sandbox(&params.sandbox_id)
                    .await
                    .map_err(map_runtime)?;
                json!({})
            }
            (Op::SandboxesExec, Params::Exec(params)) => {
                check_cancellation(cancellation)?;
                let result = self
                    .runtime
                    .exec_sandbox(
                        &params.sandbox_id,
                        &params.argv,
                        params.timeout_ms.unwrap_or(MAX_EXEC_TIMEOUT_MS),
                    )
                    .await
                    .map_err(map_runtime)?;
                json!(result)
            }
            (Op::SandboxesFilesRead, Params::FileRead(params)) => {
                check_cancellation(cancellation)?;
                let bytes = self
                    .runtime
                    .read_file(&params.sandbox_id, &params.path)
                    .await
                    .map_err(map_runtime)?;
                json!({ "data_base64": STANDARD.encode(bytes) })
            }
            (Op::SandboxesFilesWrite, Params::FileWrite(params)) => {
                let bytes = params.bytes()?;
                check_cancellation(cancellation)?;
                self.runtime
                    .write_file(&params.sandbox_id, &params.path, bytes)
                    .await
                    .map_err(map_runtime)?;
                json!({})
            }
            (Op::ProfilesList, Params::Empty(_)) => {
                let profiles = self.runtime.list_profiles().await.map_err(map_runtime)?;
                json!({ "profiles": profiles })
            }
            (Op::PilotInfo, Params::Empty(_)) => json!({ "version": env!("CARGO_PKG_VERSION") }),
            (Op::HostAssess | Op::HostInstall | Op::HostInstallManaged, _) => {
                return Err(ErrorCode::UnsupportedOp);
            }
            _ => return Err(ErrorCode::Internal),
        };
        Ok(result)
    }
}

fn check_cancellation(cancellation: &Cancellation) -> Result<(), ErrorCode> {
    if cancellation.is_cancelled() {
        Err(ErrorCode::Cancelled)
    } else {
        Ok(())
    }
}

fn check_deadline(deadline_ms: u64) -> Result<(), ErrorCode> {
    if deadline_ms <= unix_ms() {
        Err(ErrorCode::DeadlineExceeded)
    } else {
        Ok(())
    }
}

fn approval_expired(approval: Option<&ApprovalToken>) -> bool {
    approval.is_some_and(|approval| approval.payload().expires_at_ms <= unix_ms())
}

fn map_runtime(error: RuntimeError) -> ErrorCode {
    match error {
        RuntimeError::NotFound => ErrorCode::NotFound,
        RuntimeError::Conflict => ErrorCode::RuntimeConflict,
        RuntimeError::CapacityExceeded => ErrorCode::RuntimeCapacityExceeded,
        RuntimeError::Unavailable => ErrorCode::RuntimeUnavailable,
        RuntimeError::InvalidResponse => ErrorCode::ResultUnavailable,
    }
}

#[async_trait]
impl<R: Runtime> Handler for Pilot<R> {
    async fn handle(
        &self,
        received: Received,
        cancellation: &Cancellation,
    ) -> Result<Response, HandlerError> {
        let mut call = Call::new(&received, &self.runtime);
        let result = self.execute(&mut call, received, cancellation).await;
        self.finish(call, result)
    }

    fn busy(&self, received: Received) -> Response {
        Response {
            id: Call::new(&received, &self.runtime).id,
            outcome: Outcome::Error {
                code: ErrorCode::Busy,
            },
        }
    }

    fn ingress(&self, counts: IngressCounts, closed: bool) -> Result<(), HandlerError> {
        self.audit
            .lock()
            .map_err(|_| HandlerError)?
            .ingress(&IngressRecord {
                event: if closed {
                    IngressEvent::IngressLimitClosed
                } else {
                    IngressEvent::IngressSummary
                },
                account_id: &self.identity.account_id,
                pilot_id: &self.identity.pilot_id,
                recorded_at_ms: unix_ms(),
                counts,
            })
            .map_err(|_| HandlerError)
    }

    async fn prepare_hosted_session(&self) {
        if let Some(hosted) = &self.hosted {
            hosted.refresh_types_for_new_session().await;
        }
    }

    async fn refresh_hosted_features(&self) {
        if let Some(hosted) = &self.hosted {
            hosted.refresh_types().await;
        }
    }

    fn hosted_hello(&self) -> Option<HostedHello<'_>> {
        self.hosted.as_ref().map(Hosted::hello)
    }

    fn begin_hosted_session(&self, epoch: u64) -> bool {
        self.hosted
            .as_ref()
            .is_some_and(|hosted| hosted.begin(epoch))
    }

    fn hosted_revocations_verified(
        &self,
        epoch: u64,
        nonce: &str,
        through: u64,
        proof: &str,
    ) -> bool {
        self.hosted
            .as_ref()
            .is_some_and(|hosted| hosted.verify_watermark(epoch, nonce, through, proof))
    }

    fn hosted_authority_proof(
        &self,
        request: &HostAuthorityChallenge,
        epoch: u64,
        nonce: &str,
    ) -> Option<serde_json::Value> {
        self.hosted.as_ref()?.authority_proof(request, epoch, nonce)
    }

    fn hosted_request_id_valid(&self, id: &str) -> bool {
        !self.runtime.contains_credential(id.as_bytes())
            && self
                .hosted
                .as_ref()
                .is_some_and(|hosted| hosted.clean_request_id(id))
    }

    fn host_operation(&self, text: &str, epoch: u64) -> Result<&'static str, &'static str> {
        let hosted = self.hosted.as_ref().ok_or("host_operations_unavailable")?;
        if self.runtime.contains_credential(text.as_bytes()) || !hosted.clean_request_id(text) {
            return Err("invalid_request");
        }
        hosted::operations::enqueue(text, epoch, &self.identity, hosted.hello().host_id)
    }

    #[cfg(unix)]
    fn datacenter_host(&self) -> bool {
        self.hosted.as_ref().is_some_and(Hosted::datacenter_host)
    }

    #[cfg(unix)]
    async fn datacenter_frame(
        &self,
        text: &str,
        epoch: u64,
        nonce: &str,
        reconciled: bool,
    ) -> Option<Value> {
        let hosted = self.hosted.as_ref()?;
        if self.runtime.contains_credential(text.as_bytes()) || !hosted.clean_request_id(text) {
            return None;
        }
        hosted
            .datacenter_frame(text, epoch, nonce, reconciled)
            .await
    }

    fn fleet_operations(&self) -> bool {
        self.hosted.is_none() && fleet::enabled()
    }

    fn fleet_operation(&self, text: &str) -> bool {
        self.fleet_operations()
            && !self.runtime.contains_credential(text.as_bytes())
            && fleet::enqueue(text, &self.identity)
    }

    fn fleet_progress(&self, durable_results: bool) -> Vec<Value> {
        if self.fleet_operations() {
            fleet::progress(durable_results)
        } else {
            Vec::new()
        }
    }

    fn fleet_operation_state(&self) -> Option<(uuid::Uuid, bool)> {
        self.fleet_operations()
            .then(fleet::operation_state)
            .flatten()
    }

    fn fleet_reconcile_results(&self) -> bool {
        self.fleet_operations() && fleet::durable_results_enabled()
    }

    fn hosted_signer_ack(&self, digest: &str, kid: &str) {
        if let Some(hosted) = &self.hosted {
            hosted.ack_signer_report(digest, kid);
        }
    }

    fn hosted_placement_ready(&self) -> bool {
        self.hosted.as_ref().is_some_and(Hosted::placement_ready)
    }

    fn hosted_signer_set(&self) -> Option<String> {
        self.hosted.as_ref()?.active_signer_set()
    }

    fn hosted_placement_confirmation(&self) -> Option<Value> {
        self.hosted.as_ref()?.placement_confirmation()
    }

    fn hosted_image_check(&self) -> Option<&'static str> {
        self.hosted.as_ref()?.image_check()
    }

    async fn hosted_image_check_ended(&self) {
        if let Some(hosted) = &self.hosted {
            hosted.image_check_ended().await;
        }
    }

    async fn hosted_report(
        &self,
        epoch: u64,
        sequence: u64,
        health: Option<pilot_link::HealthReport>,
        capacity: bool,
        power: bool,
    ) -> Result<Value, HandlerError> {
        let hosted = self.hosted.as_ref().ok_or(HandlerError)?;
        let (_, active, runtime_health, capacity, _) = tokio::join!(
            hosted.prepare_data(),
            self.runtime.list_sandboxes(),
            self.runtime.health(),
            async {
                if capacity || power {
                    hosted.capacity(power).await
                } else {
                    None
                }
            },
            hosted.refresh_types(),
        );
        let active = active.ok().map(|items| {
            items
                .iter()
                .filter(|sandbox| sandbox.summary.state != SandboxState::Dead)
                .count() as u64
        });
        let mut report = hosted.report(
            epoch,
            sequence,
            runtime_health.is_ok() && active.is_some(),
            active.unwrap_or_default(),
            capacity,
        );
        if let Some(health) = health {
            report["telemetry"] = hosted::health::report(health, runtime_health.is_ok(), active);
            if health.recovery
                && let Some(recovery) = runtime_health.ok().and_then(|health| health.recovery)
                && let Some(recovery) = hosted::recovery::report(&recovery)
            {
                report["telemetry"]["recovery"] = recovery;
            }
            if health.operations
                && let Some((operation, draining)) =
                    hosted::operations::status(&self.identity.account_id, hosted.hello().host_id)
            {
                report["operation"] = operation;
                if draining {
                    report["draining"] = json!(true);
                }
            }
        }
        Ok(report)
    }

    async fn handle_hosted(
        &self,
        request: HostedRequest,
        received_ms: u64,
        received_at: Instant,
        cancellation: &Cancellation,
    ) -> Value {
        let Some(hosted) = &self.hosted else {
            return request.response(Err((ErrorCode::UnsupportedOp, false)));
        };
        let record = |event, customer_key_id: Option<String>, error| {
            self.audit
                .lock()
                .map_err(|_| ErrorCode::Internal)?
                .hosted(&HostedRecord {
                    event,
                    account_id: &self.identity.account_id,
                    pilot_id: &self.identity.pilot_id,
                    host_id: hosted.hello().host_id,
                    session_epoch: request.session_epoch,
                    request_id: &request.id,
                    op: request.op.as_str(),
                    customer_key_id: customer_key_id.as_deref(),
                    received_at_ms: received_ms,
                    duration_ms: received_at.elapsed().as_millis() as u64,
                    error,
                })
                .map_err(|_| ErrorCode::Internal)
        };
        let outcome = hosted
            .execute(
                &request,
                received_ms,
                received_at,
                || cancellation.is_cancelled(),
                &self.runtime,
                |key_id| record(Event::Dispatch, key_id, None),
            )
            .await;
        if record(
            Event::Complete,
            None,
            outcome.as_ref().err().map(|(code, _)| *code),
        )
        .is_err()
        {
            return request.response(Err((
                ErrorCode::Internal,
                request.op != pilot_link::HostedOp::TypeList
                    && (outcome.is_ok() || outcome.as_ref().is_err_and(|(_, sent)| *sent)),
            )));
        }
        request.response(outcome)
    }
}
