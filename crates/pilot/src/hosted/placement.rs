use super::*;
use pilot_proto::valid_identifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use uuid::Uuid;

// Each enrolled sandbox can have a confirmation and a supersession pending.
const ORDERS_PER_SANDBOX: usize = 2;
const JOURNAL_BYTES_PER_ORDER: usize = 448;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Operation {
    Place,
    Confirm,
    Supersede,
}

impl Operation {
    pub(super) fn from_op(op: HostedOp) -> Option<Self> {
        match op {
            HostedOp::Place => Some(Self::Place),
            HostedOp::Confirm => Some(Self::Confirm),
            HostedOp::Supersede => Some(Self::Supersede),
            _ => None,
        }
    }

    fn contract(
        self,
    ) -> (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    ) {
        match self {
            Self::Place => (
                "PlaceRequest",
                "PlaceClaims",
                "PlaceResponse",
                "pp-placement-place+jwt",
                "/hosted/v1/placements",
            ),
            Self::Confirm => (
                "ConfirmRequest",
                "ConfirmClaims",
                "ConfirmResponse",
                "pp-placement-confirm+jwt",
                "/hosted/v1/placements/confirm",
            ),
            Self::Supersede => (
                "SupersedeRequest",
                "SupersedeClaims",
                "SupersedeResponse",
                "pp-placement-supersede+jwt",
                "/hosted/v1/placements/supersede",
            ),
        }
    }
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    sandbox: Uuid,
    generation: u64,
    // A confirmation has no successor. A supersede names the next placement.
    successor_host: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    envelope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
}

/// Held while a release or confirmation of a sandbox runs. The connection that brought it
/// may be gone already, and the Console may have sent it again.
struct OrderTurn<'a> {
    running: &'a Mutex<HashSet<Uuid>>,
    sandbox: Uuid,
}

impl<'a> OrderTurn<'a> {
    fn take(running: &'a Mutex<HashSet<Uuid>>, sandbox: Uuid) -> Result<Self, (ErrorCode, bool)> {
        let free = running
            .lock()
            .map_err(|_| (ErrorCode::Internal, false))?
            .insert(sandbox);
        if !free {
            // It may be this very order that runs.
            return Err((ErrorCode::Busy, true));
        }
        Ok(Self { running, sandbox })
    }
}

impl Drop for OrderTurn<'_> {
    fn drop(&mut self) {
        if let Ok(mut running) = self.running.lock() {
            running.remove(&self.sandbox);
        }
    }
}

/// How far the Console's clock may run ahead, in seconds.
const CLOCK_DIFFERENCE: u64 = 30;
/// A release that expired this long ago cannot reach the runtime any more.
const RELEASE_LAPSED_AFTER: u64 = 60 + CLOCK_DIFFERENCE;

impl Pending {
    /// Without a recorded boot or expiry, an order might still arrive.
    fn lapsed(&self, boot: Option<Uuid>, now: u64) -> bool {
        self.boot_id
            .is_some_and(|recorded| boot.is_some_and(|boot| boot != recorded))
            || self
                .expires_at
                .is_some_and(|expires| expires.saturating_add(RELEASE_LAPSED_AFTER) <= now)
    }

    fn same_order(&self, other: &Self) -> bool {
        self.sandbox == other.sandbox
            && self.generation == other.generation
            && self.successor_host == other.successor_host
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    account: String,
    host: String,
    pending: BTreeSet<Pending>,
    #[serde(skip)]
    limit: usize,
}

impl Journal {
    fn read(
        path: &Path,
        account: &str,
        host: &str,
        max_sandboxes: u32,
    ) -> Result<Self, (ErrorCode, bool)> {
        let failed = (ErrorCode::Internal, false);
        let limit = (max_sandboxes as usize).saturating_mul(ORDERS_PER_SANDBOX);
        // Keep journals written under a higher enrollment limit readable after resizing.
        match state::open_journal(path) {
            Ok(bytes) => {
                let mut journal: Self = serde_json::from_reader(bytes).map_err(|_| failed)?;
                if journal.account != account || journal.host != host {
                    return Err(failed);
                }
                journal.limit = limit;
                Ok(journal)
            }
            Err(EnrollmentError::MissingJournal) => Ok(Self {
                account: account.to_owned(),
                host: host.to_owned(),
                pending: BTreeSet::new(),
                limit,
            }),
            Err(_) => Err(failed),
        }
    }

    fn save(&self, path: &Path, dispatched: bool) -> Result<(), (ErrorCode, bool)> {
        // One atomic replace makes either the old or the new pending set durable.
        let failed = (ErrorCode::Internal, dispatched);
        let mut bytes = serde_json::to_vec(self).map_err(|_| failed)?;
        if bytes.len() > 512 + self.pending.len().saturating_mul(JOURNAL_BYTES_PER_ORDER) {
            return Err(failed);
        }
        bytes.push(b'\n');
        state::write(path, &bytes, false).map_err(|_| (ErrorCode::Internal, dispatched))
    }

    fn has_order_for(&self, sandbox: Uuid) -> bool {
        self.pending.iter().any(|order| order.sandbox == sandbox)
    }

    fn record(&mut self, order: &Pending) -> Result<bool, (ErrorCode, bool)> {
        if self.pending.contains(order) {
            return Ok(false);
        }
        let existing = self
            .pending
            .iter()
            .find(|pending| pending.same_order(order));
        if let Some(existing) = existing.cloned() {
            self.pending.remove(&existing);
        } else if self.pending.len() >= self.limit {
            return Err((ErrorCode::Busy, false));
        }
        self.pending.insert(order.clone());
        Ok(true)
    }

    fn retire_stale(&mut self, incoming: &Pending, boot: Uuid, now: u64) -> bool {
        let blocked = |pending: &Pending| {
            pending.same_order(incoming)
                && (pending.envelope == incoming.envelope
                    || pending.boot_id.is_some_and(|recorded| recorded != boot)
                    || pending.expires_at.is_some_and(|expires| expires <= now))
        };
        let found = self.pending.iter().any(blocked);
        // A release that the runtime got just before may still go through.
        self.pending.retain(|pending| {
            !blocked(pending)
                || pending.successor_host.is_some()
                    && pending.expires_at.is_some()
                    && !pending.lapsed(Some(boot), now)
        });
        found
    }

    /// The runtime confirms a sandbox only if it has no release for this or a later
    /// generation. So a confirm also settles such a release that never got an answer, if it
    /// lapsed before the confirm was `sent`.
    fn acknowledge(&mut self, receipt: &Pending, sent: u64) {
        self.pending.retain(|pending| {
            !pending.same_order(receipt)
                && !(receipt.successor_host.is_some()
                    && pending.successor_host.is_none()
                    && pending.sandbox == receipt.sandbox
                    && pending.generation <= receipt.generation)
                && !(receipt.successor_host.is_none()
                    && pending.successor_host.is_some()
                    && pending.sandbox == receipt.sandbox
                    && pending.generation >= receipt.generation
                    && pending.lapsed(receipt.boot_id, sent))
        });
    }
}

impl Hosted {
    pub(super) fn placement_boot_id(&self) -> Option<Uuid> {
        self.types.features().placement_boot
    }

    /// What the last probe said. Nothing while the runtime does not answer, because
    /// its database may have been replaced since.
    pub(crate) fn placement_confirmation(&self) -> Option<Value> {
        let features = self.types.features();
        if features.probe_failed {
            return None;
        }
        let confirmation = features.confirmation?;
        let mut report = json!({
            "boot_id": features.placement_boot?,
            "waits_for_confirmation": confirmation.waits,
        });
        if let Some(database) = confirmation.database {
            report["database_id"] = json!(database);
        }
        Some(report)
    }

    fn placement_journal_path(&self) -> PathBuf {
        self.enrollment
            .state_file
            .with_added_extension("placements")
    }

    fn placement_journal(&self) -> Result<Journal, (ErrorCode, bool)> {
        Journal::read(
            &self.placement_journal_path(),
            &self.enrollment.account_id,
            &self.enrollment.host_id,
            self.enrollment.max_sandboxes,
        )
    }

    /// Read again, because orders for other sandboxes were recorded while this one ran.
    /// Nothing else may run between this and the next `save`, so there is no `await`.
    fn journal_after_the_order(&self) -> Result<Journal, (ErrorCode, bool)> {
        self.placement_journal().map_err(|(code, _)| (code, true))
    }

    /// Whether Pilot knows which orders are open. An open one blocks only its own sandbox.
    pub(crate) fn placement_ready(&self) -> bool {
        self.placement_journal().is_ok()
    }

    #[cfg(test)]
    fn no_open_orders(&self) -> bool {
        self.placement_journal()
            .is_ok_and(|journal| journal.pending.is_empty())
    }

    fn verify_placement_order(&self, raw: &str, typ: &str, schema: &str) -> Option<Value> {
        let state = self.state.lock().ok()?;
        let installed = state.get()?;
        let signers = self
            .enrollment
            .signer_claims(installed.signed_set.as_deref()?)?;
        let claims = enrollment::verified_claims_bounded(raw, typ, 63 * 1024, |kid| {
            if !valid_identifier(kid)
                || installed.last_revocation.as_ref().and_then(revoked_signer) == Some(kid)
                || self
                    .enrollment
                    .signer_revocation_path(kid)
                    .try_exists()
                    .unwrap_or(true)
            {
                return None;
            }
            signers["signers"]
                .as_array()?
                .iter()
                .find(|key| key["kid"] == kid)?
                .get("public_jwk")
        })?;
        let issued = claims["iat"].as_u64()?;
        let expires = claims["exp"].as_u64()?;
        let target = &claims["target"];
        (valid(schema, &claims)
            && claims["iss"] == self.enrollment.bootstrap_issuer()
            && self.bound(target)
            && sandbox_id(target).is_some()
            && parse_uuid(&claims["boot_id"]).is_some()
            && (1..=300).contains(&expires.saturating_sub(issued)))
        .then_some(claims)
    }

    pub(super) async fn place_order(
        &self,
        operation: Operation,
        wire: &Value,
        budget: Budget,
        cancelled: impl FnOnce() -> bool,
        legacy: &impl Runtime,
        audit_dispatch: impl FnOnce(Option<String>) -> Result<(), ErrorCode>,
    ) -> HostedOutcome {
        let features = self.types.features();
        if features.probe_failed {
            return Err((ErrorCode::RuntimeUnavailable, false));
        }
        let Some(boot) = features.placement_boot else {
            return Err((ErrorCode::UnsupportedOp, false));
        };
        let (request_schema, claims_schema, response_schema, typ, path) = operation.contract();
        if !valid(request_schema, wire) {
            return Err((ErrorCode::InvalidParams, false));
        }
        let params = &wire["params"];
        let raw = params["signed_order"].as_str().expect("validated order");
        let denied = (ErrorCode::Forbidden, false);
        let claims = self
            .verify_placement_order(raw, typ, claims_schema)
            .ok_or(denied)?;
        let target = &claims["target"];
        let order = &claims["order"];
        if !placement_order_valid(operation, target, order)
            || serde_json::to_vec(&claims).is_ok_and(|bytes| {
                self.runtime.contains_credential(&bytes) || legacy.contains_credential(&bytes)
            })
        {
            return Err(denied);
        }
        let order_boot = parse_uuid(&claims["boot_id"]).expect("validated boot");
        let expires_at = claims["exp"].as_u64().expect("validated expiry");
        let pending = (operation != Operation::Place).then(|| Pending {
            sandbox: sandbox_id(target).expect("validated sandbox"),
            generation: target["generation"].as_u64().expect("validated generation"),
            successor_host: order["successor"]["host_id"].as_str().map(str::to_owned),
            envelope: hex::encode(Sha256::digest(raw)),
            boot_id: Some(order_boot),
            expires_at: Some(expires_at),
        });
        let now = unix_ms() / 1000;
        if claims["iat"].as_u64().unwrap() > now.saturating_add(CLOCK_DIFFERENCE) {
            return Err(denied);
        }
        let _turn = pending
            .as_ref()
            .map(|order| OrderTurn::take(&self.running_orders, order.sandbox))
            .transpose()?;
        let stale = if order_boot != boot {
            Some(ErrorCode::RuntimeConflict)
        } else if expires_at <= now {
            Some(ErrorCode::DeadlineExceeded)
        } else {
            None
        };
        if let Some(code) = stale {
            if let Some(order) = &pending {
                let mut journal = self.placement_journal()?;
                if journal.retire_stale(order, boot, now) {
                    // Retire blocked envelopes while preserving the earlier dispatch's
                    // uncertainty. A fresh order can recover its durable runtime receipt.
                    journal.save(&self.placement_journal_path(), true)?;
                    return Err((code, true));
                }
            }
            return Err((code, false));
        }
        if operation == Operation::Place {
            #[cfg(unix)]
            if !self.datacenter_open(wire["session_epoch"].as_u64().unwrap_or_default()) {
                return Err((ErrorCode::RuntimeUnavailable, false));
            }
            let sandbox = sandbox_id(target).expect("validated sandbox");
            let open = self
                .placement_journal()
                .map_or(true, |journal| journal.has_order_for(sandbox));
            if open || !self.data_ready.load(Ordering::Acquire) {
                return Err((ErrorCode::Busy, false));
            }
        }
        budget.remaining()?;
        audit_dispatch(None).map_err(|code| (code, false))?;
        if cancelled() {
            return Err((ErrorCode::Cancelled, false));
        }
        let journal_path = self.placement_journal_path();
        let mut earlier = None;
        if let Some(order) = &pending {
            let mut journal = self.placement_journal()?;
            earlier = journal
                .pending
                .iter()
                .find(|entry| entry.same_order(order))
                .cloned();
            let was_pending = earlier.is_some();
            if journal.record(order)? {
                #[cfg(all(test, unix))]
                crash_tests::checkpoint(crash_tests::Boundary::BeforeJournal);
                journal.save(&journal_path, was_pending)?;
                #[cfg(all(test, unix))]
                crash_tests::checkpoint(crash_tests::Boundary::AfterJournal);
            }
        }
        let remaining = budget.remaining()?;
        let request = json!({"signed_order": raw, "budget": {
            "deadline_ms": params["budget"]["deadline_ms"],
            "remaining_ms": remaining.as_millis() as u64,
        }});
        let reply = self
            .runtime
            .send(
                Method::POST,
                path,
                HostedCredential::Lifecycle,
                &request,
                remaining,
            )
            .await;
        let mut result = match reply {
            Ok(result) => result,
            Err(error) => {
                let refused = matches!(
                    error,
                    HostedHttpError::Status(
                        StatusCode::FORBIDDEN
                            | StatusCode::UNAUTHORIZED
                            | StatusCode::BAD_REQUEST
                            | StatusCode::UNPROCESSABLE_ENTITY
                    ) | HostedHttpError::SandboxAwake
                        | HostedHttpError::SandboxNotBackedUp(_)
                        | HostedHttpError::PlacementReleased
                );
                let nothing_to_confirm = operation == Operation::Confirm
                    && match error {
                        HostedHttpError::SandboxNotFound => true,
                        HostedHttpError::Status(StatusCode::CONFLICT) => {
                            self.ended_for_good(target, &budget).await
                        }
                        _ => false,
                    };
                let code = if nothing_to_confirm {
                    ErrorCode::NotFound
                } else {
                    mutation_failure(error).0
                };
                if (refused || nothing_to_confirm)
                    && let Some(order) = &pending
                {
                    let mut journal = self.journal_after_the_order()?;
                    // A definite answer retires this envelope even on retry.
                    journal.pending.remove(order);
                    let was_pending = earlier.is_some();
                    // It does not settle an earlier release without an answer. Only the
                    // word that the sandbox still belongs here does, once the earlier order
                    // cannot arrive any more.
                    let settled = earlier.as_ref().is_none_or(|earlier| {
                        matches!(
                            code,
                            ErrorCode::SandboxAwake | ErrorCode::SandboxNotBackedUp(_)
                        ) && earlier.lapsed(Some(boot), now)
                    });
                    if !settled && operation == Operation::Supersede {
                        journal.pending.extend(earlier.take());
                    }
                    journal.save(&journal_path, was_pending)?;
                    return Err((code, !settled));
                }
                return Err((code, !refused));
            }
        };
        if operation == Operation::Place {
            super::create_failure::generalize(&mut result, true);
        }
        let mut response = wire.clone();
        response["type"] = json!("hosted.response");
        response.as_object_mut().unwrap().remove("params");
        response["status"] = json!("ok");
        response["result"] = result;
        let result = &response["result"];
        if !valid(response_schema, &response)
            || serde_json::to_vec(result).is_ok_and(|bytes| {
                self.runtime.contains_credential(&bytes) || legacy.contains_credential(&bytes)
            })
        {
            return Err((ErrorCode::ResultUnavailable, true));
        }
        if operation == Operation::Place {
            let attempt = &result["attempt"];
            if !self.bound(attempt)
                || attempt["attempt_key"] != order["operation_id"]
                || attempt["operation_id"] != order["operation_id"]
            {
                return Err((ErrorCode::ResultUnavailable, true));
            }
            if result["state"] == "ready" {
                let sandbox = &result["sandbox"];
                if !same_target(&sandbox["target"], target)
                    || sandbox["profile_id"] != order["profile_id"]
                    || sandbox["profile_revision"] != order["profile_revision"]
                    || sandbox["revision"].as_u64() <= order["revision_floor"].as_u64()
                {
                    return Err((ErrorCode::ResultUnavailable, true));
                }
                let current = self.placed_sandbox(sandbox, &budget, legacy).await?;
                response["result"]["sandbox"] = current;
            }
        } else {
            if !same_target(&result["target"], target)
                || parse_uuid(&result["boot_id"]) != Some(boot)
                || result["final_snapshot"]["generation"].as_u64() > target["generation"].as_u64()
            {
                return Err((ErrorCode::ResultUnavailable, true));
            }
            if let Some(order) = &pending {
                let mut journal = self.journal_after_the_order()?;
                #[cfg(all(test, unix))]
                crash_tests::checkpoint(crash_tests::Boundary::BeforeAcknowledgement);
                journal.acknowledge(order, now);
                journal.save(&journal_path, true)?;
            }
        }
        Ok(response.as_object_mut().unwrap().remove("result").unwrap())
    }

    /// The runtime refuses to confirm an expired or deleted sandbox with the same
    /// conflict as one that another order holds, so ask for its state. An expired
    /// generation never runs again, and a deleted one is not found.
    async fn ended_for_good(&self, target: &Value, budget: &Budget) -> bool {
        let Ok(remaining) = budget.remaining() else {
            return false;
        };
        let reply = self
            .runtime
            .send(
                Method::POST,
                "/hosted/v1/sandboxes/get",
                HostedCredential::Lifecycle,
                &json!({"target": target}),
                remaining.min(Duration::from_secs(5)),
            )
            .await;
        match reply {
            Ok(current) => {
                same_target(&current["target"], target)
                    && matches!(current["state"].as_str(), Some("expired" | "deleted"))
            }
            Err(error) => matches!(error, HostedHttpError::SandboxNotFound),
        }
    }

    /// A ready answer shows the sandbox as it was at its start. Its time can be over
    /// before the Console sees that answer, so give it the sandbox as it is now. An
    /// ended one never runs again in this generation. The runtime itself says when
    /// the sandbox was deleted and nothing of it is left.
    pub(super) async fn placed_sandbox(
        &self,
        started: &Value,
        budget: &Budget,
        legacy: &impl Runtime,
    ) -> HostedOutcome {
        let unavailable = (ErrorCode::ResultUnavailable, true);
        if !self.sandbox(started) {
            return Err(unavailable);
        }
        if started["state"] == "deleted" {
            return Ok(started.clone());
        }
        let current = self.current_sandbox(&started["target"], budget).await?;
        match current["state"].as_str() {
            Some("running") => Ok(started.clone()),
            Some("expired" | "stopped")
                if current["profile_id"] == started["profile_id"]
                    && current["profile_revision"] == started["profile_revision"]
                    && current["revision"].as_u64() >= started["revision"].as_u64()
                    && serde_json::to_vec(&current).is_ok_and(|bytes| {
                        !self.runtime.contains_credential(&bytes)
                            && !legacy.contains_credential(&bytes)
                    }) =>
            {
                Ok(current)
            }
            _ => Err(unavailable),
        }
    }

    pub(super) async fn check_live_target(
        &self,
        target: &Value,
        budget: &Budget,
    ) -> Result<(), (ErrorCode, bool)> {
        if self.current_sandbox(target, budget).await?["state"] != "running" {
            return Err((ErrorCode::ResultUnavailable, true));
        }
        Ok(())
    }

    async fn current_sandbox(&self, target: &Value, budget: &Budget) -> HostedOutcome {
        let unavailable = (ErrorCode::ResultUnavailable, true);
        let timeout = budget
            .remaining()
            .map_err(|_| unavailable)?
            .min(Duration::from_secs(5));
        let current = self
            .forward(HostedOp::Get, &json!({"target": target}), timeout)
            .await
            .map_err(|_| unavailable)?;
        if !self.sandbox(&current) || !same_target(&current["target"], target) {
            return Err(unavailable);
        }
        Ok(current)
    }
}

fn parse_uuid(value: &Value) -> Option<Uuid> {
    Uuid::parse_str(value.as_str()?)
        .ok()
        .filter(|id| !id.is_nil())
}

fn sandbox_id(target: &Value) -> Option<Uuid> {
    parse_uuid(&target["sandbox_id"])
}

fn same_sandbox(first: &Value, second: &Value) -> bool {
    first["account_id"] == second["account_id"]
        && sandbox_id(first).is_some()
        && sandbox_id(first) == sandbox_id(second)
}

fn same_target(first: &Value, second: &Value) -> bool {
    same_sandbox(first, second)
        && first["host_id"] == second["host_id"]
        && first["generation"] == second["generation"]
}

fn next_generation(first: &Value, second: &Value) -> bool {
    same_sandbox(first, second)
        && first["generation"]
            .as_u64()
            .and_then(|generation| generation.checked_add(1))
            == second["generation"].as_u64()
}

/// Whether the control plane attests that the earlier copy cannot run again by itself.
/// A stopped server can be started again. It keeps its old copy asleep then only if it
/// waits for a confirmation, which the control plane must have seen it report. Nothing
/// on this server can check that.
fn released(fence: &Value) -> bool {
    matches!(
        fence["kind"].as_str(),
        Some("runtime_released" | "instance_stopped" | "instance_terminated")
    )
}

fn placement_order_valid(operation: Operation, target: &Value, order: &Value) -> bool {
    match operation {
        Operation::Confirm => true,
        Operation::Supersede => next_generation(target, &order["successor"]),
        Operation::Place => {
            let previous = &order["predecessor"];
            let source = &order["source"];
            if !next_generation(previous, target) {
                return false;
            }
            if source["kind"] == "retained_disk" {
                return order["fence"]["kind"] == "local_retained_disk"
                    && previous["host_id"] == target["host_id"]
                    && order["fallback"].is_null();
            }
            if !released(&order["fence"]) || parse_uuid(&source["snapshot_id"]).is_none() {
                return false;
            }
            let fallback = &order["fallback"];
            if fallback.is_null() {
                return source["generation"] == previous["generation"]
                    && previous["host_id"] != target["host_id"];
            }
            let release = &fallback["snapshot_release"];
            let Some(chain) = fallback["superseded"].as_array() else {
                return false;
            };
            let mut latest = &release["target"];
            if !released(&release["fence"])
                || parse_uuid(&fallback["latest_confirmed_snapshot_id"])
                    != parse_uuid(&source["snapshot_id"])
                || latest["generation"] != source["generation"]
            {
                return false;
            }
            for entry in chain {
                if !released(&entry["fence"]) || !next_generation(latest, &entry["target"]) {
                    return false;
                }
                latest = &entry["target"];
            }
            same_target(latest, previous)
        }
    }
}

#[cfg(all(test, unix))]
#[path = "placement_crash_tests.rs"]
mod crash_tests;

#[cfg(test)]
#[path = "placement_relay_tests.rs"]
pub(super) mod relay_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Value {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../contracts/pilot-protocol/v1/placement-power/fixtures/placement.json"
        ))
        .unwrap();
        fixtures["valid"][0]["value"].clone()
    }

    #[test]
    fn a_signed_shape_still_needs_the_next_generation_and_qualified_fence() {
        let mut claims = claims();
        let applies = |claims: &Value| {
            placement_order_valid(Operation::Place, &claims["target"], &claims["order"])
        };
        assert!(applies(&claims));
        for kind in ["owner_destroyed", "unreachable"] {
            claims["order"]["fence"]["kind"] = json!(kind);
            assert!(!applies(&claims));
        }
        for kind in ["runtime_released", "instance_stopped"] {
            claims["order"]["fence"]["kind"] = json!(kind);
            assert!(applies(&claims));
        }
        claims["target"]["generation"] = json!(3);
        assert!(!applies(&claims));
        claims["target"]["generation"] = json!(2);
        claims["target"]["account_id"] = json!("another-account");
        assert!(!applies(&claims));
    }

    #[test]
    fn every_fence_of_a_fallback_follows_the_same_rule() {
        let mut claims = claims();
        let target = |host: &str, generation: u64| {
            let mut target = claims["target"].clone();
            target["host_id"] = json!(host);
            target["generation"] = json!(generation);
            target
        };
        let fence = json!({"kind":"instance_stopped","evidence_id":"evidence"});
        let snapshot = claims["order"]["source"]["snapshot_id"].clone();
        let (first, second, third) = (target("first", 1), target("second", 2), target("dest", 3));
        claims["target"] = third;
        claims["order"]["predecessor"] = second.clone();
        claims["order"]["fence"] = fence.clone();
        claims["order"]["fallback"] = json!({
            "latest_confirmed_snapshot_id": snapshot,
            "snapshot_release": {"target": first, "fence": fence},
            "superseded": [{
                "target": second, "fence": fence,
                "started_from": {"kind":"snapshot","snapshot_id":snapshot},
            }],
        });
        let applies = |claims: &Value| {
            valid("PlaceClaims", claims)
                && placement_order_valid(Operation::Place, &claims["target"], &claims["order"])
        };
        assert!(applies(&claims));
        for place in [
            "/order/fence",
            "/order/fallback/snapshot_release/fence",
            "/order/fallback/superseded/0/fence",
        ] {
            for kind in ["owner_destroyed", "unreachable"] {
                let mut refused = claims.clone();
                refused.pointer_mut(place).unwrap()["kind"] = json!(kind);
                assert!(!applies(&refused), "{place} {kind}");
            }
            let mut unproven = claims.clone();
            *unproven.pointer_mut(place).unwrap() = json!({"kind":"instance_stopped"});
            assert!(!applies(&unproven), "{place} without evidence");
        }
    }

    #[test]
    fn only_an_exact_or_independently_stale_pending_envelope_is_retired() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("placements");
        let current_boot = Uuid::from_u128(1);
        let order = Pending {
            sandbox: Uuid::from_u128(2),
            generation: 1,
            successor_host: None,
            envelope: "first-envelope".into(),
            boot_id: Some(current_boot),
            expires_at: Some(20),
        };
        let incoming = Pending {
            envelope: "different-expired-envelope".into(),
            expires_at: Some(9),
            ..order.clone()
        };
        let mut journal = Journal::read(&path, "account", "host", 1).unwrap();
        journal.record(&order).unwrap();
        assert!(!journal.retire_stale(&incoming, current_boot, 10));
        assert!(journal.retire_stale(&incoming, current_boot, 20));

        let legacy_order = Pending {
            boot_id: None,
            expires_at: None,
            ..order
        };
        journal.record(&legacy_order).unwrap();
        assert!(!journal.retire_stale(&incoming, Uuid::from_u128(3), 30));
        assert!(journal.retire_stale(&legacy_order, Uuid::from_u128(3), 30));
    }

    #[test]
    fn pending_orders_survive_a_reload_until_a_matching_receipt_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("placements");
        let mut journal = Journal::read(&path, "account", "host", 256).unwrap();
        let confirm = Pending {
            sandbox: Uuid::from_u128(1),
            generation: 1,
            successor_host: None,
            envelope: "signed-confirm".into(),
            boot_id: None,
            expires_at: None,
        };
        let supersede = Pending {
            successor_host: Some("next".into()),
            ..confirm.clone()
        };
        let unrelated = Pending {
            sandbox: Uuid::from_u128(2),
            ..confirm.clone()
        };
        journal
            .pending
            .extend([confirm.clone(), supersede.clone(), unrelated.clone()]);
        for n in 3..=240 {
            journal
                .record(&Pending {
                    sandbox: Uuid::from_u128(n),
                    ..confirm.clone()
                })
                .unwrap();
        }
        journal.save(&path, false).unwrap();
        let resized = Journal::read(&path, "account", "host", 10).unwrap();
        assert_eq!(resized.pending.len(), 241);
        assert!(Journal::read(&path, "account", "other", 256).is_err());
        let mut restarted = Journal::read(&path, "account", "host", 256).unwrap();
        assert_eq!(restarted.pending.len(), 241);
        restarted.acknowledge(&supersede, 0);
        restarted.save(&path, true).unwrap();
        let restarted = Journal::read(&path, "account", "host", 256).unwrap();
        assert!(!restarted.pending.contains(&confirm));
        assert!(!restarted.pending.contains(&supersede));
        assert!(restarted.pending.contains(&unrelated));
    }
}
