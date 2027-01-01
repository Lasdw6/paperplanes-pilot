//! Moves a finished server to other public addresses. Its name, certificate, runtime and
//! sandboxes stay as they are.
//!
//! The change is saved with the install, one at a time. The old address stays the current one
//! until the Console confirmed its outside check of the new one, so a power cut or a change
//! that never works leaves the server where it was.

use super::{
    Pin, Wire, assertion, certificate, document_in, endpoint, endpoint::Proofs, executor,
    freshness, sha256, text, worker::Operation, worker::update,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pilot_proto::{ErrorCode, Identity, unix_ms};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;

/// A change that is not confirmed by then goes back to the old address.
const GIVE_UP_MS: u64 = 60 * 60 * 1000;
const MANIFEST_BYTES: usize = 8 * 1024;

/// The address in use, and the approval behind it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Endpoint {
    pub(super) operation_id: String,
    pub(super) revision: u64,
    pub(super) sha256: String,
    pub(super) data: Value,
}

impl Endpoint {
    /// The first revision is the approved install plan itself.
    pub(super) fn first(plan: &Value, plan_sha256: &str) -> Self {
        Self {
            operation_id: plan["operation_id"].as_str().unwrap_or_default().to_owned(),
            revision: 1,
            sha256: plan_sha256.to_owned(),
            data: plan["data"].clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Prepared,
    Accepted,
    Applying,
    Active,
    Restoring,
    Restored,
    Cancelled,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    pub(super) operation_id: String,
    seq: u64,
    pub(super) phase: Phase,
    pub(super) revision: u64,
    prep: String,
    /// When it was prepared, and after the approval when that was issued.
    since_ms: u64,
    manifest_sha256: Option<String>,
    /// The new name and addresses, and after the approval the whole new endpoint.
    pub(super) data: Value,
    pub(super) verifier: Value,
    /// This server sees the new records and serves a good certificate.
    visible: bool,
    error_code: Option<String>,
    retry_at_ms: Option<u64>,
    pub(super) proofs: Proofs,
}

impl Change {
    /// Whether the proxy still has to answer on the new address.
    pub(super) fn open(&self) -> bool {
        matches!(
            self.phase,
            Phase::Prepared | Phase::Accepted | Phase::Applying
        )
    }

    fn go(&mut self, phase: Phase) {
        self.phase = phase;
        self.seq += 1;
        self.error_code = None;
        self.retry_at_ms = None;
    }

    pub(super) fn cancel(&mut self) {
        if self.open() || self.phase == Phase::Restoring {
            self.go(Phase::Cancelled);
        }
    }

    /// The stage of an address proof, and the digest it rests on.
    pub(super) fn proof_stage(&self) -> Result<(endpoint::Stage, String), ErrorCode> {
        let approved = || self.manifest_sha256.clone().ok_or(ErrorCode::Forbidden);
        match self.phase {
            Phase::Prepared => Ok((endpoint::Stage::Prepared, sha256(&self.prep))),
            Phase::Applying if self.visible => Ok((endpoint::Stage::Issued, approved()?)),
            Phase::Accepted | Phase::Applying => Ok((endpoint::Stage::Accepted, approved()?)),
            _ => Err(ErrorCode::Forbidden),
        }
    }

    /// Whether the Console may confirm its outside check, for the first time or again.
    pub(super) fn confirmable(&self) -> bool {
        (self.phase == Phase::Applying && self.visible) || self.phase == Phase::Active
    }

    /// What the Console's confirmation has to name.
    pub(super) fn endpoint(&self) -> Option<Endpoint> {
        Some(Endpoint {
            operation_id: self.operation_id.clone(),
            revision: self.revision,
            sha256: self.manifest_sha256.clone()?,
            data: self.data.clone(),
        })
    }

    /// The outside check is confirmed, so the new address is the current one.
    pub(super) fn commit(&mut self) -> Option<Endpoint> {
        self.go(Phase::Active);
        self.endpoint()
    }

    pub(super) fn status(&self) -> Value {
        let mut status = json!({
            "operation_id": self.operation_id,
            "seq": self.seq,
            "revision": self.revision,
            "manifest_sha256": self.manifest_sha256,
            "phase": self.phase,
        });
        if let Some(code) = &self.error_code {
            status["error_code"] = json!(code);
        }
        if let Some(at) = self.retry_at_ms {
            status["retry_at_ms"] = json!(at);
        }
        if let Some(confirmed) = &self.proofs.confirmed {
            status["https_proof_sha256"] = json!(confirmed.proof_sha256);
        }
        status
    }

    fn prepared(&self) -> Value {
        json!({"prep_bytes": URL_SAFE_NO_PAD.encode(&self.prep)})
    }
}

/// Read the change with this ID, whatever became of it.
pub(super) fn find<'a>(operation: &'a Operation, id: &Value) -> Result<&'a Change, ErrorCode> {
    operation
        .managed
        .as_ref()
        .and_then(|managed| managed.change.as_ref())
        .filter(|change| *id == change.operation_id)
        .ok_or(ErrorCode::NotFound)
}

/// Save what the change would be. Nothing is approved yet, and only the proxy looks at it.
/// `served` is what the address in use served right before this.
pub(super) fn prepare(
    operation: &mut Operation,
    input: &Value,
    served: Result<certificate::Found, ErrorCode>,
) -> Result<Value, ErrorCode> {
    let current = operation.endpoint().ok_or(ErrorCode::NotFound)?;
    let id = text(&input["operation_id"])?;
    let same = |change: &Change| {
        ["hostname", "addresses"]
            .into_iter()
            .all(|field| input[field] == change.data[field])
    };
    let managed = operation.managed.as_ref().ok_or(ErrorCode::NotFound)?;
    // The Console asks for another change only after it ended this one, for example because the new
    // address stopped answering. The old address is still the current one then, and a late
    // confirmation no longer finds the change that it names.
    if let Some(change) = &managed.change
        && change.operation_id == id
    {
        return if same(change) {
            Ok(change.prepared())
        } else {
            Err(ErrorCode::RuntimeConflict)
        };
    }
    // An address with the owner's own certificate is another kind of change.
    if input["data_mode"] != current.data["mode"] || input["hostname"] != current.data["hostname"] {
        return Err(ErrorCode::UnsupportedOp);
    }
    if input["base_revision"] != current.revision
        || input["base_sha256"] != current.sha256
        || id == operation.operation_id
        || id == current.operation_id
    {
        return Err(ErrorCode::RuntimeConflict);
    }
    endpoint::addresses(&input["addresses"])?;
    let served = served?;
    let plan = operation.plan.as_ref().ok_or(ErrorCode::NotFound)?;
    let revision = current.revision + 1;
    let prep = json!({
        "schema": "paperplanes.datacenter-endpoint-prep.v1",
        "operation_id": id,
        "install_operation_id": operation.operation_id,
        "account_id": plan["account_id"],
        "host_id": plan["host_id"],
        "managed_pilot_id": plan["managed_pilot_id"],
        "base_revision": current.revision,
        "base_sha256": current.sha256,
        "revision": revision,
        "data_mode": current.data["mode"],
        "hostname": current.data["hostname"],
        "addresses": input["addresses"],
        "ca_directory": current.data["ca_directory"],
        "acme_account_spki_sha256": current.data["acme_account_spki_sha256"],
        "served_spki_sha256": served.spki,
    });
    super::schema_in(Wire::V2, "endpoint-prep", &prep)?;
    let change = Change {
        operation_id: id.to_owned(),
        seq: 1,
        phase: Phase::Prepared,
        revision,
        prep: prep.to_string(),
        since_ms: unix_ms(),
        manifest_sha256: None,
        data: json!({"hostname": input["hostname"], "addresses": input["addresses"]}),
        verifier: Value::Null,
        visible: false,
        error_code: None,
        retry_at_ms: None,
        proofs: Proofs::default(),
    };
    let answer = change.prepared();
    if let Some(managed) = &mut operation.managed {
        managed.change = Some(change);
    }
    Ok(answer)
}

/// Accept the owner's approval of one prepared change. Returns whether anything changed.
pub(super) fn apply(
    operation: &mut Operation,
    input: &Value,
    pin: &Pin,
    now: u64,
) -> Result<bool, ErrorCode> {
    let current = operation.endpoint().ok_or(ErrorCode::NotFound)?;
    let change = find(operation, &input["operation_id"])?;
    let raw = text(&input["manifest"])?;
    let digest = sha256(raw);
    if let Some(accepted) = &change.manifest_sha256 {
        return if *accepted == digest {
            Ok(false)
        } else {
            Err(ErrorCode::ApprovalReplayed)
        };
    }
    if change.phase != Phase::Prepared {
        return Err(ErrorCode::Forbidden);
    }
    let plan = operation.plan.as_ref().ok_or(ErrorCode::NotFound)?;
    let approved = verify(input, plan, operation, &current, change, pin, now)?;
    let change = operation
        .managed
        .as_mut()
        .and_then(|managed| managed.change.as_mut())
        .ok_or(ErrorCode::NotFound)?;
    change.manifest_sha256 = Some(digest);
    change.since_ms = super::number(&approved["issued_at_ms"])?;
    change.data = approved["next"].clone();
    change.verifier = approved["endpoint_verifier"].clone();
    change.go(Phase::Accepted);
    Ok(true)
}

fn verify(
    input: &Value,
    plan: &Value,
    operation: &Operation,
    current: &Endpoint,
    change: &Change,
    pin: &Pin,
    now: u64,
) -> Result<Value, ErrorCode> {
    let raw = text(&input["manifest"])?;
    let approved = document_in(Wire::V2, "endpoint-change", raw.as_bytes(), MANIFEST_BYTES)?;
    freshness(&approved, now)?;
    pin.approves(raw, assertion(input)?)?;
    if approved["purpose"] != "address_change" {
        return Err(ErrorCode::UnsupportedOp);
    }
    if approved["base_revision"] != current.revision || approved["base_sha256"] != current.sha256 {
        return Err(ErrorCode::RuntimeConflict);
    }
    // Only the addresses and the check behind them may differ.
    let mut next = current.data.clone();
    next["addresses"] = change.data["addresses"].clone();
    next["reachability_sha256"] = approved["next"]["reachability_sha256"].clone();
    let trust = &operation.enrollment.as_ref().ok_or(ErrorCode::NotFound)?["hosted_trust_bytes"];
    let trust = super::decode(text(trust)?, 96 * 1024)?;
    let identity = Identity {
        account_id: text(&plan["account_id"])?.to_owned(),
        pilot_id: text(&plan["managed_pilot_id"])?.to_owned(),
    };
    if approved["operation_id"] != change.operation_id
        || approved["install_operation_id"] != operation.operation_id
        || ["account_id", "host_id", "managed_pilot_id"]
            .into_iter()
            .any(|field| approved[field] != plan[field])
        || approved["revision"] != change.revision
        || approved["install_plan_sha256"] != json!(operation.plan_sha256)
        || approved["install_pin_sha256"] != pin.digest
        || approved["prep_sha256"] != sha256(&change.prep)
        || approved["previous"] != current.data
        || approved["next"] != next
        || approved["previous_hosted_trust_sha256"] != plan["hosted_trust_sha256"]
        || approved["hosted_trust_sha256"] != plan["hosted_trust_sha256"]
        || !input["hosted_trust_bytes"].is_null()
        || !change.proofs.signed(&next["reachability_sha256"])
        || !pilot::Hosted::separate_verifier(&trust, &identity, &approved["endpoint_verifier"])
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    Ok(approved)
}

/// Move the saved change along by one step. Running sandboxes never notice.
pub(super) async fn advance(operation: &Operation) -> io::Result<()> {
    let Some(managed) = &operation.managed else {
        return Ok(());
    };
    let Some(change) = &managed.change else {
        return Ok(());
    };
    let now = unix_ms();
    let late = now.saturating_sub(change.since_ms) > GIVE_UP_MS;
    let waits = change
        .retry_at_ms
        .is_some_and(|at| at > now && at - now <= certificate::LONGEST_WAIT_MS);
    let result = match change.phase {
        Phase::Prepared if late => return save(change, |change| change.go(Phase::Cancelled)),
        Phase::Accepted => return save(change, |change| change.go(Phase::Applying)),
        Phase::Applying if late => {
            tracing::warn!("the new address was not confirmed in time");
            return save(change, |change| {
                change.visible = false;
                change.go(Phase::Restoring);
            });
        }
        Phase::Applying if !waits => {
            async {
                certificate::moved(operation, &change.data).await?;
                certificate::trusted(&change.data, managed).await.map(drop)
            }
            .await
        }
        Phase::Restoring if !waits => {
            let restored = async {
                certificate::load(operation, !operation.cutover_done).await?;
                let current = operation
                    .endpoint()
                    .ok_or_else(|| executor::denied("local_recovery_required", "missing plan"))?;
                certificate::trusted(&current.data, managed).await.map(drop)
            }
            .await;
            if restored.is_ok() {
                return save(change, |change| change.go(Phase::Restored));
            }
            restored
        }
        _ => return Ok(()),
    };
    let (visible, code, retry) = match result {
        Ok(()) => (true, None, None),
        Err(failure) => {
            executor::log(&failure, &json!("change_address"));
            let retry = failure.retry_at_ms.unwrap_or(now + 30_000);
            (false, Some(failure.code.to_owned()), Some(retry))
        }
    };
    if (visible, &code) == (change.visible, &change.error_code) && retry.is_none() {
        return Ok(());
    }
    save(change, |change| {
        if code != change.error_code || visible != change.visible {
            change.seq += 1;
        }
        change.visible = visible;
        change.error_code = code;
        change.retry_at_ms = retry;
    })
}

/// Save a step, unless a request changed something in the meantime.
fn save(before: &Change, edit: impl FnOnce(&mut Change)) -> io::Result<()> {
    update(|saved| {
        if let Some(change) = saved
            .managed
            .as_mut()
            .and_then(|managed| managed.change.as_mut())
            && change.operation_id == before.operation_id
            && change.phase == before.phase
            && change.seq == before.seq
        {
            edit(change);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datacenter::managed_install::{endpoint::Managed, worker};
    use url::Url;

    const RAW: &str = wire_v2!("fixtures/endpoint-change.json");

    fn read(raw: &str) -> Value {
        serde_json::from_str(raw).unwrap()
    }

    fn now() -> u64 {
        read(wire_v2!("vectors.json"))["now_ms"].as_u64().unwrap()
    }

    fn pin() -> Pin {
        let raw = wire_v2!("fixtures/pin.json");
        let identity = Identity {
            pilot_id: "fixture-assessment".into(),
            account_id: "fixture-account".into(),
        };
        let console = Url::parse("https://console.example.test").unwrap();
        Pin::read(raw, &sha256(raw), &identity, &console, Some(now())).unwrap()
    }

    /// The finished install of the shared fixtures, with the change prepared and checked.
    fn installed() -> Operation {
        let raw = wire_v2!("fixtures/install-plan.json");
        let input = read(wire_v2!("fixtures/endpoint-prepare.json"));
        let mut proofs = Proofs::default();
        proofs.remember(wire_v2!("fixtures/endpoint-proof-change-body.json"));
        let mut operation = Operation::default();
        operation.operation_id = read(raw)["operation_id"].as_str().unwrap().to_owned();
        operation.phase = worker::Phase::Ready;
        operation.plan = Some(read(raw));
        operation.plan_sha256 = Some(sha256(raw));
        operation.enrollment = Some(read(wire_v2!("fixtures/apply.json"))["enrollment"].clone());
        operation.managed = Some(Managed::default());
        operation.managed.as_mut().unwrap().change = Some(Change {
            operation_id: input["operation_id"].as_str().unwrap().to_owned(),
            seq: 1,
            phase: Phase::Prepared,
            revision: 2,
            prep: wire_v2!("fixtures/endpoint-prep.json").to_owned(),
            since_ms: now(),
            manifest_sha256: None,
            data: json!({"hostname": input["hostname"], "addresses": input["addresses"]}),
            verifier: Value::Null,
            visible: false,
            error_code: None,
            retry_at_ms: None,
            proofs,
        });
        operation
    }

    fn change(operation: &mut Operation) -> &mut Change {
        operation
            .managed
            .as_mut()
            .and_then(|managed| managed.change.as_mut())
            .unwrap()
    }

    #[test]
    fn the_shared_approval_is_accepted_once() {
        let input = read(wire_v2!("fixtures/endpoint-apply.json"));
        let mut operation = installed();
        assert_eq!(apply(&mut operation, &input, &pin(), now()), Ok(true));
        assert_eq!(apply(&mut operation, &input, &pin(), now()), Ok(false));
        let saved = change(&mut operation);
        assert_eq!(saved.phase, Phase::Accepted);
        assert_eq!(saved.data, read(RAW)["next"]);
        assert_eq!(saved.verifier, read(RAW)["endpoint_verifier"]);
        // The old address stays in use until the outside check is confirmed.
        assert_eq!(operation.endpoint().unwrap().revision, 1);
        let mut other = input.clone();
        other["manifest"] = json!(RAW.replace("\"revision\":2", "\"revision\":3"));
        assert_eq!(
            apply(&mut operation, &other, &pin(), now()),
            Err(ErrorCode::ApprovalReplayed)
        );
    }

    #[test]
    fn an_approval_has_to_fit_this_server_and_what_it_prepared() {
        let input = read(wire_v2!("fixtures/endpoint-apply.json"));
        let refused = |edit: &dyn Fn(&mut Operation), code: ErrorCode| {
            let mut operation = installed();
            edit(&mut operation);
            assert_eq!(apply(&mut operation, &input, &pin(), now()), Err(code));
            assert_ne!(change(&mut operation).phase, Phase::Accepted);
        };
        let invalid = ErrorCode::ApprovalInvalid;
        refused(&|saved| change(saved).proofs = Proofs::default(), invalid);
        refused(&|saved| change(saved).prep.push(' '), invalid);
        refused(
            &|saved| change(saved).data["addresses"] = json!(["9.9.9.10"]),
            invalid,
        );
        refused(&|saved| saved.operation_id.push('a'), invalid);
        refused(
            &|saved| saved.plan.as_mut().unwrap()["host_id"] = json!("another"),
            invalid,
        );
        refused(&|saved| change(saved).cancel(), ErrorCode::Forbidden);
        // Another change took effect in between.
        refused(
            &|saved| {
                let mut newer = saved.endpoint().unwrap();
                newer.revision = 2;
                saved.managed.as_mut().unwrap().current = Some(newer);
            },
            ErrorCode::RuntimeConflict,
        );
        assert_eq!(
            apply(&mut installed(), &input, &pin(), now() + 240_000),
            Err(ErrorCode::ApprovalExpired)
        );
        let mut unsigned = input.clone();
        unsigned["manifest"] = json!(RAW.replace("149.112.112.112", "149.112.112.113"));
        assert_eq!(
            apply(&mut installed(), &unsigned, &pin(), now()),
            Err(ErrorCode::ApprovalInvalid)
        );
    }

    #[test]
    fn another_change_replaces_one_that_did_not_finish() {
        let approval = read(wire_v2!("fixtures/endpoint-apply.json"));
        let mut again = read(wire_v2!("fixtures/endpoint-prepare.json"));
        again["operation_id"] = json!("6f1d2c3b-4a59-4687-9786-a5b4c3d2e1f0");
        for phase in [Phase::Accepted, Phase::Applying, Phase::Restoring] {
            let mut operation = installed();
            again["base_sha256"] = json!(operation.endpoint().unwrap().sha256);
            apply(&mut operation, &approval, &pin(), now()).unwrap();
            change(&mut operation).phase = phase;
            let served = certificate::Found {
                spki: "a".repeat(64),
                not_before_ms: 0,
                not_after_ms: now(),
                trusted: true,
            };
            prepare(&mut operation, &again, Ok(served)).unwrap();
            let saved = change(&mut operation);
            assert_eq!(saved.phase, Phase::Prepared);
            assert_eq!(json!(saved.operation_id), again["operation_id"]);
            assert_eq!((saved.revision, &saved.manifest_sha256), (2, &None));
            assert_eq!(operation.endpoint().unwrap().revision, 1);
            // Neither the earlier approval nor its confirmation can bring the first change back.
            assert_eq!(
                apply(&mut operation, &approval, &pin(), now()),
                Err(ErrorCode::NotFound)
            );
        }
        // A confirmed change is in use. Only a change that starts from it may follow.
        let mut operation = installed();
        apply(&mut operation, &approval, &pin(), now()).unwrap();
        let current = change(&mut operation).commit();
        operation.managed.as_mut().unwrap().current = current;
        assert_eq!(
            prepare(&mut operation, &again, Err(ErrorCode::Internal)),
            Err(ErrorCode::RuntimeConflict)
        );
    }

    #[test]
    fn every_status_and_proof_stage_follows_the_phase() {
        let input = read(wire_v2!("fixtures/endpoint-apply.json"));
        let valid = |saved: &Change| {
            super::super::schema_in(Wire::V2, "endpoint-status-result", &saved.status()).unwrap();
        };
        let mut operation = installed();
        let saved = change(&mut operation);
        valid(saved);
        let prep = (
            endpoint::Stage::Prepared,
            sha256(wire_v2!("fixtures/endpoint-prep.json")),
        );
        assert_eq!(saved.proof_stage(), Ok(prep));
        assert_eq!(
            saved.prepared(),
            read(wire_v2!("fixtures/endpoint-prepare-result.json"))
        );
        super::super::schema_in(Wire::V2, "endpoint-prepare-result", &saved.prepared()).unwrap();
        apply(&mut operation, &input, &pin(), now()).unwrap();
        let saved = change(&mut operation);
        assert_eq!(
            saved.proof_stage(),
            Ok((endpoint::Stage::Accepted, sha256(RAW)))
        );
        saved.go(Phase::Applying);
        saved.error_code = Some("dns_pending".into());
        saved.retry_at_ms = Some(now());
        valid(saved);
        assert!(!saved.confirmable());
        saved.visible = true;
        assert_eq!(
            saved.proof_stage(),
            Ok((endpoint::Stage::Issued, sha256(RAW)))
        );
        assert!(saved.confirmable());
        let current = saved.commit().unwrap();
        assert_eq!((current.revision, current.sha256), (2, sha256(RAW)));
        let mut expected = read(wire_v2!("fixtures/endpoint-status-result.json"));
        assert_eq!(saved.status(), expected);
        // Removal only cancels what is still running.
        saved.cancel();
        assert_eq!(saved.status(), expected);
        saved.phase = Phase::Restoring;
        saved.cancel();
        expected["phase"] = json!("cancelled");
        expected["seq"] = json!(5);
        assert_eq!(saved.status(), expected);
        assert_eq!(saved.proof_stage(), Err(ErrorCode::Forbidden));
    }

    #[test]
    fn a_record_without_a_change_keeps_its_bytes() {
        let saved = serde_json::to_value(Managed::default()).unwrap();
        assert!(saved.get("change").is_none() && saved.get("current").is_none());
    }
}
