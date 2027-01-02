//! Keeps a failed create readable when the runtime gives a reason that the
//! contract does not list.
use super::schema::valid;
use serde_json::{Value, json};

/// Released runtimes save `deadline_exceeded`, which is not in the contract.
/// The create has failed either way, so an unknown reason becomes the general
/// `creation_failed`. Everything else in the reply must still be valid.
///
/// Since 0.1.0-alpha.29 the runtime also explains the reason in a `message`. The
/// Console has its own words for it and the contract has no such field, so it is
/// dropped. Otherwise the Console would never learn that the create failed.
///
/// With `placement`, a placement that another snapshot stopped keeps its reason.
/// The Console needs the snapshot's ID to place the sandbox again. So does one whose time
/// was too short, because only more time helps.
pub(super) fn generalize(result: &mut Value, placement: bool) {
    if result["state"] != "failed" || !result["reason"].is_string() {
        return;
    }
    if result["message"].is_string()
        && let Some(fields) = result.as_object_mut()
    {
        fields.remove("message");
    }
    if valid("CreateOutcome", result)
        || valid("RestoreDiskSizeMismatchOutcome", result)
        || (placement && valid("PlacementSnapshotFailure", result))
    {
        return;
    }
    let mut general = result.clone();
    general["reason"] = json!("creation_failed");
    if valid("CreateOutcome", &general) {
        tracing::warn!(
            reason = printable(result["reason"].as_str().unwrap_or_default()),
            "reported a failed create with a general reason"
        );
        *result = general;
    }
}

/// A reason code is lowercase words. Never log anything else a runtime sends.
fn printable(reason: &str) -> &str {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte == b'_';
    if reason.len() <= 64 && reason.bytes().all(plain) {
        reason
    } else {
        "(unprintable)"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(reason: &str) -> Value {
        json!({
            "state": "failed", "reason": reason, "released_at": "2026-12-31T15:26:39Z",
            "attempt": {
                "account_id": "acme", "host_id": "host-1",
                "operation_id": "op-1", "attempt_key": "op-1",
            },
        })
    }

    fn generalized(mut result: Value) -> Value {
        generalize(&mut result, false);
        result
    }

    #[test]
    fn a_placement_reason_is_kept_only_for_placement_and_only_in_its_exact_form() {
        const ID: &str = "0192f0c1-2b3c-7d4e-8f50-a1b2c3d4e5f6";
        let placed = |reason: &str| {
            let mut result = failed(reason);
            generalize(&mut result, true);
            result
        };
        for kind in ["newer_snapshot", "unreadable_snapshot"] {
            let reason = format!("{kind}:{ID}");
            assert_eq!(placed(&reason), failed(&reason));
            assert_eq!(generalized(failed(&reason)), failed("creation_failed"));
            for wrong in [
                kind.to_owned(),
                format!("{kind}:"),
                format!("{kind}:note.txt"),
                format!("{kind}:{}", ID.to_uppercase()),
                format!("{kind}:{}", ID.replace('-', "")),
                format!("{kind}: {ID}"),
                format!("{kind}:{ID}0"),
                format!("{kind}:{ID}\n"),
                format!("{kind}:{ID}:{ID}"),
                format!(" {kind}:{ID}"),
                format!("other_snapshot:{ID}"),
            ] {
                assert_eq!(placed(&wrong), failed("creation_failed"), "{wrong:?}");
            }
        }
        // Only if nothing is left here. Otherwise the time is not what the Console must know.
        assert_eq!(placed("deadline_exceeded"), failed("deadline_exceeded"));
        let mut kept = failed("deadline_exceeded");
        kept.as_object_mut().unwrap().remove("released_at");
        generalize(&mut kept, true);
        assert_eq!(kept["reason"], "creation_failed");
        // Nothing else in the reply may be off.
        let mut extra = failed(&format!("newer_snapshot:{ID}"));
        extra["detail"] = json!("text");
        let sent = extra.clone();
        generalize(&mut extra, true);
        assert_eq!(extra, sent);
        assert!(!valid("PlacementSnapshotFailure", &extra));
    }

    #[test]
    fn an_unknown_reason_becomes_the_general_one_and_nothing_else_changes() {
        for reason in ["deadline_exceeded", "new_reason", "", "Bearer abc123"] {
            assert_eq!(generalized(failed(reason)), failed("creation_failed"));
            // Without a release time the Console keeps checking, so it must not gain one.
            let mut held = failed(reason);
            held.as_object_mut().unwrap().remove("released_at");
            let sent = generalized(held);
            assert_eq!(sent["reason"], "creation_failed");
            assert!(sent.get("released_at").is_none());
        }
    }

    #[test]
    fn known_reasons_are_untouched() {
        for reason in [
            "readiness_failed",
            "creation_failed",
            "interrupted_create",
            "policy_denied",
            "restore_disk_size_mismatch",
        ] {
            assert_eq!(generalized(failed(reason)), failed(reason));
        }
    }

    #[test]
    fn the_explanation_of_a_newer_runtime_is_dropped() {
        for (reason, sent) in [
            ("deadline_exceeded", "creation_failed"),
            ("image_unusable", "creation_failed"),
            ("readiness_failed", "readiness_failed"),
            ("interrupted_create", "interrupted_create"),
            ("restore_disk_size_mismatch", "restore_disk_size_mismatch"),
        ] {
            let mut explained = failed(reason);
            explained["message"] = json!("The request ran out of time.");
            assert!(!valid("CreateOutcome", &explained));
            assert_eq!(generalized(explained), failed(sent));
        }
    }

    #[test]
    fn a_reply_with_any_other_problem_is_still_refused() {
        let mut replies = vec![json!(null), json!([]), json!({"state": "failed"})];
        for (key, value) in [
            ("state", json!("rejected")),
            ("state", json!("ready")),
            ("state", json!("new_state")),
            ("reason", json!(7)),
            ("attempt", json!({"account_id": "acme"})),
            ("released_at", json!("yesterday")),
            ("extra", json!("field")),
            ("message", json!({"text": "not words"})),
        ] {
            let mut reply = failed("new_reason");
            reply[key] = value;
            replies.push(reply);
        }
        for reply in replies {
            assert_eq!(generalized(reply.clone()), reply);
            assert!(!valid("CreateOutcome", &reply));
        }
    }

    #[test]
    fn only_a_plain_reason_code_is_logged() {
        assert_eq!(printable("deadline_exceeded"), "deadline_exceeded");
        assert_eq!(printable("Bearer abc123"), "(unprintable)");
        assert_eq!(printable(&"a".repeat(65)), "(unprintable)");
    }
}
