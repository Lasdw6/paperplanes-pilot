//! Keeps a failed create readable when the runtime gives a reason that the
//! contract does not list.
use super::schema::valid;
use serde_json::{Value, json};

/// Released runtimes save `deadline_exceeded`, which is not in the contract.
/// The create has failed either way, so an unknown reason becomes the general
/// `creation_failed`. Everything else in the reply must still be valid.
pub(super) fn generalize(result: &mut Value) {
    if result["state"] != "failed"
        || !result["reason"].is_string()
        || valid("CreateOutcome", result)
        || valid("RestoreDiskSizeMismatchOutcome", result)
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
        generalize(&mut result);
        result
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
