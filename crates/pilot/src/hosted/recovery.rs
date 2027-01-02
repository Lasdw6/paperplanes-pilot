//! Fits a runtime's recovery report to the Console contract.
//!
//! The contract allows no field or value it does not list, and a newer runtime
//! may send one. Only that part is left out. A known field with a wrong value
//! still rejects the whole report.
use super::schema::valid;
use serde_json::{Map, Value};
use std::{
    collections::BTreeSet,
    sync::{LazyLock, Mutex},
};

static CONTRACT: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../../../contracts/pilot-protocol/v1/schema.json"
    ))
    .expect("vendored Pilot schema")
});

/// The part of a recovery report that the Console accepts.
pub(crate) fn report(value: &Value) -> Option<Value> {
    static LAST: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let (report, omitted) = fit_report(value);
    // Reports repeat every few seconds. Log a change only.
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *last != omitted {
        if !omitted.is_empty() {
            tracing::warn!(fields = ?omitted, sent = report.is_some(),
                "left out recovery fields that this Pilot does not know");
        }
        *last = omitted;
    }
    report
}

fn fit_report(value: &Value) -> (Option<Value>, Vec<String>) {
    let mut omitted = Vec::new();
    let mut report = fit(
        &CONTRACT["$defs"]["RuntimeRecovery"],
        value,
        "recovery",
        &mut omitted,
    )
    .filter(|report| valid("RuntimeRecovery", report));
    // This contract lists the field, but the Console's copy does not yet. The
    // Console closes the connection over a report that it does not accept. The
    // runtime also reports the backup as degraded when this is true.
    if let Some(Value::Object(coordination)) = report
        .as_mut()
        .and_then(|report| report.pointer_mut("/backup/coordination"))
        && coordination.remove("gc_unconfirmed_write").is_some()
    {
        omitted.push("recovery.backup.coordination.gc_unconfirmed_write".to_owned());
    }
    (report, omitted)
}

/// Leaves out the fields of a backup's details that the Console's contract does not
/// list. Values stay as they are, so the contract check still rejects an unknown one.
pub(super) fn fit_backup(backup: &mut Value) {
    static LOGGED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let mut omitted = Vec::new();
    drop_unknown_fields(
        &CONTRACT["$defs"]["RuntimeV0_StateSnapshot"],
        backup,
        "backup",
        &mut omitted,
    );
    let mut logged = LOGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    omitted.retain(|path| logged.len() < 64 && logged.insert(path.clone()));
    if !omitted.is_empty() {
        tracing::warn!(fields = ?omitted, "left out backup fields that this Pilot does not know");
    }
}

fn drop_unknown_fields(
    schema: &'static Value,
    value: &mut Value,
    path: &str,
    omitted: &mut Vec<String>,
) {
    let (Some(properties), Some(fields)) = (
        resolve(schema)["properties"].as_object(),
        value.as_object_mut(),
    ) else {
        return;
    };
    fields.retain(|name, value| {
        let path = format!("{path}.{}", printable(name));
        let Some(property) = properties.get(name) else {
            omitted.push(path);
            return false;
        };
        drop_unknown_fields(property, value, &path, omitted);
        true
    });
}

fn resolve(mut schema: &'static Value) -> &'static Value {
    loop {
        if let Some(name) = schema["$ref"].as_str() {
            schema = &CONTRACT["$defs"][name.trim_start_matches("#/$defs/")];
        } else if let Some(choices) = schema["oneOf"].as_array() {
            // The contract uses this only for "nothing, or one type".
            schema = choices
                .iter()
                .find(|choice| choice["type"] != "null")
                .expect("a type besides null");
        } else {
            return schema;
        }
    }
}

/// `None` means that the contract has no way to say this value. Values of a
/// wrong type stay in place, so that the final check rejects the report.
fn fit(
    schema: &'static Value,
    value: &Value,
    path: &str,
    omitted: &mut Vec<String>,
) -> Option<Value> {
    let schema = resolve(schema);
    if let Some(allowed) = schema["enum"].as_array() {
        if value.is_string() && !allowed.contains(value) {
            omitted.push(path.to_owned());
            return None;
        }
        return Some(value.clone());
    }
    let (Some(properties), Some(fields)) = (schema["properties"].as_object(), value.as_object())
    else {
        return match (&schema["additionalProperties"], value) {
            // Each entry of a map stands alone.
            (entry @ Value::Object(_), Value::Object(entries)) => Some(
                entries
                    .iter()
                    .filter_map(|(name, value)| {
                        let path = format!("{path}.{}", printable(name));
                        Some((name.clone(), fit(entry, value, &path, omitted)?))
                    })
                    .collect::<Map<_, _>>()
                    .into(),
            ),
            _ => Some(value.clone()),
        };
    };
    let mut known = Map::new();
    for (name, value) in fields {
        let path = format!("{path}.{}", printable(name));
        let Some(property) = properties.get(name) else {
            omitted.push(path);
            continue;
        };
        match fit(property, value, &path, omitted) {
            Some(value) => {
                known.insert(name.clone(), value);
            }
            // The Console reads a missing section as "turned off", so a section
            // that cannot be described takes its parent with it.
            None if value.is_object() || required(schema, name) => return None,
            None => {}
        }
    }
    Some(known.into())
}

fn required(schema: &Value, name: &str) -> bool {
    schema["required"]
        .as_array()
        .is_some_and(|names| names.iter().any(|required| required == name))
}

/// Names come from the runtime. Keep the log to short plain words.
fn printable(name: &str) -> &str {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    if name.len() <= 64 && name.bytes().all(plain) {
        name
    } else {
        "(unprintable)"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn known() -> Value {
        json!({
            "degraded": true,
            "reconciliation": {"status": "failing", "degraded": true, "consecutive_failures": 3,
                "last_error_class": "node", "last_success_at_ms": 1},
            "warm_pools": {
                "agent": {"status": "ready", "degraded": false, "consecutive_failures": 0},
                "browser": {"status": "failing", "degraded": true, "consecutive_failures": 4,
                    "last_error_class": "warm_refill"}
            },
            "backup": {
                "status": "failed", "degraded": true, "consecutive_failures": 2,
                "last_error_class": "backup", "hosted": true,
                "coordination": {"gc_blocks_transfers": true,
                    "oldest_registration": {"holder": "00000000-0000-4000-8000-000000000001",
                        "age_seconds": 5}},
                "coordination_error": "busy",
                "settings": {"interval_seconds": 300, "on_pause": true, "on_stop": true,
                    "retention_days": 7}
            }
        })
    }

    fn set(value: &mut Value, path: &str, new: Value) {
        let (parent, name) = path.rsplit_once('/').unwrap();
        value.pointer_mut(parent).unwrap()[name] = new;
    }

    fn without(mut value: Value, path: &str) -> Value {
        let (parent, name) = path.rsplit_once('/').unwrap();
        value
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(name);
        value
    }

    #[test]
    fn a_known_report_is_sent_unchanged() {
        let minimal = json!({"degraded": false,
            "reconciliation": {"status": "ok", "degraded": false, "consecutive_failures": 0}});
        let mut nulls = minimal.clone();
        nulls["backup"] = Value::Null;
        nulls["reconciliation"]["last_error_class"] = Value::Null;
        for report in [known(), minimal, nulls] {
            assert_eq!(fit_report(&report), (Some(report.clone()), vec![]));
        }
    }

    #[test]
    fn released_runtimes_keep_their_known_fields() {
        // Every runtime since alpha.16 sends the first field, and alpha.25 the second.
        let mut report = known();
        report["unexpected_paused_sandboxes"] = json!(0);
        report["idle_sleep"] = json!({"status": "ready", "sleeps": 1, "wakes": 0,
            "refusals": {"cpu_busy": 2}});
        assert!(!valid("RuntimeRecovery", &report));
        let (sent, mut omitted) = fit_report(&report);
        omitted.sort();
        assert_eq!(sent, Some(known()));
        assert_eq!(
            omitted,
            [
                "recovery.idle_sleep",
                "recovery.unexpected_paused_sandboxes"
            ]
        );
    }

    /// The unchanged `/v0/healthz` replies of real runtimes. Add a folder for each
    /// runtime release, see the README there.
    #[test]
    fn real_runtime_replies_reach_the_console() {
        let root = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/fixtures/runtime-replies"
        );
        let mut seen = 0;
        for release in std::fs::read_dir(root).unwrap() {
            let release = release.unwrap().path();
            if !release.is_dir() {
                continue;
            }
            for name in ["health.json", "health-with-backup.json"] {
                let path = release.join(name);
                let reply: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                let (sent, omitted) = fit_report(&reply["recovery"]);
                let sent = sent.unwrap_or_else(|| panic!("nothing sent for {}", path.display()));
                assert_eq!(sent["backup"].is_object(), name != "health.json");
                // Decide about a field that is new here: add it to the contract, or to this list.
                let mut expected = reply["recovery"].clone();
                for field in ["unexpected_paused_sandboxes", "idle_sleep"] {
                    expected.as_object_mut().unwrap().remove(field);
                }
                assert_eq!(sent, expected, "{} {omitted:?}", path.display());
                seen += 1;
            }
        }
        assert!(seen >= 2);
    }

    #[test]
    fn an_unknown_field_at_any_depth_is_never_sent() {
        for parent in [
            "",
            "/reconciliation",
            "/warm_pools/agent",
            "/backup",
            "/backup/settings",
            "/backup/coordination",
            "/backup/coordination/oldest_registration",
        ] {
            for new in [
                json!("secret-value"),
                json!({"a": ["secret-value"]}),
                json!(null),
            ] {
                let mut report = known();
                set(&mut report, &format!("{parent}/credentials"), new);
                let (sent, omitted) = fit_report(&report);
                assert_eq!(sent, Some(known()), "{parent}");
                assert_eq!(omitted.len(), 1);
                assert!(!omitted[0].contains("secret-value"));
            }
        }
    }

    #[test]
    fn an_unknown_optional_value_leaves_out_only_that_value() {
        for path in [
            "/reconciliation/last_error_class",
            "/warm_pools/browser/last_error_class",
            "/backup/last_error_class",
            "/backup/coordination_error",
        ] {
            let mut report = known();
            set(&mut report, path, json!("from_the_future"));
            let (sent, omitted) = fit_report(&report);
            assert_eq!(sent, Some(without(known(), path)), "{path}");
            assert_eq!(omitted, [format!("recovery{}", path.replace('/', "."))]);
        }
    }

    #[test]
    fn an_unknown_pool_state_leaves_out_only_that_pool() {
        let mut report = known();
        set(&mut report, "/warm_pools/browser/status", json!("draining"));
        let (sent, omitted) = fit_report(&report);
        assert_eq!(sent, Some(without(known(), "/warm_pools/browser")));
        assert_eq!(omitted, ["recovery.warm_pools.browser.status"]);
    }

    #[test]
    fn an_unknown_section_state_never_reads_as_turned_off() {
        // Without `backup`, the Console would say "Backup disabled".
        for path in ["/backup/status", "/reconciliation/status"] {
            let mut report = known();
            set(&mut report, path, json!("from_the_future"));
            assert_eq!(fit_report(&report).0, None, "{path}");
        }
    }

    #[test]
    fn a_field_that_the_console_refuses_is_held_back() {
        let mut report = known();
        report["backup"]["coordination"]["gc_unconfirmed_write"] = json!(true);
        let (sent, omitted) = fit_report(&report);
        assert_eq!(sent, Some(known()));
        assert_eq!(
            omitted,
            ["recovery.backup.coordination.gc_unconfirmed_write"]
        );
    }

    #[test]
    fn passes_on_the_state_of_the_backup_storage() {
        for (path, value) in [
            ("/backup/status", json!("off")),
            ("/backup/final_backups_waiting", json!(1)),
            ("/backup/final_backups_lost", json!(3)),
            ("/backup/sleepers_not_copied", json!(2)),
            ("/backup/coordination_error", json!("unfinished_cleanup")),
            ("/backup/coordination/unfinished_cleanups", json!(2)),
            (
                "/backup/coordination/deletes_settle_at_ms",
                json!(1_798_800_000_000_u64),
            ),
            ("/backup/coordination/deletes_settle_at_ms", json!(null)),
        ] {
            let mut report = known();
            set(&mut report, path, value);
            assert_eq!(fit_report(&report), (Some(report), vec![]), "{path}");
        }
    }

    #[test]
    fn a_wrong_known_field_still_rejects_the_report() {
        for (path, wrong) in [
            ("/degraded", json!("true")),
            ("/reconciliation", json!("ok")),
            ("/reconciliation/status", json!(1)),
            ("/reconciliation/consecutive_failures", json!(-1)),
            ("/reconciliation/last_error_class", json!(7)),
            ("/warm_pools", json!([])),
            ("/warm_pools/agent", json!(true)),
            ("/warm_pools/agent/degraded", json!(null)),
            ("/backup", json!("on")),
            ("/backup/hosted", json!("yes")),
            ("/backup/settings", json!(null)),
            ("/backup/settings/retention_days", json!(0)),
            ("/backup/coordination/gc_unconfirmed_write", json!("true")),
            ("/backup/coordination/unfinished_cleanups", json!(-1)),
            ("/backup/coordination/deletes_settle_at_ms", json!("soon")),
            ("/backup/final_backups_waiting", json!(-1)),
            (
                "/backup/coordination/oldest_registration/holder",
                json!("not-a-uuid"),
            ),
        ] {
            for extra in [false, true] {
                let mut report = known();
                set(&mut report, path, wrong.clone());
                if extra {
                    report["idle_sleep"] = json!({});
                }
                assert_eq!(fit_report(&report).0, None, "{path}");
            }
        }
        for path in [
            "/degraded",
            "/reconciliation",
            "/reconciliation/status",
            "/backup/status",
            "/backup/settings/on_stop",
        ] {
            assert_eq!(fit_report(&without(known(), path)).0, None, "{path}");
        }
        for value in [json!(null), json!([]), json!("ok"), json!({})] {
            assert_eq!(fit_report(&value).0, None);
        }
    }

    #[test]
    fn a_strange_name_is_not_logged() {
        let mut report = known();
        report["line\nbreak"] = json!(1);
        report["x".repeat(65)] = json!(1);
        let (sent, omitted) = fit_report(&report);
        assert_eq!(sent, Some(known()));
        assert_eq!(omitted, ["recovery.(unprintable)"; 2]);
    }
}
