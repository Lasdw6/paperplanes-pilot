use super::*;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair},
};
use runtime_client::HttpRuntime;
use std::fs;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

pub(super) const FEATURES: &str = "/hosted/v1/features?placement=1";
pub(super) const PLACE: &str = "/hosted/v1/placements";
const CREATE_STATUS: &str = "/hosted/v1/create-status";
const GET_SANDBOX: &str = "/hosted/v1/sandboxes/get";
const CONFIRM: &str = "/hosted/v1/placements/confirm";
pub(super) const SUPERSEDE: &str = "/hosted/v1/placements/supersede";
pub(super) const RELEASE_BOOT: &str = "00000000-0000-4000-8000-000000000003";
const RESTART_BOOT: &str = "00000000-0000-4000-8000-000000000004";

pub(in crate::hosted) fn fixture_entry(filename: &str, schema: &str) -> Value {
    let fixture = match filename {
        "placement" => include_str!(
            "../../../../contracts/pilot-protocol/v1/placement-power/fixtures/placement.json"
        ),
        "power" => include_str!(
            "../../../../contracts/pilot-protocol/v1/placement-power/fixtures/power.json"
        ),
        _ => panic!("unknown fixture"),
    };
    serde_json::from_str::<Value>(fixture).unwrap()["valid"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["schema"].as_str().unwrap().rsplit('/').next() == Some(schema))
        .unwrap_or_else(|| panic!("missing {schema}"))["value"]
        .clone()
}

pub(in crate::hosted) fn release_features(boot: &str) -> Value {
    let mut body = types::tests::fixtures()["features"]["runtime_alpha_27"].clone();
    body["boot_id"] = json!(boot);
    body
}

fn key() -> EcdsaKeyPair {
    let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let rng = SystemRandom::new();
    let bytes = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(algorithm, bytes.as_ref(), &rng).unwrap()
}

fn jwk(key: &EcdsaKeyPair) -> Value {
    let point = key.public_key().as_ref();
    json!({"kty":"EC","crv":"P-256","x":URL_SAFE_NO_PAD.encode(&point[1..33]),"y":URL_SAFE_NO_PAD.encode(&point[33..])})
}

fn sign(key: &EcdsaKeyPair, kid: &str, typ: &str, claims: &Value) -> String {
    let header = json!({"alg":"ES256","typ":typ,"kid":kid});
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = key
        .sign(&SystemRandom::new(), signing_input.as_bytes())
        .unwrap();
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    )
}

pub(in crate::hosted) struct Relay {
    pub(super) dir: tempfile::TempDir,
    pub(super) identity: Identity,
    pub(in crate::hosted) legacy: HttpRuntime,
    keys: BTreeMap<&'static str, EcdsaKeyPair>,
}

use std::collections::BTreeMap;

impl Relay {
    pub(in crate::hosted) async fn new(listener: &TcpListener) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let identity = Identity {
            account_id: "account".into(),
            pilot_id: "pilot".into(),
        };
        let root = key();
        let keys = BTreeMap::from([
            ("current", key()),
            ("retired-a", key()),
            ("retired-b", key()),
        ]);
        let signers: Vec<_> = keys
            .iter()
            .map(|(kid, key)| json!({"kid":kid,"public_jwk":jwk(key)}))
            .collect();
        let source: Value = serde_json::from_str(
            include_str!("../../../../contracts/onboarding-tenant-trust.ndjson")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let mut bundle: Value =
            serde_json::from_slice(&STANDARD.decode(source["bundle"].as_str().unwrap()).unwrap())
                .unwrap();
        bundle["account_id"] = json!(identity.account_id);
        bundle["host_id"] = json!("dest");
        bundle["data_origin"] = json!("https://dest.example");
        bundle["root_public_jwk"] = jwk(&root);
        bundle["management_url"] = json!(format!("http://{}", listener.local_addr().unwrap()));
        bundle["state_file"] = json!(path.join("state.json"));
        bundle["bootstrap_issuer"] = json!("https://keys.example");
        bundle["max_sandboxes"] = json!(240);
        bundle["customer_delete_keys"] = json!({"current":jwk(&keys["current"])});
        bundle["initial_signer_set"] = json!(sign(
            &root,
            bundle["trust_root_id"].as_str().unwrap(),
            "pp-signers+jwt",
            &json!({
                "account_id":identity.account_id,"root_id":bundle["trust_root_id"],"version":1,"signers":signers
            })
        ));
        for (field, token) in [
            ("lifecycle_token_file", "test-lifecycle"),
            ("trust_admin_token_file", "test-trust"),
            ("customer_delete_token_file", "test-delete"),
        ] {
            let file = path.join(token);
            fs::write(&file, token).unwrap();
            bundle[field] = json!(file);
        }
        let enrollment = path.join("enrollment.json");
        let anchor = Hosted::state_identity_path(&enrollment);
        fs::create_dir(anchor.parent().unwrap()).unwrap();
        fs::write(&enrollment, bundle.to_string()).unwrap();
        let authority = Hosted::authority_key_path(&enrollment);
        fs::write(
            &authority,
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&authority, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let (typed, _) = Enrollment::read(&enrollment, &identity, None).unwrap();
        StateFile::initialize(
            &typed,
            &identity,
            &anchor,
            true,
            false,
            unix_ms() / 1000,
            async || Ok(0),
        )
        .await
        .unwrap();
        let legacy = test_legacy();
        let relay = Self {
            dir,
            identity,
            legacy,
            keys,
        };
        relay
            .open()
            .commit(|state| state.signed_set = Some(typed.initial_signer_set))
            .unwrap();
        relay
    }

    pub(in crate::hosted) fn open(&self) -> Hosted {
        open_hosted(
            &self.dir.path().join("enrollment.json"),
            &self.identity,
            &self.legacy,
        )
    }

    pub(super) fn wire(&self, operation: Operation, kid: &'static str, claims: &Value) -> Value {
        let (request, _, _, typ, _) = operation.contract();
        let mut wire = fixture_entry("placement", request);
        wire["params"]["signed_order"] = json!(sign(&self.keys[kid], kid, typ, claims));
        wire["params"]["budget"] = json!({"deadline_ms":unix_ms()+60000, "remaining_ms":60000});
        wire
    }

    async fn send(&self, hosted: &Hosted, operation: Operation, wire: &Value) -> HostedOutcome {
        hosted
            .place_order(
                operation,
                wire,
                Budget::new(
                    &wire["params"]["budget"],
                    unix_ms(),
                    Instant::now(),
                    RPC_TIMEOUT,
                ),
                || false,
                &self.legacy,
                |_| Ok(()),
            )
            .await
    }
}

pub(super) fn test_legacy() -> HttpRuntime {
    HttpRuntime::new(
        "http://127.0.0.1:1".parse().unwrap(),
        "legacy-operator".into(),
        "legacy-admin".into(),
    )
    .unwrap()
}

pub(super) fn open_hosted(enrollment: &Path, identity: &Identity, legacy: &HttpRuntime) -> Hosted {
    let mut hosted = Hosted::load(enrollment, identity, legacy).unwrap();
    hosted.datacenter = false;
    hosted
}

pub(super) async fn reconcile(hosted: &Hosted, epoch: u64) {
    assert!(hosted.begin(epoch));
    assert_eq!(
        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await,
        Some(true)
    );
    hosted.data_ready.store(true, Ordering::Release);
}

pub(super) async fn execute(hosted: &Hosted, legacy: &HttpRuntime, wire: &Value) -> HostedOutcome {
    execute_in(hosted, legacy, wire, true).await
}

/// `placement` is whether the session's Console accepted `hosted.placement.v1`.
async fn execute_in(
    hosted: &Hosted,
    legacy: &HttpRuntime,
    wire: &Value,
    placement: bool,
) -> HostedOutcome {
    let mut request = serde_json::from_value::<HostedRequest>(wire.clone()).unwrap();
    request.placement = placement;
    hosted
        .execute(
            &request,
            unix_ms(),
            Instant::now(),
            || false,
            legacy,
            |_| Ok(()),
        )
        .await
}

pub(super) fn ready_placement(claims: &Value) -> Value {
    json!({
        "state":"ready",
        "attempt":{
            "account_id": claims["target"]["account_id"], "host_id": claims["target"]["host_id"],
            "attempt_key":claims["order"]["operation_id"], "operation_id":claims["order"]["operation_id"],
        },
        "sandbox":{
            "target":claims["target"],"profile_id":claims["order"]["profile_id"],
            "profile_revision":claims["order"]["profile_revision"],"revision":5,"state":"running",
            "metadata":{},"data_origin":"https://dest.example","observed_at":"2026-12-28T15:00:00Z",
            "lease":{"ready_at":"2026-12-28T14:00:00Z","expires_at":"2026-12-28T16:00:00Z",
                "maximum_expires_at":"2026-12-28T16:05:00Z"},
        }
    })
}

pub(super) fn fresh_claims(schema: &str, boot: &str) -> Value {
    let mut claims = fixture_entry("placement", schema);
    let now = unix_ms() / 1000;
    claims["iat"] = json!(now);
    claims["exp"] = json!(now + 120);
    claims["boot_id"] = json!(boot);
    claims
}

#[tokio::test]
async fn place_forwards_the_signed_order_and_checks_the_live_generation() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let claims = fresh_claims("PlaceClaims", RELEASE_BOOT);
    let wire = fixture.wire(Operation::Place, "current", &claims);
    let pending = fixture_entry("placement", "PlaceResponse")["result"].clone();
    let ready = ready_placement(&claims);
    let status = json!({
        "type":"hosted.request","op":"runtime.hosted.create_status","id":"place-status",
        "session_epoch":1,"params":{"attempt":pending["attempt"]},
    });
    let wrong = {
        let mut reply = ready["sandbox"].clone();
        reply["target"]["generation"] = json!(1);
        reply
    };
    let fake = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            ("POST", PLACE, 200, pending.clone()),
            ("POST", CREATE_STATUS, 200, ready.clone()),
            ("POST", GET_SANDBOX, 200, ready["sandbox"].clone()),
            ("POST", PLACE, 200, ready.clone()),
            ("POST", GET_SANDBOX, 200, wrong),
            ("POST", PLACE, 200, ready.clone()),
            ("POST", GET_SANDBOX, 200, ready["sandbox"].clone()),
        ],
    ));
    let hosted = fixture.open();
    reconcile(&hosted, 1).await;
    assert_eq!(execute(&hosted, &fixture.legacy, &wire).await, Ok(pending));
    assert_eq!(
        execute(&hosted, &fixture.legacy, &status).await,
        Ok(ready.clone())
    );
    assert_eq!(
        execute(&hosted, &fixture.legacy, &wire).await,
        Err((ErrorCode::ResultUnavailable, true))
    );
    assert_eq!(execute(&hosted, &fixture.legacy, &wire).await, Ok(ready));
    assert!(hosted.no_open_orders());
    fake.await.unwrap();
}

/// The Console was away while the sandbox started, and asks only after it ended.
#[tokio::test]
async fn a_start_that_ended_before_the_console_asked_gets_a_final_answer() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let claims = fresh_claims("PlaceClaims", RELEASE_BOOT);
    let wire = fixture.wire(Operation::Place, "current", &claims);
    let ready = ready_placement(&claims);
    let status = json!({
        "type":"hosted.request","op":"runtime.hosted.create_status","id":"ended-status",
        "session_epoch":1,"params":{"attempt":ready["attempt"],"fence_if_missing":true},
    });
    let now = |state: &str| {
        let mut sandbox = ready["sandbox"].clone();
        sandbox["state"] = json!(state);
        sandbox["revision"] = json!(6);
        sandbox["observed_at"] = json!("2026-12-28T16:00:05Z");
        sandbox
    };
    let answer = |sandbox: &Value| {
        let mut answer = ready.clone();
        answer["sandbox"] = sandbox.clone();
        answer
    };
    let changed = |field: &str, value: Value| {
        let mut sandbox = now("expired");
        sandbox[field] = value;
        sandbox
    };
    let mut next_generation = now("expired");
    next_generation["target"]["generation"] = json!(3);
    let deleted = answer(&now("deleted"));
    // The runtime still has its copy, or says itself that nothing is left.
    let ended = [now("expired"), now("stopped")];
    let unclear = [
        (200, next_generation),
        (200, changed("profile_revision", json!("another"))),
        (200, changed("revision", json!(4))),
        (200, changed("data_origin", json!("https://other.example"))),
        (200, now("deleted")),
        (404, not_found("sandbox not found")),
        (503, json!({})),
    ];
    let mut replies = vec![("GET", FEATURES, 200, release_features(RELEASE_BOOT))];
    for (code, sandbox) in ended
        .iter()
        .map(|sandbox| (200, sandbox.clone()))
        .chain(unclear.iter().cloned())
    {
        for path in [CREATE_STATUS, PLACE] {
            replies.push(("POST", path, 200, ready.clone()));
            replies.push(("POST", GET_SANDBOX, code, sandbox.clone()));
        }
    }
    for path in [CREATE_STATUS, PLACE] {
        replies.push(("POST", path, 200, deleted.clone()));
    }
    let fake = tokio::spawn(types::tests::fake_runtime_requests(listener, replies));
    let hosted = fixture.open();
    reconcile(&hosted, 1).await;
    for sandbox in &ended {
        for request in [&status, &wire] {
            assert_eq!(
                execute(&hosted, &fixture.legacy, request).await,
                Ok(answer(sandbox))
            );
        }
    }
    for (_, sandbox) in &unclear {
        for request in [&status, &wire] {
            assert_eq!(
                execute(&hosted, &fixture.legacy, request).await,
                Err((ErrorCode::ResultUnavailable, true)),
                "{sandbox}"
            );
        }
    }
    for request in [&status, &wire] {
        assert_eq!(
            execute(&hosted, &fixture.legacy, request).await,
            Ok(deleted.clone())
        );
    }
    assert!(hosted.no_open_orders());
    fake.await.unwrap();
}

#[tokio::test]
async fn an_order_without_an_answer_blocks_only_its_own_sandbox() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let claims = fresh_claims("PlaceClaims", RELEASE_BOOT);
    let wire = fixture.wire(Operation::Place, "current", &claims);
    let pending = fixture_entry("placement", "PlaceResponse")["result"].clone();
    let fake = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            ("POST", PLACE, 200, pending.clone()),
            ("POST", PLACE, 200, pending.clone()),
        ],
    ));
    let hosted = fixture.open();
    reconcile(&hosted, 1).await;
    let open_order = |sandbox: Uuid| {
        let mut journal = hosted.placement_journal().unwrap();
        journal.pending = BTreeSet::from([Pending {
            sandbox,
            generation: 1,
            successor_host: Some("next".into()),
            envelope: "ab".repeat(32),
            boot_id: Uuid::parse_str(RELEASE_BOOT).ok(),
            expires_at: Some(unix_ms() / 1000 + 300),
        }]);
        let path = hosted.placement_journal_path();
        journal.save(&path, true).unwrap();
    };
    let place = || execute(&hosted, &fixture.legacy, &wire);
    let busy = Err((ErrorCode::Busy, false));

    open_order(Uuid::from_u128(77));
    assert_eq!(place().await, Ok(pending.clone()));
    assert!(hosted.placement_ready());

    open_order(sandbox_id(&claims["target"]).unwrap());
    assert_eq!(place().await, busy);
    assert!(hosted.placement_ready());

    // Pilot can't tell any more which sandbox has an open order.
    let path = hosted.placement_journal_path();
    let kept = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"{").unwrap();
    assert_eq!(place().await, busy);
    assert!(!hosted.placement_ready());

    std::fs::write(&path, kept).unwrap();
    open_order(Uuid::from_u128(77));
    assert_eq!(place().await, Ok(pending));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_failed_create_with_an_unknown_reason_reaches_the_console_as_failed() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let claims = fresh_claims("PlaceClaims", RELEASE_BOOT);
    let wire = fixture.wire(Operation::Place, "current", &claims);
    let attempt = fixture_entry("placement", "PlaceResponse")["result"]["attempt"].clone();
    let status = json!({
        "type":"hosted.request","op":"runtime.hosted.create_status","id":"failed-status",
        "session_epoch":1,"params":{"attempt":attempt},
    });
    let failed = |reason: &str| {
        json!({
            "state":"failed","attempt":attempt,"reason":reason,
            "released_at":"2026-12-31T15:26:39Z",
        })
    };
    let mut wrong_attempt = failed("new_reason");
    wrong_attempt["attempt"]["operation_id"] = json!("another-create");
    let fake = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            ("POST", PLACE, 200, failed("new_reason")),
            ("POST", CREATE_STATUS, 200, failed("new_reason")),
            ("POST", CREATE_STATUS, 200, wrong_attempt.clone()),
            ("POST", PLACE, 200, wrong_attempt),
        ],
    ));
    let hosted = fixture.open();
    reconcile(&hosted, 1).await;
    for wire in [&wire, &status] {
        assert_eq!(
            execute(&hosted, &fixture.legacy, wire).await,
            Ok(failed("creation_failed"))
        );
    }
    // An answer about another create is still refused.
    for wire in [&status, &wire] {
        assert_eq!(
            execute(&hosted, &fixture.legacy, wire).await,
            Err((ErrorCode::ResultUnavailable, true))
        );
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn a_placement_console_gets_the_reason_of_a_failed_placement() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let claims = fresh_claims("PlaceClaims", RELEASE_BOOT);
    let wire = fixture.wire(Operation::Place, "current", &claims);
    let attempt = fixture_entry("placement", "PlaceResponse")["result"]["attempt"].clone();
    let status = json!({
        "type":"hosted.request","op":"runtime.hosted.create_status","id":"snapshot-status",
        "session_epoch":1,"params":{"attempt":attempt},
    });
    let failed = |reason: &str| {
        json!({
            "state":"failed","attempt":attempt,"reason":reason,
            "released_at":"2026-12-31T15:26:39Z",
        })
    };
    let newer = failed("newer_snapshot:0192f0c1-2b3c-7d4e-8f50-a1b2c3d4e5f6");
    let unreadable = failed("unreadable_snapshot:0192f0c1-2b3c-7d4e-8f50-a1b2c3d4e5f7");
    let late = failed("deadline_exceeded");
    let fake = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            ("POST", PLACE, 200, newer.clone()),
            ("POST", PLACE, 200, unreadable.clone()),
            ("POST", PLACE, 200, late.clone()),
            ("POST", CREATE_STATUS, 200, newer.clone()),
            ("POST", CREATE_STATUS, 200, unreadable.clone()),
            ("POST", CREATE_STATUS, 200, late.clone()),
            ("POST", CREATE_STATUS, 200, unreadable.clone()),
        ],
    ));
    let hosted = fixture.open();
    reconcile(&hosted, 1).await;
    for expected in [&newer, &unreadable, &late] {
        assert_eq!(
            execute(&hosted, &fixture.legacy, &wire).await.as_ref(),
            Ok(expected)
        );
    }
    for expected in [&newer, &unreadable, &late] {
        assert_eq!(
            execute_in(&hosted, &fixture.legacy, &status, true)
                .await
                .as_ref(),
            Ok(expected)
        );
    }
    // A Console without placement does not know these reasons.
    assert_eq!(
        execute_in(&hosted, &fixture.legacy, &status, false).await,
        Ok(failed("creation_failed"))
    );
    fake.await.unwrap();
}

#[tokio::test]
async fn offers_placement_and_power_only_when_the_runtime_reports_them() {
    use pilot_link::{PLACEMENT_CAPABILITY, PLACEMENT_CONFIRMATION_CAPABILITY, POWER_CAPABILITY};
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let hosted = fixture.open();
    let placement = vec![PLACEMENT_CAPABILITY, PLACEMENT_CONFIRMATION_CAPABILITY];
    let both = [placement.clone(), vec![POWER_CAPABILITY]].concat();
    let report = |names: &[&str], boot: &str| json!({"capabilities": names, "boot_id": boot});
    let sleep = "sandbox_sleep_wake";
    let cases = [
        (404, json!({}), vec![]),
        (200, report(&[sleep], RELEASE_BOOT), vec![]),
        (200, report(&[sleep, PLACEMENT_CAPABILITY], ""), vec![]),
        (
            200,
            report(&[PLACEMENT_CAPABILITY], RELEASE_BOOT),
            placement,
        ),
        (
            200,
            report(&[sleep, PLACEMENT_CAPABILITY], RELEASE_BOOT),
            both.clone(),
        ),
        // A runtime that does not answer keeps its last offers, so Pilot does not reconnect.
        (503, json!({}), both),
    ];
    let replies = cases
        .iter()
        .map(|(status, body, _)| ("GET", FEATURES, *status, body.clone()))
        .collect();
    let fake = tokio::spawn(types::tests::fake_runtime_requests(listener, replies));
    for (status, body, expected) in cases {
        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await;
        let hello = hosted.hello();
        let offered: Vec<_> = hello
            .capabilities
            .iter()
            .copied()
            .filter(|name| name.starts_with("hosted.placement") || *name == POWER_CAPABILITY)
            .collect();
        assert_eq!(offered, expected, "{status} {body}");
        assert_eq!(hello.placement_boot_id.is_some(), !expected.is_empty());
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn sleep_is_offered_only_where_it_is_on_and_reasons_only_when_known() {
    use pilot_link::{
        CANNOT_SLEEP_CAPABILITY, PLACEMENT_CAPABILITY, POWER_CAPABILITY, POWER_ENABLED_CAPABILITY,
        SLEEP_STORAGE_CAPABILITY,
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let hosted = fixture.open();
    assert!(hosted.begin(1));
    hosted.data_ready.store(true, Ordering::Release);
    let report = |names: &[&str]| json!({"capabilities": names, "boot_id": RELEASE_BOOT});
    let (wake, enabled, reasons) = (
        "sandbox_sleep_wake",
        "sandbox_sleep_enabled",
        "sandbox_cannot_sleep",
    );
    let cases = [
        // Sleep is off, but a sandbox that is asleep stays visible and can wake.
        (
            report(&[wake, reasons, PLACEMENT_CAPABILITY]),
            vec![POWER_CAPABILITY, CANNOT_SLEEP_CAPABILITY],
        ),
        (
            report(&[wake, enabled, reasons, PLACEMENT_CAPABILITY]),
            vec![
                POWER_CAPABILITY,
                POWER_ENABLED_CAPABILITY,
                CANNOT_SLEEP_CAPABILITY,
            ],
        ),
        (
            report(&[wake, enabled, PLACEMENT_CAPABILITY]),
            vec![POWER_CAPABILITY, POWER_ENABLED_CAPABILITY],
        ),
        // Sleep is off by now, but sandboxes can still be in S3.
        (
            report(&[wake, "sandbox_sleep_storage", PLACEMENT_CAPABILITY]),
            vec![POWER_CAPABILITY, SLEEP_STORAGE_CAPABILITY],
        ),
        (
            report(&[
                enabled,
                reasons,
                "sandbox_sleep_storage",
                PLACEMENT_CAPABILITY,
            ]),
            vec![],
        ),
    ];
    let page = fixture_entry("power", "PowerListResponse")["result"].clone();
    let mut replies: Vec<_> = Vec::new();
    for (body, expected) in &cases {
        replies.push(("GET", FEATURES, 200, body.clone()));
        if expected.contains(&CANNOT_SLEEP_CAPABILITY) {
            replies.push((
                "POST",
                "/hosted/v1/sandboxes/list?power=1&cannot_sleep=1",
                200,
                page.clone(),
            ));
        }
    }
    let fake = tokio::spawn(types::tests::fake_runtime_requests(listener, replies));
    for (body, expected) in cases {
        hosted
            .types
            .probe_features(&hosted.runtime, RPC_TIMEOUT)
            .await;
        let offered: Vec<_> = hosted
            .hello()
            .capabilities
            .iter()
            .copied()
            .filter(|name| name.starts_with("hosted.power"))
            .collect();
        assert_eq!(offered, expected, "{body}");
        let mut list = fixture_entry("power", "PowerListRequest");
        list["params"]["include_cannot_sleep"] = json!(true);
        let outcome = execute(&hosted, &fixture.legacy, &list).await;
        if expected.contains(&CANNOT_SLEEP_CAPABILITY) {
            assert_eq!(outcome, Ok(page.clone()));
        } else {
            assert_eq!(outcome, Err((ErrorCode::UnsupportedOp, false)));
        }
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn placement_fails_closed_during_probe_errors_and_recovers() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let hosted = fixture.open();
    let features = release_features(RELEASE_BOOT);
    let receipt = fixture_entry("placement", "ConfirmResponse")["result"].clone();
    let fake = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![
            ("GET", FEATURES, 404, json!({})),
            ("GET", FEATURES, 200, features.clone()),
            ("GET", FEATURES, 503, json!({})),
            ("GET", FEATURES, 200, features),
            ("POST", CONFIRM, 200, receipt.clone()),
        ],
    ));
    let wire = fixture.wire(
        Operation::Confirm,
        "current",
        &fresh_claims("ConfirmClaims", RELEASE_BOOT),
    );
    let probe = || hosted.types.probe_features(&hosted.runtime, RPC_TIMEOUT);
    assert_eq!(probe().await, Some(false));
    assert_eq!(
        fixture.send(&hosted, Operation::Confirm, &wire).await,
        Err((ErrorCode::UnsupportedOp, false))
    );
    assert_eq!(probe().await, Some(true));
    let boot = hosted.placement_boot_id();
    assert!(boot.is_some());
    assert_eq!(probe().await, None);
    assert_eq!(hosted.placement_boot_id(), boot);
    assert_eq!(
        fixture.send(&hosted, Operation::Confirm, &wire).await,
        Err((ErrorCode::RuntimeUnavailable, false))
    );
    assert!(hosted.no_open_orders());
    assert_eq!(probe().await, Some(true));
    assert_eq!(
        fixture.send(&hosted, Operation::Confirm, &wire).await,
        Ok(receipt)
    );
    fake.await.unwrap();
}

#[tokio::test]
async fn restart_keeps_uncertain_orders_until_a_definite_refusal_and_exact_reissue() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let mut claims = fresh_claims("SupersedeClaims", RELEASE_BOOT);
    claims["target"]["host_id"] = json!("dest");
    claims["order"]["successor"]["host_id"] = json!("next");
    let old_wire = fixture.wire(Operation::Supersede, "current", &claims);
    let mut receipt = fixture_entry("placement", "SupersedeResponse")["result"].clone();
    receipt["target"] = claims["target"].clone();
    receipt["boot_id"] = json!(RESTART_BOOT);
    let mut receipt_without_snapshot = receipt.clone();
    receipt_without_snapshot["final_snapshot"] = json!({"state":"unknown","reason":"deadline"});
    let mut wrong_generation = receipt.clone();
    wrong_generation["target"]["generation"] = json!(2);
    let fake = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            (
                "POST",
                SUPERSEDE,
                503,
                json!({"code":"service_unavailable","message":"hosted result unavailable"}),
            ),
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            (
                "POST",
                SUPERSEDE,
                409,
                json!({"code":"conflict","message":"hosted operation conflicts with local state"}),
            ),
            ("GET", FEATURES, 200, release_features(RESTART_BOOT)),
            ("POST", SUPERSEDE, 200, wrong_generation),
            ("POST", SUPERSEDE, 200, receipt_without_snapshot.clone()),
            ("POST", SUPERSEDE, 200, receipt.clone()),
        ],
    ));
    let hosted = fixture.open();
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    assert_eq!(
        fixture.send(&hosted, Operation::Supersede, &old_wire).await,
        Err((ErrorCode::RuntimeUnavailable, true))
    );
    assert!(!hosted.no_open_orders());
    drop(hosted);
    let hosted = fixture.open();
    assert!(!hosted.no_open_orders());
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    assert_eq!(
        fixture.send(&hosted, Operation::Supersede, &old_wire).await,
        Err((ErrorCode::RuntimeConflict, true))
    );
    assert!(!hosted.no_open_orders());
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    let mut stale_claims = claims.clone();
    stale_claims["exp"] = json!(claims["exp"].as_u64().unwrap() + 1);
    let resigned_old_boot = fixture.wire(Operation::Supersede, "current", &stale_claims);
    assert_ne!(
        resigned_old_boot["params"]["signed_order"],
        old_wire["params"]["signed_order"]
    );
    assert_eq!(
        fixture
            .send(&hosted, Operation::Supersede, &resigned_old_boot)
            .await,
        Err((ErrorCode::RuntimeConflict, true))
    );
    assert!(hosted.no_open_orders());

    claims["boot_id"] = json!(RESTART_BOOT);
    let replay = fixture.wire(Operation::Supersede, "current", &claims);
    assert_eq!(
        fixture.send(&hosted, Operation::Supersede, &replay).await,
        Err((ErrorCode::ResultUnavailable, true))
    );
    assert!(!hosted.no_open_orders());
    assert_eq!(
        fixture.send(&hosted, Operation::Supersede, &old_wire).await,
        Err((ErrorCode::RuntimeConflict, false))
    );
    assert!(!hosted.no_open_orders());
    assert_eq!(
        fixture.send(&hosted, Operation::Supersede, &replay).await,
        Ok(receipt_without_snapshot)
    );
    assert_eq!(
        fixture.send(&hosted, Operation::Supersede, &replay).await,
        Ok(receipt)
    );
    assert!(hosted.no_open_orders());
    fake.await.unwrap();
}

/// The connection that brought a release can be gone while the release still runs. Orders
/// of the next connection are then recorded beside it.
#[tokio::test]
async fn a_release_that_still_runs_forgets_no_order_that_came_meanwhile() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let release = |sandbox: Option<Uuid>| {
        let mut claims = fresh_claims("SupersedeClaims", RELEASE_BOOT);
        claims["target"]["host_id"] = json!("dest");
        claims["order"]["successor"]["host_id"] = json!("next");
        if let Some(sandbox) = sandbox {
            claims["target"]["sandbox_id"] = json!(sandbox);
            claims["order"]["successor"]["sandbox_id"] = json!(sandbox);
        }
        let wire = fixture.wire(Operation::Supersede, "current", &claims);
        (sandbox_id(&claims["target"]).unwrap(), claims, wire)
    };
    let (slow_sandbox, slow, slow_wire) = release(None);
    let other = Uuid::from_u128(77);
    let (_, _, other_wire) = release(Some(other));
    let mut receipt = fixture_entry("placement", "SupersedeResponse")["result"].clone();
    receipt["target"] = slow["target"].clone();
    receipt["boot_id"] = json!(RELEASE_BOOT);

    let hosted = fixture.open();
    tokio::join!(reconcile(&hosted, 1), async {
        let (_, socket) = request(&listener).await;
        answer(socket, 200, release_features(RELEASE_BOOT)).await;
    });

    let (ended, ()) = tokio::join!(
        fixture.send(&hosted, Operation::Supersede, &slow_wire),
        async {
            let (first, running) = request(&listener).await;
            assert!(first.contains(SUPERSEDE), "{first}");
            // Sent again, it does not run twice, and nobody takes it for refused.
            assert_eq!(
                fixture
                    .send(&hosted, Operation::Supersede, &slow_wire)
                    .await,
                Err((ErrorCode::Busy, true))
            );
            let (lost, ()) = tokio::join!(
                fixture.send(&hosted, Operation::Supersede, &other_wire),
                async {
                    let (first, socket) = request(&listener).await;
                    assert!(first.contains(SUPERSEDE), "{first}");
                    answer(
                        socket,
                        503,
                        json!({"code":"service_unavailable","message":"hosted result unavailable"}),
                    )
                    .await;
                }
            );
            assert_eq!(lost, Err((ErrorCode::RuntimeUnavailable, true)));
            answer(running, 200, receipt.clone()).await;
        }
    );
    assert_eq!(ended, Ok(receipt));
    let journal = hosted.placement_journal().unwrap();
    assert!(!journal.has_order_for(slow_sandbox));
    assert!(journal.has_order_for(other));
    assert!(hosted.running_orders.lock().unwrap().is_empty());
}

/// The runtime gets a request and can answer it later.
async fn request(listener: &TcpListener) -> (String, BufReader<TcpStream>) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut socket = BufReader::new(socket);
    let (mut first, mut length) = (String::new(), 0);
    socket.read_line(&mut first).await.unwrap();
    loop {
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        if line.trim_end().is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    socket.read_exact(&mut vec![0; length]).await.unwrap();
    (first, socket)
}

async fn answer(mut socket: BufReader<TcpStream>, status: u16, body: Value) {
    let body = body.to_string();
    let reply = format!(
        "HTTP/1.1 {status} Test response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(reply.as_bytes()).await.unwrap();
}

/// A create waits for its sandbox to start. A customer's key, or a signer, loses its access
/// without waiting for that.
#[tokio::test]
async fn access_is_taken_away_while_a_create_still_runs() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let hosted = fixture.open();
    tokio::join!(reconcile(&hosted, 1), async {
        let (_, socket) = request(&listener).await;
        answer(socket, 200, release_features(RELEASE_BOOT)).await;
    });
    let profile = &hosted.enrollment.profiles[0];
    let attempt = json!({
        "account_id":"account","host_id":"dest","attempt_key":"create","operation_id":"create",
    });
    let create = json!({
        "type":"hosted.request","op":"runtime.hosted.create","id":"create","session_epoch":1,
        "signer_set_version":1,
        "params":{
            "attempt":attempt,"profile_id":profile["profile_id"],
            "profile_revision":profile["profile_revision"],
            "budget":{"deadline_ms":unix_ms()+20_000,"remaining_ms":20_000},"metadata":{},
            "binding":{
                "grant_id":"grant","originating_key_id":"customer-key",
                "client_key_thumbprint":URL_SAFE_NO_PAD.encode([7; 32]),"operations":["exec"],
            },
        },
    });
    let revoke = |sequence: u64, kind: &str, subject: &str| {
        let now = unix_ms() / 1000;
        let request = json!({
            "account_id":"account","host_id":"dest","sequence":sequence,"kind":kind,
            "subject_id":subject,
        });
        let mut claims = request.clone();
        claims["iss"] = json!(hosted.enrollment.delete_issuer);
        claims["aud"] = json!("paperplanes.pilot.revocation.v1");
        claims["iat"] = json!(now);
        claims["exp"] = json!(now + 30);
        let typ = "pp-host-revocation+jwt";
        json!({
            "type":"hosted.request","op":"runtime.hosted.revoke_access","id":"revoke",
            "session_epoch":1,"params":{
                "request":request,
                "authorization":sign(&fixture.keys["current"], "current", typ, &claims),
            },
        })
    };
    let (created, ()) = tokio::join!(execute(&hosted, &fixture.legacy, &create), async {
        let (first, running) = request(&listener).await;
        assert!(first.starts_with("POST /hosted/v1/sandboxes "), "{first}");
        for (sequence, kind, subject) in [
            (1, "account_key", "customer-key"),
            (2, "signer", "retired-a"),
        ] {
            let order = revoke(sequence, kind, subject);
            let (revoked, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                let revoke = async {
                    let revoked = execute(&hosted, &fixture.legacy, &order).await;
                    assert!(revoked.is_ok(), "{revoked:?}");
                    revoked
                };
                tokio::join!(revoke, async {
                    let (first, socket) = request(&listener).await;
                    assert!(first.contains("/hosted/v1/revocations"), "{first}");
                    let applied = json!({
                        "account_id":"account","host_id":"dest","sequence":sequence,
                        "applied_at":"2026-12-28T15:00:00Z",
                    });
                    answer(socket, 200, applied).await;
                })
            })
            .await
            .expect("the revocation does not wait for the create");
            assert_eq!(revoked.unwrap()["sequence"], sequence);
        }
        let rejected = json!({"state":"rejected","attempt":attempt,"reason":"policy_denied"});
        answer(running, 200, rejected).await;
    });
    assert_eq!(created.unwrap()["reason"], "policy_denied");
    assert_eq!(hosted.revocation_sequence(), Some(2));
}

/// Leaves a release without an answer, lets `age` change what the journal says about it and
/// then confirms the sandbox. Returns the confirm's outcome and whether the release is open.
async fn confirm_after_unclear_release(
    confirm: Answers,
    age: impl FnOnce(&mut Pending, u64),
) -> (HostedOutcome, bool) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let mut claims = fresh_claims("SupersedeClaims", RELEASE_BOOT);
    claims["target"]["host_id"] = json!("dest");
    claims["order"]["successor"]["host_id"] = json!("next");
    let release = fixture.wire(Operation::Supersede, "current", &claims);
    let mut kept = fresh_claims("ConfirmClaims", RELEASE_BOOT);
    kept["target"] = claims["target"].clone();
    let mut answers = vec![
        ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
        (
            "POST",
            SUPERSEDE,
            503,
            json!({"code":"service_unavailable","message":"hosted result unavailable"}),
        ),
        ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
    ];
    answers.extend(confirm);
    // Every request that reaches this runtime must be one of these, in this order.
    let fake = tokio::spawn(types::tests::fake_runtime_requests(listener, answers));
    let hosted = fixture.open();
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    assert_eq!(
        fixture.send(&hosted, Operation::Supersede, &release).await,
        Err((ErrorCode::RuntimeUnavailable, true))
    );
    let now = unix_ms() / 1000;
    let mut journal = hosted.placement_journal().unwrap();
    let mut open = journal.pending.pop_first().unwrap();
    assert!(journal.pending.is_empty());
    age(&mut open, now);
    journal.pending.insert(open.clone());
    journal
        .save(&hosted.placement_journal_path(), true)
        .unwrap();
    drop(hosted);

    let hosted = fixture.open();
    assert!(!hosted.no_open_orders());
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    let wire = fixture.wire(Operation::Confirm, "current", &kept);
    let outcome = fixture.send(&hosted, Operation::Confirm, &wire).await;
    if hosted.no_open_orders() {
        // The release can still arrive late, but it never reaches the runtime again.
        let mut late = claims.clone();
        late["iat"] = json!(now - 400);
        late["exp"] = json!(now - 100);
        let late = fixture.wire(Operation::Supersede, "current", &late);
        assert_eq!(
            fixture.send(&hosted, Operation::Supersede, &late).await,
            Err((ErrorCode::DeadlineExceeded, false))
        );
        assert!(hosted.no_open_orders());
    }
    drop(hosted);

    let hosted = fixture.open();
    let pending = hosted.placement_journal().unwrap().pending;
    assert_eq!(hosted.no_open_orders(), pending.is_empty());
    let still_open = pending.contains(&open);
    if outcome.is_ok() {
        assert_eq!(pending.len(), usize::from(still_open));
    }
    fake.await.unwrap();
    (outcome, still_open)
}

fn confirm_receipt() -> Answers {
    let mut receipt = fixture_entry("placement", "ConfirmResponse")["result"].clone();
    receipt["target"] = fresh_claims("SupersedeClaims", RELEASE_BOOT)["target"].clone();
    receipt["target"]["host_id"] = json!("dest");
    receipt["boot_id"] = json!(RELEASE_BOOT);
    vec![("POST", CONFIRM, 200, receipt)]
}

#[tokio::test]
async fn a_confirm_settles_an_unanswered_release_only_once_it_lapsed() {
    type Age = fn(&mut Pending, u64);
    let cases: [(&str, Age, bool); 10] = [
        ("just sent", |_, _| {}, true),
        (
            "expired",
            |release, now| release.expires_at = Some(now - 1),
            true,
        ),
        (
            "expired a minute ago, within the clock difference",
            |release, now| release.expires_at = Some(now - 70),
            true,
        ),
        (
            "lapsed",
            |release, now| release.expires_at = Some(now - 90),
            false,
        ),
        (
            "another boot",
            |release, _| release.boot_id = Uuid::parse_str(RESTART_BOOT).ok(),
            false,
        ),
        (
            "nothing recorded",
            |release, _| (release.boot_id, release.expires_at) = (None, None),
            true,
        ),
        (
            "lapsed, a later generation that never came here",
            |release, now| {
                release.expires_at = Some(now - 90);
                release.generation += 1;
            },
            false,
        ),
        (
            "a later generation, but it can still arrive",
            |release, _| release.generation += 1,
            true,
        ),
        (
            "lapsed, an earlier generation",
            |release, now| {
                release.expires_at = Some(now - 90);
                release.generation -= 1;
            },
            true,
        ),
        (
            "lapsed, another sandbox",
            |release, now| {
                release.expires_at = Some(now - 90);
                release.sandbox = Uuid::from_u128(77);
            },
            true,
        ),
    ];
    for (name, age, open) in cases {
        let (outcome, still_open) = confirm_after_unclear_release(confirm_receipt(), age).await;
        assert!(outcome.is_ok(), "{name}: {outcome:?}");
        assert_eq!(still_open, open, "{name}");
    }
}

#[tokio::test]
async fn a_refused_confirm_leaves_a_lapsed_release_open() {
    let lapsed = |release: &mut Pending, now| release.expires_at = Some(now - 90);
    for status in [409, 503] {
        let mut answers = vec![(
            "POST",
            CONFIRM,
            status,
            json!({"code":"conflict","message":"hosted operation conflicts with local state"}),
        )];
        if status == 409 {
            answers.push(("POST", "/hosted/v1/sandboxes/get", 503, json!({})));
        }
        let (outcome, still_open) = confirm_after_unclear_release(answers, lapsed).await;
        assert!(outcome.is_err() && still_open, "{status}");
    }
}

#[tokio::test]
async fn a_definite_runtime_refusal_unblocks_reissuing_a_previously_uncertain_order() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let claims = fresh_claims("ConfirmClaims", RELEASE_BOOT);
    let wire = fixture.wire(Operation::Confirm, "current", &claims);
    let receipt = fixture_entry("placement", "ConfirmResponse")["result"].clone();
    let fake = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            (
                "POST",
                CONFIRM,
                503,
                json!({"code":"service_unavailable","message":"hosted result unavailable"}),
            ),
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            (
                "POST",
                CONFIRM,
                403,
                json!({"code":"policy_denied","message":"hosted credential denied"}),
            ),
            ("POST", CONFIRM, 200, receipt.clone()),
        ],
    ));
    let hosted = fixture.open();
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    assert_eq!(
        fixture.send(&hosted, Operation::Confirm, &wire).await,
        Err((ErrorCode::RuntimeUnavailable, true))
    );
    assert!(!hosted.no_open_orders());
    drop(hosted);
    let hosted = fixture.open();
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    assert!(!hosted.no_open_orders());
    assert_eq!(
        fixture.send(&hosted, Operation::Confirm, &wire).await,
        Err((ErrorCode::Forbidden, true))
    );
    assert!(hosted.no_open_orders());
    let mut fresh = claims;
    fresh["exp"] = json!(fresh["exp"].as_u64().unwrap() + 1);
    let reissue = fixture.wire(Operation::Confirm, "current", &fresh);
    assert_eq!(
        fixture.send(&hosted, Operation::Confirm, &reissue).await,
        Ok(receipt)
    );
    assert!(hosted.no_open_orders());
    fake.await.unwrap();
}

/// The sandbox woke before the release. It stays, and nothing waits for an answer. But an
/// earlier release without an answer may still go through, until it lapsed.
#[tokio::test]
async fn a_refused_release_of_an_awake_sandbox_is_final() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let mut claims = fresh_claims("SupersedeClaims", RELEASE_BOOT);
    claims["target"]["host_id"] = json!("dest");
    claims["order"]["successor"]["host_id"] = json!("next");
    let wire = fixture.wire(Operation::Supersede, "current", &claims);
    let awake =
        json!({"code":"sandbox_awake","message":"the sandbox is awake, so it was not released"});
    let fake = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![
            ("GET", FEATURES, 200, release_features(RELEASE_BOOT)),
            ("POST", SUPERSEDE, 409, awake.clone()),
            (
                "POST",
                SUPERSEDE,
                503,
                json!({"code":"service_unavailable","message":"no"}),
            ),
            ("POST", SUPERSEDE, 409, awake.clone()),
            ("POST", SUPERSEDE, 409, awake.clone()),
            (
                "POST",
                SUPERSEDE,
                403,
                json!({"code":"forbidden","message":"no"}),
            ),
            ("POST", SUPERSEDE, 409, awake.clone()),
            ("POST", SUPERSEDE, 409, awake.clone()),
            ("POST", SUPERSEDE, 409, awake),
        ],
    ));
    let hosted = fixture.open();
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    let send = || fixture.send(&hosted, Operation::Supersede, &wire);
    let refused = send().await;
    assert_eq!(refused, Err((ErrorCode::SandboxAwake, false)));
    assert!(hosted.no_open_orders());
    let request: HostedRequest = serde_json::from_value(wire.clone()).unwrap();
    let response = request.response(refused);
    assert_eq!(response["code"], "sandbox_awake");
    assert_eq!(response["dispatch"], "not_dispatched");
    assert!(valid("SupersedeRefusal", &response), "{response}");

    assert_eq!(send().await, Err((ErrorCode::RuntimeUnavailable, true)));
    let pending = || hosted.placement_journal().unwrap().pending;
    let unanswered = pending();
    assert_eq!(unanswered.len(), 1);
    // No refusal settles it, however often the order comes, also with a new signature.
    claims["iat"] = json!(claims["iat"].as_u64().unwrap() + 1);
    claims["exp"] = json!(claims["exp"].as_u64().unwrap() + 1);
    let renewed = fixture.wire(Operation::Supersede, "current", &claims);
    for (wire, code) in [
        (&wire, ErrorCode::SandboxAwake),
        (&renewed, ErrorCode::SandboxAwake),
        (&renewed, ErrorCode::Forbidden),
        (&renewed, ErrorCode::SandboxAwake),
    ] {
        let refused = fixture.send(&hosted, Operation::Supersede, wire).await;
        assert_eq!(refused, Err((code, true)));
        assert!(pending() == unanswered, "{code:?}");
    }
    // Once it lapsed, the runtime's word that the sandbox is awake covers it too.
    let mut journal = hosted.placement_journal().unwrap();
    let mut lapsed = journal.pending.pop_first().unwrap();
    lapsed.expires_at = Some(unix_ms() / 1000 - 90);
    journal.pending.insert(lapsed);
    journal
        .save(&hosted.placement_journal_path(), true)
        .unwrap();
    for _ in 0..2 {
        let refused = fixture.send(&hosted, Operation::Supersede, &renewed).await;
        assert_eq!(refused, Err((ErrorCode::SandboxAwake, false)));
        assert!(hosted.no_open_orders());
    }
    fake.await.unwrap();
}

/// The last changes are not in a backup yet. The sandbox stays until they are, or until
/// the owner gives them up.
#[tokio::test]
async fn a_release_that_would_lose_changes_is_refused_with_the_runtimes_reason() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let mut claims = fresh_claims("SupersedeClaims", RELEASE_BOOT);
    claims["target"]["host_id"] = json!("dest");
    claims["order"]["successor"]["host_id"] = json!("next");
    let wire = fixture.wire(Operation::Supersede, "current", &claims);
    let state = Uuid::from_u128(7);
    claims["order"]["accept_disk_gap"] = json!(state);
    let accepted = fixture.wire(Operation::Supersede, "current", &claims);
    let gap = |reason: &str, at: Option<&str>| {
        let mut body = json!({"code":"sandbox_not_backed_up","message":"no","reason":reason});
        if let Some(at) = at {
            body["captured_at"] = json!(at);
        }
        // Only an unknown gap can come without one.
        if reason != "unknown" {
            body["disk_state"] = json!(state);
        }
        body
    };
    let refusals = [
        ("in_progress", None),
        ("crashed", Some("2026-12-28T14:30:00Z")),
        ("backup_failed", Some("2026-12-28T14:30:00.25Z")),
        ("not_backed_up", None),
        ("unknown", None),
    ];
    let receipt = json!({
        "target": claims["target"], "boot_id": RELEASE_BOOT,
        "final_snapshot": {"state":"known","snapshot_id":Uuid::from_u128(2),"generation":1,
            "disk":{"covered":false,"captured_at":"2026-12-28T14:30:00Z","reason":"crashed"}},
    });
    let mut replies = vec![("GET", FEATURES, 200, release_features(RELEASE_BOOT))];
    for (reason, at) in refusals {
        replies.push(("POST", SUPERSEDE, 409, gap(reason, at)));
    }
    // What this Pilot doesn't know stays unclear.
    replies.push(("POST", SUPERSEDE, 409, gap("full_moon", None)));
    replies.push(("POST", SUPERSEDE, 409, gap("crashed", Some("yesterday"))));
    for disk_state in [Value::Null, json!("stopped")] {
        let mut unusable = gap("crashed", None);
        unusable["disk_state"] = disk_state;
        replies.push(("POST", SUPERSEDE, 409, unusable));
    }
    replies.push(("POST", SUPERSEDE, 409, gap("crashed", None)));
    replies.push(("POST", SUPERSEDE, 200, receipt.clone()));
    let fake = tokio::spawn(types::tests::fake_runtime_requests(listener, replies));
    let hosted = fixture.open();
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    let request: HostedRequest = serde_json::from_value(wire.clone()).unwrap();
    for (reason, at) in refusals {
        let refused = fixture.send(&hosted, Operation::Supersede, &wire).await;
        assert!(hosted.no_open_orders());
        let response = request.response(refused);
        assert_eq!(response["code"], "sandbox_not_backed_up");
        assert_eq!(response["dispatch"], "not_dispatched");
        assert_eq!(response["reason"], reason);
        assert_eq!(response.get("captured_at"), at.map(|at| json!(at)).as_ref());
        let named = (reason != "unknown").then(|| json!(state));
        assert_eq!(response.get("disk_state"), named.as_ref());
        assert!(valid("SupersedeRefusal", &response), "{response}");
    }
    for _ in 0..4 {
        assert_eq!(
            fixture.send(&hosted, Operation::Supersede, &wire).await,
            Err((ErrorCode::RuntimeConflict, true))
        );
    }
    // An earlier order without an answer may still go through.
    let refused = fixture.send(&hosted, Operation::Supersede, &wire).await;
    let response = request.response(refused);
    assert_eq!(response["code"], "sandbox_not_backed_up");
    assert_eq!(response["dispatch"], "outcome_unknown");
    assert!(valid("SupersedeRefusal", &response), "{response}");
    assert!(!hosted.no_open_orders());
    // The same release, now with the owner's word, gets its receipt and settles it.
    assert_eq!(
        fixture.send(&hosted, Operation::Supersede, &accepted).await,
        Ok(receipt)
    );
    assert!(hosted.no_open_orders());
    fake.await.unwrap();
}

/// The answers of a runtime to one order: its own, then what `get` says if Pilot asks.
type Answers = Vec<(&'static str, &'static str, u16, Value)>;

fn not_found(message: &str) -> Value {
    json!({"code":"not_found","message":message})
}

/// Sends one order on a server that also has orders pending for another sandbox and,
/// for a confirmation, a supersession pending for the same one. Returns the answer and
/// whether that order is still pending after Pilot starts again.
async fn settle(operation: Operation, schema: &str, answers: Answers) -> (HostedOutcome, bool) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let mut claims = fresh_claims(schema, RELEASE_BOOT);
    claims["target"]["host_id"] = json!("dest");
    let wire = fixture.wire(operation, "current", &claims);
    let mut replies = vec![("GET", FEATURES, 200, release_features(RELEASE_BOOT))];
    replies.extend(answers);
    let fake = tokio::spawn(types::tests::fake_runtime_requests(listener, replies));
    let hosted = fixture.open();
    let sandbox = sandbox_id(&claims["target"]).unwrap();
    let generation = claims["target"]["generation"].as_u64().unwrap();
    let other = |sandbox, successor: Option<&str>| Pending {
        sandbox,
        generation,
        successor_host: successor.map(str::to_owned),
        envelope: "earlier".into(),
        boot_id: None,
        expires_at: None,
    };
    let mut others = vec![
        other(Uuid::from_u128(77), None),
        other(Uuid::from_u128(77), Some("next")),
    ];
    if operation == Operation::Confirm {
        others.push(other(sandbox, Some("next")));
    }
    let mut journal = hosted.placement_journal().unwrap();
    journal.pending.extend(others.iter().cloned());
    journal
        .save(&hosted.placement_journal_path(), false)
        .unwrap();
    hosted
        .types
        .probe_features(&hosted.runtime, RPC_TIMEOUT)
        .await;
    let outcome = fixture.send(&hosted, operation, &wire).await;
    drop(hosted);
    let mut pending = fixture.open().placement_journal().unwrap().pending;
    for order in &others {
        assert!(pending.remove(order), "an unrelated order was settled");
    }
    fake.await.unwrap();
    (outcome, !pending.is_empty())
}

#[tokio::test]
async fn a_confirmation_with_nothing_left_to_confirm_is_settled() {
    let conflict =
        json!({"code":"conflict","message":"hosted operation conflicts with local state"});
    let mut expired =
        ready_placement(&fresh_claims("PlaceClaims", RELEASE_BOOT))["sandbox"].clone();
    expired["target"] = fresh_claims("ConfirmClaims", RELEASE_BOOT)["target"].clone();
    expired["target"]["host_id"] = json!("dest");
    expired["state"] = json!("expired");
    for (case, answers) in [
        (
            "never existed",
            vec![("POST", CONFIRM, 404, not_found("sandbox not found"))],
        ),
        (
            "expired since the reboot",
            vec![
                ("POST", CONFIRM, 409, conflict.clone()),
                ("POST", GET_SANDBOX, 200, expired),
            ],
        ),
        (
            "deleted since the reboot",
            vec![
                ("POST", CONFIRM, 409, conflict),
                ("POST", GET_SANDBOX, 404, not_found("sandbox not found")),
            ],
        ),
    ] {
        let (outcome, pending) = settle(Operation::Confirm, "ConfirmClaims", answers).await;
        assert_eq!(outcome, Err((ErrorCode::NotFound, false)), "{case}");
        assert!(!pending, "{case}");
    }
}

/// The release may still need its answer here, so it stays pending.
#[tokio::test]
async fn a_confirmation_of_a_released_copy_is_settled_by_its_name_only() {
    let conflict = |reason: Option<&str>| {
        let mut body =
            json!({"code":"conflict","message":"hosted operation conflicts with local state"});
        if let Some(reason) = reason {
            body["reason"] = json!(reason);
        }
        body
    };
    let answers = vec![("POST", CONFIRM, 409, conflict(Some("placement_released")))];
    let (outcome, pending) = settle(Operation::Confirm, "ConfirmClaims", answers).await;
    assert_eq!(outcome, Err((ErrorCode::PlacementReleased, false)));
    assert!(!pending);
    for reason in [
        None,
        Some("new_reason"),
        Some("waiting_for_boot_confirmation"),
    ] {
        let answers = vec![
            ("POST", CONFIRM, 409, conflict(reason)),
            ("POST", GET_SANDBOX, 500, json!({})),
        ];
        let (outcome, pending) = settle(Operation::Confirm, "ConfirmClaims", answers).await;
        assert_eq!(
            outcome,
            Err((ErrorCode::RuntimeConflict, true)),
            "{reason:?}"
        );
        assert!(pending, "{reason:?}");
    }
}

#[tokio::test]
async fn an_unclear_answer_leaves_the_order_pending() {
    let conflict =
        json!({"code":"conflict","message":"hosted operation conflicts with local state"});
    let mut stopped =
        ready_placement(&fresh_claims("PlaceClaims", RELEASE_BOOT))["sandbox"].clone();
    stopped["target"] = fresh_claims("ConfirmClaims", RELEASE_BOOT)["target"].clone();
    stopped["target"]["host_id"] = json!("dest");
    stopped["state"] = json!("stopped");
    let mut another = stopped.clone();
    another["target"]["generation"] = json!(9);
    another["state"] = json!("expired");
    let unavailable = Err((ErrorCode::RuntimeUnavailable, true));
    let conflicting = Err((ErrorCode::RuntimeConflict, true));
    let after_conflict = |status, body: Value| {
        vec![
            ("POST", CONFIRM, 409, conflict.clone()),
            ("POST", GET_SANDBOX, status, body),
        ]
    };
    for (case, answers, expected) in [
        (
            "bare 404",
            vec![("POST", CONFIRM, 404, json!({}))],
            unavailable.clone(),
        ),
        (
            "missing route",
            vec![("POST", CONFIRM, 404, not_found("route not found"))],
            unavailable.clone(),
        ),
        (
            "held by another order",
            after_conflict(200, stopped),
            conflicting.clone(),
        ),
        (
            "another generation",
            after_conflict(200, another),
            conflicting.clone(),
        ),
        (
            "bare 404 for the state",
            after_conflict(404, json!({})),
            conflicting.clone(),
        ),
        (
            "no answer for the state",
            after_conflict(503, json!({})),
            conflicting,
        ),
    ] {
        let (outcome, pending) = settle(Operation::Confirm, "ConfirmClaims", answers).await;
        assert_eq!(outcome, expected, "{case}");
        assert!(pending, "{case}");
    }
    let answers = vec![("POST", SUPERSEDE, 404, not_found("sandbox not found"))];
    let (outcome, pending) = settle(Operation::Supersede, "SupersedeClaims", answers).await;
    assert_eq!(outcome, unavailable);
    assert!(pending);
}

#[tokio::test]
async fn earlier_signer_revocations_and_the_enrolled_issuer_survive_restart() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let mut claims = fresh_claims("ConfirmClaims", RELEASE_BOOT);
    let hosted = fixture.open();
    let verify = |hosted: &Hosted, kid: &str, claims: &Value| {
        let raw = sign(&fixture.keys[kid], kid, "pp-placement-confirm+jwt", claims);
        hosted.verify_placement_order(&raw, "pp-placement-confirm+jwt", "ConfirmClaims")
    };
    for (i, kid) in ["retired-a", "retired-b"].into_iter().enumerate() {
        assert!(verify(&hosted, kid, &claims).is_some());
        let revocation = json!({
            "account_id":"account","host_id":"dest","kind":"signer","subject_id":kid,"sequence":i+1
        });
        hosted
            .remember_signer_revocation(&revocation, false)
            .unwrap();
        hosted
            .commit(|state| state.last_revocation = Some(revocation))
            .unwrap();
    }
    drop(hosted);
    let hosted = fixture.open();
    assert!(verify(&hosted, "retired-a", &claims).is_none());
    assert!(verify(&hosted, "retired-b", &claims).is_none());
    assert!(verify(&hosted, "current", &claims).is_some());
    claims["iss"] = json!(hosted.enrollment.delete_issuer);
    assert!(verify(&hosted, "current", &claims).is_none());
    claims.as_object_mut().unwrap().remove("iss");
    assert!(verify(&hosted, "current", &claims).is_none());
}
