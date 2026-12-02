use pilot_guard::{ApprovalKeyConfig, Guard, Policy};
use pilot_proto::{ApprovalToken, ErrorCode, Identity, Op, Params};
use serde::Deserialize;
use serde_json::{json, value::to_raw_value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Fixture {
    now_ms: u64,
    sandbox_id: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    algorithm: String,
    passkey: Passkey,
    approval: ApprovalToken,
    rejected: BTreeMap<String, ApprovalToken>,
}

#[derive(Deserialize)]
struct Passkey {
    credential_id: String,
    public_key_cose: String,
    rp_id: String,
    origin: String,
}

#[test]
fn verifies_assertions_from_the_console_authenticator_fixture() {
    // Shared synthetic vectors from the console's test/fixtures/pilot-webauthn.json.
    let fixture: Fixture =
        serde_json::from_str(include_str!("fixtures/pilot-webauthn.json")).unwrap();
    let op = Op::SandboxesDelete;
    let raw_params = to_raw_value(&json!({ "sandbox_id": fixture.sandbox_id })).unwrap();
    let params = Params::parse(op, &raw_params).unwrap();
    for vector in fixture.vectors {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy {
            allowed_ops: [op].into(),
            approval_keys: vec![ApprovalKeyConfig::WebAuthn {
                credential_id: vector.passkey.credential_id,
                public_key_cose: vector.passkey.public_key_cose,
                rp_id: vector.passkey.rp_id,
                origins: vec![vector.passkey.origin],
            }],
            replay_journal: Some(dir.path().join("used-approvals.log")),
            ..Policy::default()
        };
        policy.init_state().unwrap();
        let mut guard = Guard::new(
            policy,
            Identity {
                account_id: "customer-a".into(),
                pilot_id: "site-1".into(),
            },
        )
        .unwrap();
        for (name, rejected) in vector.rejected {
            assert_eq!(
                guard.verify_approval(op, &params, Some(&rejected), fixture.now_ms),
                Err(ErrorCode::ApprovalInvalid),
                "{}: {name}",
                vector.algorithm,
            );
        }
        let nonce = guard
            .verify_approval(op, &params, Some(&vector.approval), fixture.now_ms)
            .unwrap_or_else(|err| panic!("{}: {err}", vector.algorithm));
        guard.consume_approval(nonce).unwrap();
        assert_eq!(
            guard.verify_approval(op, &params, Some(&vector.approval), fixture.now_ms),
            Err(ErrorCode::ApprovalReplayed)
        );
    }
}
