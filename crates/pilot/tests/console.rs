use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use pilot::Pilot;
use pilot_audit::Audit;
use pilot_guard::{Guard, Policy};
use pilot_link::{Link, load_tls};
use pilot_proto::{
    Approval, ErrorCode, FromConsole, FromPilot, Identity, Op, Outcome, Params, SUBPROTOCOL,
    VERSION, unix_ms,
};
use rand_core::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    SanType,
};
use runtime_client::{Sandbox, SandboxState, SandboxSummary, mock::MockRuntime};
use rustls::{
    RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier,
};
use serde_json::{Value, json, value::to_raw_value};
use std::{fs, io, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
        http::header::SEC_WEBSOCKET_PROTOCOL,
    },
};

const IGNORED: &str = "ee3c6adb-f773-4a0c-b420-19f66a2a0213";
const OTHER: &str = "98c917a6-ce93-4261-9fde-4aafd4e8efbb";
type Socket = WebSocketStream<TlsStream<TcpStream>>;

struct MockConsole {
    listener: TcpListener,
    tls: TlsAcceptor,
}

impl MockConsole {
    async fn new(issuer: &CertifiedIssuer<'_, KeyPair>) -> Self {
        let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, issuer).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();

        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            tls: TlsAcceptor::from(Arc::new(config)),
        }
    }

    async fn accept(&self, expected_leaf: &[u8]) -> Socket {
        let stream = timeout(Duration::from_secs(10), async {
            let (stream, _) = self.listener.accept().await?;
            self.tls.accept(stream).await
        })
        .await
        .unwrap()
        .unwrap();
        let peer = stream
            .get_ref()
            .1
            .peer_certificates()
            .expect("mTLS client cert");
        assert_eq!(peer[0].as_ref(), expected_leaf);
        accept_hdr_async(stream, |request: &Request, mut response: Response| {
            let offered = request.headers().get(SEC_WEBSOCKET_PROTOCOL).unwrap();
            assert_eq!(offered, SUBPROTOCOL);
            response
                .headers_mut()
                .insert(SEC_WEBSOCKET_PROTOCOL, offered.clone());
            Ok(response)
        })
        .await
        .unwrap()
    }
}

fn issue_client(
    issuer: &CertifiedIssuer<'_, KeyPair>,
    identity: &Identity,
    path: &Path,
) -> Vec<u8> {
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![SanType::URI(identity.san_uri().try_into().unwrap())];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    fs::write(path.join("ca.pem"), issuer.pem()).unwrap();
    fs::write(path.join("client.pem"), cert.pem()).unwrap();
    fs::write(path.join("client.key"), key.serialize_pem()).unwrap();
    cert.der().as_ref().to_vec()
}

async fn send(socket: &mut Socket, message: FromConsole) {
    let payload = serde_json::to_string(&message).unwrap();
    socket.send(Message::Text(payload.into())).await.unwrap();
}

async fn receive(socket: &mut Socket) -> FromPilot {
    let frame = timeout(Duration::from_secs(10), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    serde_json::from_str(&frame.into_text().unwrap()).unwrap()
}

async fn call(
    socket: &mut Socket,
    id: &str,
    op: Op,
    params: Value,
    approval: Option<&Approval>,
) -> Outcome {
    let request = json!({
        "id": id, "op": op, "params": params, "approval": approval, "deadline_ms": unix_ms() + 15_000
    });
    send(
        socket,
        FromConsole::Request {
            request: to_raw_value(&request).unwrap(),
        },
    )
    .await;
    loop {
        match receive(socket).await {
            FromPilot::Response { response } => {
                assert_eq!(response.id.as_deref(), Some(id));
                return response.outcome;
            }
            FromPilot::Heartbeat { seq } => send(socket, FromConsole::HeartbeatAck { seq }).await,
            message => panic!("unexpected Pilot message: {message:?}"),
        }
    }
}

fn approval(
    identity: &Identity,
    key: &SigningKey,
    sandbox_id: &str,
    expires_at_ms: u64,
    nonce: u8,
) -> Approval {
    let params = to_raw_value(&json!({ "sandbox_id": sandbox_id })).unwrap();
    let params = Params::parse(Op::SandboxesDelete, &params).unwrap();
    let mut approval = Approval {
        op: Op::SandboxesDelete.as_str().into(),
        account_id: identity.account_id.clone(),
        pilot_id: identity.pilot_id.clone(),
        params_sha256: params.sha256(),
        expires_at_ms,
        nonce: hex::encode([nonce; 16]),
        signature: String::new(),
    };
    approval.signature = hex::encode(key.sign(&approval.signing_bytes()).to_bytes());
    approval
}

fn expect_ok(outcome: Outcome) -> Value {
    match outcome {
        Outcome::Ok { result } => result,
        Outcome::Error { code } => panic!("unexpected error: {code}"),
    }
}

fn expect_error(outcome: Outcome, expected: ErrorCode) {
    assert!(
        matches!(outcome, Outcome::Error { code } if code == expected),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn console_session_enforces_local_policy_and_human_delete() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let identity = Identity {
        account_id: "customer-1".into(),
        pilot_id: "pilot-1".into(),
    };
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let client_leaf = issue_client(&issuer, &identity, dir);
    let console = MockConsole::new(&issuer).await;
    let url = format!("wss://{}/pilot", console.listener.local_addr()?);
    let config = dir.join("pilot.toml");
    fs::write(
        &config,
        format!(
            r#"
[identity]
account_id = "{}"
pilot_id = "{}"
[console]
url = "{url}"
ca_cert = "ca.pem"
client_cert = "client.pem"
client_key = "client.key"
[runtime]
url = "http://127.0.0.1:8080"
admin_token_env = "PILOT_TEST_RUNTIME_TOKEN"
"#,
            identity.account_id, identity.pilot_id
        ),
    )?;
    let check = std::process::Command::new(env!("CARGO_BIN_EXE_pilot"))
        .args(["check-config", "--config"])
        .arg(&config)
        .output()?;
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let tls = load_tls(
        &dir.join("ca.pem"),
        &dir.join("client.pem"),
        &dir.join("client.key"),
        &identity,
    )
    .unwrap();
    let wrong_identity = Identity {
        account_id: "customer-2".into(),
        ..identity.clone()
    };
    assert!(
        load_tls(
            &dir.join("ca.pem"),
            &dir.join("client.pem"),
            &dir.join("client.key"),
            &wrong_identity
        )
        .is_err()
    );

    let key = SigningKey::generate(&mut OsRng);
    let policy = Policy {
        allowed_ops: [
            Op::Health,
            Op::SandboxesList,
            Op::SandboxesGet,
            Op::SandboxesCreate,
            Op::SandboxesPause,
            Op::SandboxesResume,
            Op::SandboxesDelete,
        ]
        .into(),
        max_concurrent_sandboxes: 2,
        allowed_profiles: ["agent".into()].into(),
        approval_public_key_hex: Some(hex::encode(key.verifying_key().to_bytes())),
        replay_journal: Some(dir.join("replay.log")),
        ..Policy::default()
    };
    let link = Link {
        url: url.parse().unwrap(),
        tls,
        identity: identity.clone(),
        capabilities: policy.capabilities(),
        pilot_version: env!("CARGO_PKG_VERSION"),
    };
    let guard = Guard::new(policy, identity.clone()).unwrap();
    let audit_path = dir.join("audit.jsonl");
    let runtime = MockRuntime::default();
    runtime.insert(Sandbox {
        summary: SandboxSummary {
            id: IGNORED.into(),
            profile_id: "agent".into(),
            state: SandboxState::Running,
        },
        ignored: true,
    });
    let pilot = Pilot::new(
        identity.clone(),
        guard,
        runtime,
        Audit::open(Some(&audit_path))?,
    );
    let (stop, shutdown) = watch::channel(false);
    let pilot_task = tokio::spawn(async move { link.run(&pilot, shutdown).await });
    let mut socket = console.accept(&client_leaf).await;
    match receive(&mut socket).await {
        FromPilot::Hello {
            identity: reported,
            versions,
            capabilities,
            pilot_version,
        } => {
            assert_eq!(reported, identity);
            assert_eq!(versions, [VERSION]);
            assert_eq!(pilot_version, env!("CARGO_PKG_VERSION"));
            assert!(capabilities.contains(&Op::SandboxesDelete));
            assert!(!capabilities.contains(&Op::ProfilesList));
        }
        message => panic!("expected hello, got {message:?}"),
    }
    send(
        &mut socket,
        FromConsole::HelloAck {
            version: VERSION.into(),
        },
    )
    .await;

    assert_eq!(
        expect_ok(call(&mut socket, "health", Op::Health, json!({}), None).await),
        json!({"status":"ok"})
    );
    expect_error(
        call(&mut socket, "denied", Op::ProfilesList, json!({}), None).await,
        ErrorCode::Forbidden,
    );
    expect_error(
        call(
            &mut socket,
            "wrong-profile",
            Op::SandboxesCreate,
            json!({"profile_id":"other"}),
            None,
        )
        .await,
        ErrorCode::Forbidden,
    );
    assert_eq!(
        expect_ok(call(&mut socket, "list", Op::SandboxesList, json!({}), None).await),
        json!({"sandboxes":[]})
    );
    expect_error(
        call(
            &mut socket,
            "ignored",
            Op::SandboxesPause,
            json!({"sandbox_id":IGNORED}),
            None,
        )
        .await,
        ErrorCode::NotFound,
    );

    let created = expect_ok(
        call(
            &mut socket,
            "create",
            Op::SandboxesCreate,
            json!({"profile_id":"agent"}),
            None,
        )
        .await,
    );
    let sandbox_id = created["id"].as_str().unwrap();
    let params = json!({"sandbox_id":sandbox_id});
    expect_error(
        call(
            &mut socket,
            "over-capacity",
            Op::SandboxesCreate,
            json!({"profile_id":"agent"}),
            None,
        )
        .await,
        ErrorCode::CapacityExceeded,
    );
    expect_error(
        call(
            &mut socket,
            "delete-missing",
            Op::SandboxesDelete,
            params.clone(),
            None,
        )
        .await,
        ErrorCode::ApprovalRequired,
    );

    let wrong_params = approval(&identity, &key, OTHER, unix_ms() + 30_000, 1);
    expect_error(
        call(
            &mut socket,
            "delete-wrong-params",
            Op::SandboxesDelete,
            params.clone(),
            Some(&wrong_params),
        )
        .await,
        ErrorCode::ApprovalInvalid,
    );

    let expired = approval(&identity, &key, sandbox_id, unix_ms() - 1, 2);
    expect_error(
        call(
            &mut socket,
            "delete-expired",
            Op::SandboxesDelete,
            params.clone(),
            Some(&expired),
        )
        .await,
        ErrorCode::ApprovalExpired,
    );

    let valid = approval(&identity, &key, sandbox_id, unix_ms() + 30_000, 3);
    assert_eq!(
        expect_ok(
            call(
                &mut socket,
                "delete",
                Op::SandboxesDelete,
                params.clone(),
                Some(&valid)
            )
            .await
        ),
        json!({})
    );
    expect_error(
        call(
            &mut socket,
            "delete-replay",
            Op::SandboxesDelete,
            params.clone(),
            Some(&valid),
        )
        .await,
        ErrorCode::ApprovalReplayed,
    );
    expect_error(
        call(&mut socket, "get-deleted", Op::SandboxesGet, params, None).await,
        ErrorCode::NotFound,
    );

    stop.send(true).unwrap();
    timeout(Duration::from_secs(5), pilot_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let audit = fs::read_to_string(audit_path)?;
    assert!(!audit.contains(&valid.signature));
    assert!(!audit.contains(&valid.nonce));
    let delete_events: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|record| record["request_id"] == "delete")
        .collect();
    assert_eq!(delete_events.len(), 2);
    assert_eq!(delete_events[0]["event"], "dispatch");
    assert_eq!(delete_events[0]["approval"], "consumed");
    assert_eq!(delete_events[1]["event"], "complete");
    assert!(delete_events[1]["error"].is_null());
    Ok(())
}
