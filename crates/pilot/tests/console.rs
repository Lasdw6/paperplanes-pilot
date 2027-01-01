use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use pilot::Pilot;
use pilot_audit::Audit;
use pilot_guard::{ApprovalKeyConfig, Guard, Policy};
use pilot_link::{Link, Renewal, load_tls};
use pilot_proto::{
    Approval, ApprovalPayload, ErrorCode, FromConsole, FromPilot, Identity, Op, Outcome, Params,
    SUBPROTOCOL, VERSION, WebAuthnApproval, unix_ms,
};
use rand_core::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, CertifiedIssuer,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use runtime_client::{
    Health, Profile, Runtime, RuntimeError, Sandbox, SandboxState, SandboxSummary,
    mock::MockRuntime,
};
use rustls::{
    RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier,
};
use serde_json::{Value, json, value::to_raw_value};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
    task::JoinHandle,
    time::{sleep, timeout},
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

#[derive(Default)]
struct Gate {
    entered: Notify,
    resume: Notify,
}

impl Gate {
    async fn hold(&self) {
        self.entered.notify_one();
        self.resume.notified().await;
    }
}

#[derive(Default)]
struct ObservedState {
    mock: MockRuntime,
    mutations: Mutex<Vec<Op>>,
    capacity_gate: Option<Arc<Gate>>,
    capacity_denied: bool,
    create_gate: Option<Arc<Gate>>,
}

#[derive(Clone, Default)]
struct ObservedRuntime(Arc<ObservedState>);

impl ObservedRuntime {
    fn take_mutations(&self) -> Vec<Op> {
        std::mem::take(&mut *self.0.mutations.lock().unwrap())
    }

    fn insert(&self, id: &str, ignored: bool) {
        self.0.mock.insert(Sandbox {
            summary: SandboxSummary {
                id: id.into(),
                profile_id: "agent".into(),
                state: SandboxState::Running,
            },
            ignored,
        });
    }
}

#[async_trait::async_trait]
impl Runtime for ObservedRuntime {
    async fn health(&self) -> Result<Health, RuntimeError> {
        self.0.mock.health().await
    }

    async fn list_sandboxes(&self) -> Result<Vec<Sandbox>, RuntimeError> {
        if let Some(gate) = &self.0.capacity_gate {
            gate.hold().await;
        }
        self.0.mock.list_sandboxes().await
    }

    async fn get_sandbox(&self, id: &str) -> Result<Sandbox, RuntimeError> {
        self.0.mock.get_sandbox(id).await
    }

    async fn create_sandbox(&self, profile_id: &str, key: &str) -> Result<Sandbox, RuntimeError> {
        if self.0.capacity_denied {
            return Err(RuntimeError::CapacityExceeded);
        }
        self.0.mutations.lock().unwrap().push(Op::SandboxesCreate);
        if let Some(gate) = &self.0.create_gate {
            gate.hold().await;
        }
        self.0.mock.create_sandbox(profile_id, key).await
    }

    async fn pause_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.0.mutations.lock().unwrap().push(Op::SandboxesPause);
        self.0.mock.pause_sandbox(id).await
    }

    async fn resume_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.0.mutations.lock().unwrap().push(Op::SandboxesResume);
        self.0.mock.resume_sandbox(id).await
    }

    async fn delete_sandbox(&self, id: &str) -> Result<(), RuntimeError> {
        self.0.mutations.lock().unwrap().push(Op::SandboxesDelete);
        // Keep the sandbox visible so a repeated delete could reach the runtime.
        self.0.mock.get_sandbox(id).await.map(|_| ())
    }

    async fn exec_sandbox(
        &self,
        _id: &str,
        argv: &[String],
        _timeout_ms: u32,
    ) -> Result<runtime_client::ExecResult, RuntimeError> {
        self.0.mutations.lock().unwrap().push(Op::SandboxesExec);
        Ok(runtime_client::ExecResult {
            exit_code: 0,
            stdout: argv.join(" "),
            stderr: String::new(),
        })
    }

    async fn read_file(&self, _id: &str, _path: &str) -> Result<Vec<u8>, RuntimeError> {
        Ok(vec![0, 255, 17])
    }

    async fn write_file(&self, _id: &str, _path: &str, bytes: Vec<u8>) -> Result<(), RuntimeError> {
        self.0
            .mutations
            .lock()
            .unwrap()
            .push(Op::SandboxesFilesWrite);
        assert_eq!(bytes, [0, 255, 17]);
        Ok(())
    }

    async fn list_profiles(&self) -> Result<Vec<Profile>, RuntimeError> {
        self.0.mock.list_profiles().await
    }
}

struct MockConsole {
    listener: TcpListener,
    tls: TlsAcceptor,
}

impl MockConsole {
    async fn new(issuer: &CertifiedIssuer<'_, KeyPair>) -> Self {
        Self::with_client_ca(issuer, issuer).await
    }

    async fn with_client_ca(
        server_issuer: &CertifiedIssuer<'_, KeyPair>,
        client_issuer: &CertifiedIssuer<'_, KeyPair>,
    ) -> Self {
        let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, server_issuer).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(client_issuer.der().clone()).unwrap();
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

    async fn accept_mtls(&self, expected_leaf: &[u8]) -> TlsStream<TcpStream> {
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
        stream
    }

    async fn accept(&self, expected_leaf: &[u8]) -> Socket {
        let stream = self.accept_mtls(expected_leaf).await;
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
    send(socket, request(id, op, params, approval)).await;
    response(socket, id).await
}

fn request(id: &str, op: Op, params: Value, approval: Option<&Approval>) -> FromConsole {
    FromConsole::Request {
        request: to_raw_value(&json!({
            "id": id, "op": op, "params": params, "approval": approval, "deadline_ms": unix_ms() + 15_000
        })).unwrap(),
    }
}

async fn response(socket: &mut Socket, id: &str) -> Outcome {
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
        payload: ApprovalPayload {
            op: Op::SandboxesDelete.as_str().into(),
            account_id: identity.account_id.clone(),
            pilot_id: identity.pilot_id.clone(),
            params_sha256: params.sha256(),
            expires_at_ms,
            nonce: hex::encode([nonce; 16]),
        },
        signature: String::new(),
    };
    approval.signature = hex::encode(key.sign(&approval.signing_bytes()).to_bytes());
    approval
}

fn expect_ok(outcome: Outcome) -> Value {
    match outcome {
        Outcome::Ok { result } => result,
        Outcome::ApprovedReport { result } => serde_json::from_str(result.get()).unwrap(),
        Outcome::Error { code } | Outcome::Refused { code, .. } => {
            panic!("unexpected error: {code}")
        }
    }
}

fn expect_denial(runtime: &ObservedRuntime, outcome: Outcome, expected: ErrorCode) {
    assert!(
        matches!(outcome, Outcome::Error { code } if code == expected),
        "{outcome:?}"
    );
    assert!(runtime.take_mutations().is_empty());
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
    let key = SigningKey::generate(&mut OsRng);
    let public_key = hex::encode(key.verifying_key().to_bytes());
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
operate_token_env = "PILOT_RUNTIME_OPERATE_TOKEN"
admin_token_env = "PILOT_TEST_RUNTIME_TOKEN"
[policy]
allowed_ops = ["runtime.sandboxes.delete"]
approval_public_keys_hex = ["{public_key}"]
replay_journal = "replay.log"
"#,
            identity.account_id, identity.pilot_id
        ),
    )?;
    let command = |name| {
        std::process::Command::new(env!("CARGO_BIN_EXE_pilot"))
            .args([name, "--config"])
            .arg(&config)
            .output()
    };
    let original_config = fs::read_to_string(&config)?;
    let legacy_config = original_config
        .lines()
        .filter(|line| !line.starts_with("operate_token_env"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&config, legacy_config)?;
    let migration = command("check-config")?;
    assert!(!migration.status.success());
    assert!(
        String::from_utf8_lossy(&migration.stderr).contains("configure runtime.operate_token_env")
    );
    fs::write(&config, original_config)?;
    let check = command("check-config")?;
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let startup = command("run")?;
    assert!(!startup.status.success());
    assert!(String::from_utf8_lossy(&startup.stderr).contains("approval journal is missing"));
    let journal = dir.join("replay.log");
    assert!(!journal.exists());
    let init = command("init-state")?;
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(!command("init-state")?.status.success());
    let tls = load_tls(
        Some(&dir.join("ca.pem")),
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
            Some(&dir.join("ca.pem")),
            &dir.join("client.pem"),
            &dir.join("client.key"),
            &wrong_identity
        )
        .is_err()
    );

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
        approval_public_keys_hex: vec![
            hex::encode(SigningKey::generate(&mut OsRng).verifying_key().to_bytes()),
            public_key,
        ],
        replay_journal: Some(journal),
        ..Policy::default()
    };
    let link = Link {
        url: url.parse().unwrap(),
        tls,
        identity: identity.clone(),
        capabilities: policy.capabilities(),
        allowed_profiles: policy.allowed_profiles(),
        renewal: None,
        pilot_version: env!("CARGO_PKG_VERSION"),
    };
    let guard = Guard::new(policy, identity.clone()).unwrap();
    let audit_path = dir.join("audit.jsonl");
    let runtime = ObservedRuntime::default();
    runtime.insert(IGNORED, true);
    let pilot = Pilot::new(
        identity.clone(),
        guard,
        runtime.clone(),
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
            allowed_ops,
            allowed_profiles,
            pilot_version,
            cert_renewal: false,
        } => {
            assert_eq!(reported, identity);
            assert_eq!(versions, [VERSION]);
            assert_eq!(pilot_version, env!("CARGO_PKG_VERSION"));
            assert!(capabilities.contains(&Op::SandboxesDelete));
            assert!(!capabilities.contains(&Op::ProfilesList));
            assert_eq!(allowed_ops.as_deref(), Some(capabilities.as_slice()));
            assert_eq!(allowed_profiles, Some(vec!["agent".into()]));
        }
        message => panic!("expected hello, got {message:?}"),
    }
    send(
        &mut socket,
        FromConsole::HelloAck {
            version: VERSION.into(),
            cert_renewal: false,
        },
    )
    .await;

    assert_eq!(
        expect_ok(call(&mut socket, "health", Op::Health, json!({}), None).await),
        json!({"status":"ok"})
    );
    expect_denial(
        &runtime,
        call(&mut socket, "denied", Op::ProfilesList, json!({}), None).await,
        ErrorCode::Forbidden,
    );
    expect_denial(
        &runtime,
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
    expect_denial(
        &runtime,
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
    assert_eq!(runtime.take_mutations(), [Op::SandboxesCreate]);
    let sandbox_id = created["id"].as_str().unwrap();
    let params = json!({"sandbox_id":sandbox_id});
    expect_denial(
        &runtime,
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
    expect_denial(
        &runtime,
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

    runtime.insert(OTHER, false);
    let approved_target = approval(&identity, &key, sandbox_id, unix_ms() + 30_000, 1);
    expect_denial(
        &runtime,
        call(
            &mut socket,
            "delete-wrong-params",
            Op::SandboxesDelete,
            json!({"sandbox_id":OTHER}),
            Some(&approved_target),
        )
        .await,
        ErrorCode::ApprovalInvalid,
    );

    let wrong_key = SigningKey::generate(&mut OsRng);
    let wrong_pilot = Identity {
        pilot_id: "pilot-2".into(),
        ..identity.clone()
    };
    for (index, (id, signer, binding)) in [
        ("delete-wrong-key", &wrong_key, &identity),
        ("delete-wrong-account", &key, &wrong_identity),
        ("delete-wrong-pilot", &key, &wrong_pilot),
    ]
    .into_iter()
    .enumerate()
    {
        let token = approval(
            binding,
            signer,
            sandbox_id,
            unix_ms() + 30_000,
            2 + index as u8,
        );
        expect_denial(
            &runtime,
            call(
                &mut socket,
                id,
                Op::SandboxesDelete,
                params.clone(),
                Some(&token),
            )
            .await,
            ErrorCode::ApprovalInvalid,
        );
    }

    let expired = approval(&identity, &key, sandbox_id, unix_ms() - 1, 5);
    expect_denial(
        &runtime,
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

    let valid = approval(&identity, &key, sandbox_id, unix_ms() + 30_000, 6);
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
    assert_eq!(runtime.take_mutations(), [Op::SandboxesDelete]);
    assert_eq!(
        runtime.get_sandbox(sandbox_id).await.unwrap().summary.id,
        sandbox_id
    );
    expect_denial(
        &runtime,
        call(
            &mut socket,
            "delete-replay",
            Op::SandboxesDelete,
            params,
            Some(&valid),
        )
        .await,
        ErrorCode::ApprovalReplayed,
    );

    stop.send(true).unwrap();
    timeout(Duration::from_secs(5), pilot_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let audit = fs::read_to_string(audit_path)?;
    assert!(!audit.contains(&valid.signature));
    assert!(!audit.contains(&valid.payload.nonce));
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

struct TestSession {
    socket: Socket,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<(), pilot_link::HandlerError>>,
    state: tempfile::TempDir,
    console: MockConsole,
    client_leaf: Vec<u8>,
}

#[cfg(unix)]
#[tokio::test]
async fn unlinking_the_live_journal_denies_a_valid_delete() {
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("used-approvals.log");
    let key = SigningKey::generate(&mut OsRng);
    let identity = Identity {
        account_id: "customer-1".into(),
        pilot_id: "pilot-1".into(),
    };
    let policy = Policy {
        allowed_ops: [Op::SandboxesDelete].into(),
        approval_public_keys_hex: vec![hex::encode(key.verifying_key().to_bytes())],
        replay_journal: Some(journal.clone()),
        ..Policy::default()
    };
    policy.init_state().unwrap();
    let runtime = ObservedRuntime::default();
    runtime.insert(OTHER, false);
    let mut session = TestSession::start(policy, runtime.clone()).await;
    fs::remove_file(&journal).unwrap();

    let token = approval(&identity, &key, OTHER, unix_ms() + 30_000, 1);
    expect_denial(
        &runtime,
        call(
            &mut session.socket,
            "journal-unlinked",
            Op::SandboxesDelete,
            json!({ "sandbox_id": OTHER }),
            Some(&token),
        )
        .await,
        ErrorCode::Internal,
    );
    assert!(runtime.get_sandbox(OTHER).await.is_ok());
    session.finish().await;
}

impl TestSession {
    async fn start(policy: Policy, runtime: ObservedRuntime) -> Self {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path();
        let identity = Identity {
            account_id: "customer-1".into(),
            pilot_id: "pilot-1".into(),
        };
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let client_leaf = issue_client(&issuer, &identity, dir);
        let console = MockConsole::new(&issuer).await;
        let link = Link {
            url: format!("wss://{}/pilot", console.listener.local_addr().unwrap())
                .parse()
                .unwrap(),
            tls: load_tls(
                Some(&dir.join("ca.pem")),
                &dir.join("client.pem"),
                &dir.join("client.key"),
                &identity,
            )
            .unwrap(),
            identity: identity.clone(),
            capabilities: policy.capabilities(),
            allowed_profiles: policy.allowed_profiles(),
            renewal: None,
            pilot_version: env!("CARGO_PKG_VERSION"),
        };
        let guard = Guard::new(policy, identity.clone()).unwrap();
        let audit = Audit::open(Some(&dir.join("audit.jsonl"))).unwrap();
        let pilot = Pilot::new(identity, guard, runtime, audit);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(async move { link.run(&pilot, shutdown).await });
        let mut socket = console.accept(&client_leaf).await;
        assert!(matches!(
            receive(&mut socket).await,
            FromPilot::Hello { .. }
        ));
        send(
            &mut socket,
            FromConsole::HelloAck {
                version: VERSION.into(),
                cert_renewal: false,
            },
        )
        .await;
        Self {
            socket,
            stop,
            task,
            state,
            console,
            client_leaf,
        }
    }

    async fn wait_for_disconnect(&mut self) {
        timeout(Duration::from_secs(5), async {
            while let Some(Ok(frame)) = self.socket.next().await {
                if frame.is_close() {
                    break;
                }
            }
        })
        .await
        .unwrap();
    }

    async fn wait_for_reconnect(&mut self) {
        self.socket = self.console.accept(&self.client_leaf).await;
        assert!(matches!(
            receive(&mut self.socket).await,
            FromPilot::Hello { .. }
        ));
    }

    async fn finish(self) -> Vec<Value> {
        let _ = self.stop.send(true);
        timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        fs::read_to_string(self.state.path().join("audit.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

fn create_policy() -> Policy {
    Policy {
        allowed_ops: [Op::SandboxesCreate].into(),
        allowed_profiles: ["agent".into()].into(),
        max_concurrent_sandboxes: 1,
        ..Policy::default()
    }
}

#[tokio::test]
async fn busy_and_policy_rate_rejections_are_aggregated() {
    let gate = Arc::new(Gate::default());
    let runtime = ObservedRuntime(Arc::new(ObservedState {
        capacity_gate: Some(gate.clone()),
        ..ObservedState::default()
    }));
    let policy = Policy {
        requests_per_minute: 1,
        ..create_policy()
    };
    let mut session = TestSession::start(policy, runtime.clone()).await;
    send(
        &mut session.socket,
        request(
            "create",
            Op::SandboxesCreate,
            json!({"profile_id":"agent"}),
            None,
        ),
    )
    .await;
    timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    for id in ["busy-1", "busy-2", "busy-3"] {
        let outcome = call(&mut session.socket, id, Op::Health, json!({}), None).await;
        expect_denial(&runtime, outcome, ErrorCode::Busy);
    }
    // Give the live session time to flush a summary before the create can finish.
    sleep(Duration::from_millis(1100)).await;
    gate.resume.notify_one();
    expect_ok(response(&mut session.socket, "create").await);
    assert_eq!(runtime.take_mutations(), [Op::SandboxesCreate]);
    for id in ["limited-1", "limited-2", "limited-3"] {
        let outcome = call(&mut session.socket, id, Op::Health, json!({}), None).await;
        expect_denial(&runtime, outcome, ErrorCode::RateLimited);
    }
    let audit = session.finish().await;
    let busy: u64 = audit
        .iter()
        .take_while(|record| record["event"] == "ingress_summary")
        .filter_map(|record| record["counts"]["busy"].as_u64())
        .sum();
    assert_eq!(busy, 3);
    assert_eq!(
        audit
            .iter()
            .filter(|record| record["event"] == "complete")
            .count(),
        1
    );
    let policy_rate: u64 = audit
        .iter()
        .filter_map(|record| record["counts"]["policy_rate"].as_u64())
        .sum();
    assert_eq!(policy_rate, 3);
}

#[tokio::test]
async fn message_flood_closes_deny_all_session_with_bounded_audit() {
    let runtime = ObservedRuntime::default();
    let mut session = TestSession::start(Policy::default(), runtime.clone()).await;
    for i in 0..96 {
        let message = request(
            &format!("flood-{i}"),
            Op::SandboxesCreate,
            json!({"profile_id":"agent"}),
            None,
        );
        let payload = serde_json::to_string(&message).unwrap();
        session
            .socket
            .feed(Message::Text(payload.into()))
            .await
            .unwrap();
    }
    session.socket.flush().await.unwrap();
    session.wait_for_disconnect().await;
    let audit = session.finish().await;
    let closed: Vec<_> = audit
        .iter()
        .filter(|record| record["event"] == "ingress_limit_closed")
        .collect();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0]["counts"]["message_rate"], 64);
    assert!(
        audit
            .iter()
            .filter(|record| record["request_id"].is_string())
            .count()
            <= 32
    );
    assert!(runtime.take_mutations().is_empty());
}

#[tokio::test]
async fn disconnect_and_shutdown_cancel_create_waiting_on_capacity() {
    for shutdown in [false, true] {
        let gate = Arc::new(Gate::default());
        let runtime = ObservedRuntime(Arc::new(ObservedState {
            capacity_gate: Some(gate.clone()),
            ..ObservedState::default()
        }));
        let mut session = TestSession::start(create_policy(), runtime.clone()).await;
        send(
            &mut session.socket,
            request(
                "create",
                Op::SandboxesCreate,
                json!({"profile_id":"agent"}),
                None,
            ),
        )
        .await;
        timeout(Duration::from_secs(5), gate.entered.notified())
            .await
            .unwrap();
        if shutdown {
            session.stop.send(true).unwrap();
        } else {
            session.socket.close(None).await.unwrap();
        }
        session.wait_for_disconnect().await;
        gate.resume.notify_one();

        if !shutdown {
            // Reconnect follows drain, so a shutdown signal cannot mask a disconnect bug.
            session.wait_for_reconnect().await;
        }
        let audit = session.finish().await;
        assert!(runtime.take_mutations().is_empty());
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0]["event"], "complete");
        assert_eq!(audit[0]["error"], "cancelled");
    }
}

#[tokio::test]
async fn disconnect_drains_and_audits_a_dispatched_create() {
    let gate = Arc::new(Gate::default());
    let runtime = ObservedRuntime(Arc::new(ObservedState {
        create_gate: Some(gate.clone()),
        ..ObservedState::default()
    }));
    let mut session = TestSession::start(create_policy(), runtime.clone()).await;
    send(
        &mut session.socket,
        request(
            "create",
            Op::SandboxesCreate,
            json!({"profile_id":"agent"}),
            None,
        ),
    )
    .await;
    timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    session.socket.close(None).await.unwrap();
    session.wait_for_disconnect().await;
    gate.resume.notify_one();
    session.wait_for_reconnect().await;
    let audit = session.finish().await;
    assert_eq!(runtime.take_mutations(), [Op::SandboxesCreate]);
    assert_eq!(runtime.list_sandboxes().await.unwrap().len(), 1);
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0]["event"], "dispatch");
    assert_eq!(audit[1]["event"], "complete");
    assert!(audit[1]["error"].is_null());
}

#[tokio::test]
async fn renews_a_pilot_certificate_and_reconnects_with_the_persisted_pair() {
    exercise_certificate_renewal(true, false).await;
}

#[tokio::test]
async fn rejected_renewal_keeps_the_previous_bundle_across_restarts() {
    exercise_certificate_renewal(false, false).await;
}

#[tokio::test]
async fn local_renewal_requests_a_csr_before_the_scheduled_date() {
    exercise_certificate_renewal(true, true).await;
}

async fn exercise_certificate_renewal(accept_candidate: bool, early: bool) {
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity {
        account_id: "customer-1".into(),
        pilot_id: "site-1".into(),
    };
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let server_issuer =
        CertifiedIssuer::self_signed(ca.clone(), KeyPair::generate().unwrap()).unwrap();
    let client_issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let console = MockConsole::with_client_ca(&server_issuer, &client_issuer).await;
    let now = time::OffsetDateTime::now_utc();
    let mut bootstrap = CertificateParams::default();
    bootstrap.not_before = now - time::Duration::days(if early { 2 } else { 25 });
    bootstrap.not_after = now + time::Duration::days(if early { 28 } else { 5 });
    bootstrap.subject_alt_names = vec![SanType::URI(identity.san_uri().try_into().unwrap())];
    bootstrap.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let bootstrap = bootstrap.signed_by(&key, &client_issuer).unwrap();

    let server_ca = dir.path().join("server-ca.pem");
    let client_ca = dir.path().join("client-ca.pem");
    let client_cert = dir.path().join("client.pem");
    let client_key = dir.path().join("client.key");
    let bundle = dir.path().join("renewed.pem");
    fs::write(&server_ca, server_issuer.pem()).unwrap();
    fs::write(&client_ca, client_issuer.pem()).unwrap();
    let old_bundle = bootstrap.pem() + &client_issuer.pem() + &key.serialize_pem();
    fs::write(&bundle, &old_bundle).unwrap();
    let (tls, renewal) = Renewal::load(
        Some(&server_ca),
        &client_cert,
        &client_key,
        &client_ca,
        &bundle,
        &identity,
    )
    .unwrap();
    let url = format!("wss://{}/pilot", console.listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let link = Link {
        url,
        tls,
        renewal: Some(renewal),
        identity: identity.clone(),
        capabilities: vec![Op::Health],
        allowed_profiles: Vec::new(),
        pilot_version: "test",
    };
    let pilot = Pilot::new(
        identity.clone(),
        Guard::new(
            Policy {
                allowed_ops: [Op::Health].into(),
                ..Policy::default()
            },
            identity.clone(),
        )
        .unwrap(),
        MockRuntime::default(),
        Audit::open(None).unwrap(),
    );
    let (stop, shutdown) = watch::channel(false);
    let (control, local) = pilot_link::LinkControl::channel();
    let run = tokio::spawn(async move {
        link.run_with_control(&pilot, shutdown, control)
            .await
            .unwrap()
    });

    let mut socket = console.accept(bootstrap.der().as_ref()).await;
    assert!(matches!(
        receive(&mut socket).await,
        FromPilot::Hello {
            cert_renewal: true,
            ..
        }
    ));
    send(
        &mut socket,
        FromConsole::HelloAck {
            version: VERSION.into(),
            cert_renewal: true,
        },
    )
    .await;
    let manual = if early {
        timeout(Duration::from_secs(5), async {
            while !local.status().connected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        Some(tokio::spawn(async move { local.renew().await }))
    } else {
        None
    };
    let FromPilot::CertRenewalRequest {
        request_id,
        csr_pem,
    } = receive(&mut socket).await
    else {
        panic!("renewal should be due at two-thirds of the certificate lifetime");
    };
    assert!(!csr_pem.contains("PRIVATE KEY"));
    let mut csr = CertificateSigningRequestParams::from_pem(&csr_pem).unwrap();
    assert_eq!(
        csr.params.subject_alt_names,
        vec![SanType::URI(identity.san_uri().try_into().unwrap())]
    );
    csr.params.not_before = now - time::Duration::minutes(1);
    csr.params.not_after = now + time::Duration::days(30);
    csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let renewed = csr.signed_by(&client_issuer).unwrap();
    assert_ne!(renewed.der(), bootstrap.der());
    for id in [Default::default(), request_id] {
        send(
            &mut socket,
            FromConsole::CertRenewalResponse {
                request_id: id,
                cert_chain_pem: Some(renewed.pem() + &client_issuer.pem()),
            },
        )
        .await;
    }

    let expected_leaf = if accept_candidate {
        renewed.der().as_ref()
    } else {
        // The gateway completes mTLS but rejects the newly issued certificate
        // when authorizing the Pilot for an upgrade.
        let stream = console.accept_mtls(renewed.der().as_ref()).await;
        let rejection = accept_hdr_async(stream, |_: &Request, _: Response| {
            Err(tokio_tungstenite::tungstenite::http::Response::builder()
                .status(403)
                .body(None)
                .unwrap())
        })
        .await;
        assert!(rejection.is_err());
        bootstrap.der().as_ref()
    };
    let mut reconnected = console.accept(expected_leaf).await;
    assert!(matches!(
        receive(&mut reconnected).await,
        FromPilot::Hello {
            cert_renewal: true,
            ..
        }
    ));
    assert_eq!(fs::read_to_string(&bundle).unwrap(), old_bundle);
    send(
        &mut reconnected,
        FromConsole::HelloAck {
            version: VERSION.into(),
            cert_renewal: true,
        },
    )
    .await;
    assert_eq!(
        expect_ok(
            call(
                &mut reconnected,
                "post-renewal",
                Op::Health,
                json!({}),
                None
            )
            .await
        ),
        json!({"status": "ok"})
    );
    if let Some(manual) = manual {
        manual.await.unwrap().unwrap();
    }
    let persisted = fs::read_to_string(&bundle).unwrap();
    if accept_candidate {
        let leaf_pem = renewed.pem();
        assert!(
            persisted
                .lines()
                .take(leaf_pem.lines().count())
                .eq(leaf_pem.lines())
        );
        assert!(persisted.contains("BEGIN PRIVATE KEY"));
    } else {
        assert_eq!(persisted, old_bundle);
    }
    #[cfg(unix)]
    if accept_candidate {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&bundle).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let (reloaded_tls, _) = Renewal::load(
        Some(&server_ca),
        &client_cert,
        &client_key,
        &client_ca,
        &bundle,
        &identity,
    )
    .unwrap();
    stop.send(true).unwrap();
    run.await.unwrap();

    let restart = Link {
        url: format!("wss://{}/pilot", console.listener.local_addr().unwrap())
            .parse()
            .unwrap(),
        tls: reloaded_tls,
        renewal: None,
        identity: identity.clone(),
        capabilities: vec![Op::Health],
        allowed_profiles: Vec::new(),
        pilot_version: "test",
    };
    let pilot = Pilot::new(
        identity.clone(),
        Guard::new(Policy::default(), identity).unwrap(),
        MockRuntime::default(),
        Audit::open(None).unwrap(),
    );
    let (stop, shutdown) = watch::channel(false);
    let run = tokio::spawn(async move { restart.run(&pilot, shutdown).await.unwrap() });
    let mut socket = console.accept(expected_leaf).await;
    assert!(matches!(
        receive(&mut socket).await,
        FromPilot::Hello { .. }
    ));
    stop.send(true).unwrap();
    run.await.unwrap();
}

#[tokio::test]
async fn guest_access_is_guarded_and_runtime_capacity_is_distinct() {
    let runtime = ObservedRuntime(Arc::new(ObservedState {
        capacity_denied: true,
        ..ObservedState::default()
    }));
    let visible = "00000000-0000-0000-0000-000000000011";
    let ignored = "00000000-0000-0000-0000-000000000022";
    runtime.insert(visible, false);
    runtime.insert(ignored, true);
    let mut harness = TestSession::start(
        Policy {
            allowed_ops: [
                Op::SandboxesCreate,
                Op::SandboxesExec,
                Op::SandboxesFilesRead,
                Op::SandboxesFilesWrite,
            ]
            .into(),
            max_concurrent_sandboxes: 3,
            ..create_policy()
        },
        runtime.clone(),
    )
    .await;

    expect_denial(
        &runtime,
        call(
            &mut harness.socket,
            "fleet-full",
            Op::SandboxesCreate,
            json!({"profile_id":"agent"}),
            None,
        )
        .await,
        ErrorCode::RuntimeCapacityExceeded,
    );
    expect_denial(
        &runtime,
        call(
            &mut harness.socket,
            "ignored-command",
            Op::SandboxesExec,
            json!({"sandbox_id": ignored, "argv":["check"]}),
            None,
        )
        .await,
        ErrorCode::NotFound,
    );
    expect_denial(
        &runtime,
        call(
            &mut harness.socket,
            "ignored-read",
            Op::SandboxesFilesRead,
            json!({"sandbox_id": ignored, "path":"/log"}),
            None,
        )
        .await,
        ErrorCode::NotFound,
    );
    expect_denial(
        &runtime,
        call(
            &mut harness.socket,
            "invalid-path",
            Op::SandboxesFilesWrite,
            json!({"sandbox_id": visible, "path":"/log/../etc/passwd", "data_base64":"AP8R"}),
            None,
        )
        .await,
        ErrorCode::InvalidParams,
    );
    let result = expect_ok(
        call(
            &mut harness.socket,
            "read",
            Op::SandboxesFilesRead,
            json!({"sandbox_id": visible, "path":"/log"}),
            None,
        )
        .await,
    );
    assert_eq!(result, json!({"data_base64":"AP8R"}));
    let result = expect_ok(
        call(
            &mut harness.socket,
            "command",
            Op::SandboxesExec,
            json!({"sandbox_id": visible, "argv":["check","ready"],"timeout_ms":1000}),
            None,
        )
        .await,
    );
    assert_eq!(result["stdout"], "check ready");
    expect_ok(
        call(
            &mut harness.socket,
            "write",
            Op::SandboxesFilesWrite,
            json!({"sandbox_id": visible, "path":"/log", "data_base64":"AP8R"}),
            None,
        )
        .await,
    );
    assert_eq!(
        runtime.take_mutations(),
        [Op::SandboxesExec, Op::SandboxesFilesWrite]
    );
    let audit = harness.finish().await;
    assert!(audit.iter().any(
        |row| row["request_id"] == "fleet-full" && row["error"] == "runtime_capacity_exceeded"
    ));
}

const APPROVAL_RP_ID: &str = "console.example.test";
const APPROVAL_ORIGIN: &str = "https://console.example.test";

enum SoftwarePasskey {
    Es256(EcdsaKeyPair),
    Ed25519(SigningKey),
}

impl SoftwarePasskey {
    fn config(&self) -> ApprovalKeyConfig {
        use ciborium::Value as Cbor;
        let number = |value: i64| Cbor::Integer(value.into());
        let required_fields = match self {
            Self::Es256(key) => {
                let public = key.public_key().as_ref();
                vec![
                    (1, number(2)),
                    (3, number(-7)),
                    (-1, number(1)),
                    (-2, Cbor::Bytes(public[1..33].to_vec())),
                    (-3, Cbor::Bytes(public[33..].to_vec())),
                ]
            }
            Self::Ed25519(key) => vec![
                (1, number(1)),
                (3, number(-8)),
                (-1, number(6)),
                (-2, Cbor::Bytes(key.verifying_key().to_bytes().to_vec())),
            ],
        };
        let fields = required_fields
            .into_iter()
            .map(|(label, value)| (number(label), value))
            .collect();
        let mut cose = Vec::new();
        ciborium::ser::into_writer(&Cbor::Map(fields), &mut cose).unwrap();
        ApprovalKeyConfig::WebAuthn {
            credential_id: self.credential_id(),
            public_key_cose: URL_SAFE_NO_PAD.encode(cose),
            rp_id: APPROVAL_RP_ID.into(),
            origins: vec![APPROVAL_ORIGIN.into()],
        }
    }

    fn credential_id(&self) -> String {
        match self {
            Self::Es256(_) => URL_SAFE_NO_PAD.encode([2; 32]),
            Self::Ed25519(_) => URL_SAFE_NO_PAD.encode([1; 32]),
        }
    }

    fn assertion(
        &self,
        payload: ApprovalPayload,
        challenge: &[u8],
        origin: &str,
        rp_id: &str,
        flags: u8,
    ) -> WebAuthnApproval {
        let client_json = serde_json::to_vec(&json!({
            "type":"webauthn.get",
            "challenge":URL_SAFE_NO_PAD.encode(challenge),
            "origin":origin,
            "crossOrigin":false
        }))
        .unwrap();
        let mut auth_data = Sha256::digest(rp_id).to_vec();
        auth_data.push(flags);
        auth_data.extend_from_slice(&0_u32.to_be_bytes());
        let mut message = auth_data.clone();
        message.extend_from_slice(&Sha256::digest(&client_json));
        let signature = match self {
            Self::Es256(key) => key
                .sign(&SystemRandom::new(), &message)
                .unwrap()
                .as_ref()
                .to_vec(),
            Self::Ed25519(key) => key.sign(&message).to_bytes().to_vec(),
        };
        WebAuthnApproval {
            payload,
            credential_id: self.credential_id(),
            authenticator_data: URL_SAFE_NO_PAD.encode(auth_data),
            client_data_json: URL_SAFE_NO_PAD.encode(client_json),
            signature: URL_SAFE_NO_PAD.encode(signature),
        }
    }
}

async fn passkey_call(
    socket: &mut Socket,
    id: &str,
    op: Op,
    params: &Value,
    approval: &WebAuthnApproval,
) -> Outcome {
    send(socket, FromConsole::Request {
        request: to_raw_value(&json!({
            "id": id, "op": op, "params": params, "approval": approval, "deadline_ms": unix_ms() + 15_000
        })).unwrap(),
    }).await;
    response(socket, id).await
}

#[tokio::test]
async fn passkey_approvals_enforce_uv_origin_and_exact_payload_before_runtime_dispatch() {
    const UP: u8 = 1;
    const UV: u8 = 4;
    let rng = SystemRandom::new();
    let private = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let es256 = SoftwarePasskey::Es256(
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, private.as_ref(), &rng).unwrap(),
    );
    let ed25519 = SoftwarePasskey::Ed25519(SigningKey::generate(&mut OsRng));
    let dir = tempfile::tempdir().unwrap();
    let policy = Policy {
        allowed_ops: [Op::SandboxesDelete, Op::SandboxesPause].into(),
        approval_keys: vec![es256.config(), ed25519.config()],
        replay_journal: Some(dir.path().join("used-approvals.log")),
        ..Policy::default()
    };
    policy.init_state().unwrap();

    let runtime = ObservedRuntime::default();
    let sandbox_id = "00000000-0000-0000-0000-000000000011";
    runtime.insert(sandbox_id, false);
    let mut session = TestSession::start(policy, runtime.clone()).await;
    let params = json!({ "sandbox_id": sandbox_id });
    let payload = ApprovalPayload {
        op: Op::SandboxesDelete.as_str().into(),
        account_id: "customer-1".into(),
        pilot_id: "pilot-1".into(),
        params_sha256: Params::parse(Op::SandboxesDelete, &to_raw_value(&params).unwrap())
            .unwrap()
            .sha256(),
        expires_at_ms: unix_ms() + 60_000,
        nonce: hex::encode([1; 16]),
    };
    let challenge = Sha256::digest(payload.signing_bytes());
    let other_params =
        to_raw_value(&json!({"sandbox_id": "00000000-0000-0000-0000-000000000012"})).unwrap();
    let other_payload = ApprovalPayload {
        params_sha256: Params::parse(Op::SandboxesDelete, &other_params)
            .unwrap()
            .sha256(),
        ..payload.clone()
    };
    let other_challenge = Sha256::digest(other_payload.signing_bytes());

    for (id, digest, origin, rp_id, flags) in [
        ("no-uv", &challenge, APPROVAL_ORIGIN, APPROVAL_RP_ID, UP),
        ("no-up", &challenge, APPROVAL_ORIGIN, APPROVAL_RP_ID, UV),
        (
            "wrong-origin",
            &challenge,
            "https://other.example.test",
            APPROVAL_RP_ID,
            UP | UV,
        ),
        (
            "wrong-challenge",
            &other_challenge,
            APPROVAL_ORIGIN,
            APPROVAL_RP_ID,
            UP | UV,
        ),
        (
            "wrong-rp-id",
            &challenge,
            APPROVAL_ORIGIN,
            "other.example.test",
            UP | UV,
        ),
    ] {
        let signed = es256.assertion(payload.clone(), digest, origin, rp_id, flags);
        let outcome = passkey_call(
            &mut session.socket,
            id,
            Op::SandboxesDelete,
            &params,
            &signed,
        )
        .await;
        expect_denial(&runtime, outcome, ErrorCode::ApprovalInvalid);
    }

    let pause_payload = ApprovalPayload {
        op: Op::SandboxesPause.as_str().into(),
        nonce: hex::encode([2; 16]),
        ..payload.clone()
    };
    let pause_challenge = Sha256::digest(pause_payload.signing_bytes());
    let pause = es256.assertion(
        pause_payload,
        &pause_challenge,
        APPROVAL_ORIGIN,
        APPROVAL_RP_ID,
        UP | UV,
    );
    expect_ok(
        passkey_call(
            &mut session.socket,
            "pause",
            Op::SandboxesPause,
            &params,
            &pause,
        )
        .await,
    );
    assert_eq!(runtime.take_mutations(), [Op::SandboxesPause]);
    let replayed_pause = passkey_call(
        &mut session.socket,
        "pause-replay",
        Op::SandboxesPause,
        &params,
        &pause,
    )
    .await;
    expect_denial(&runtime, replayed_pause, ErrorCode::ApprovalReplayed);

    let delete = ed25519.assertion(
        payload,
        &challenge,
        APPROVAL_ORIGIN,
        APPROVAL_RP_ID,
        UP | UV,
    );
    expect_ok(
        passkey_call(
            &mut session.socket,
            "delete",
            Op::SandboxesDelete,
            &params,
            &delete,
        )
        .await,
    );
    assert_eq!(runtime.take_mutations(), [Op::SandboxesDelete]);
    let replayed_delete = passkey_call(
        &mut session.socket,
        "delete-replay",
        Op::SandboxesDelete,
        &params,
        &delete,
    )
    .await;
    expect_denial(&runtime, replayed_delete, ErrorCode::ApprovalReplayed);
    let audit = session.finish().await;
    assert!(
        audit
            .iter()
            .any(|row| row["request_id"] == "wrong-challenge" && row["approval"] == "invalid")
    );
    assert!(
        audit
            .iter()
            .any(|row| row["request_id"] == "delete" && row["approval"] == "consumed")
    );
}

#[tokio::test]
async fn live_passkey_changes_enable_then_disable_human_approved_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("approval-keys.json");
    let identity = Identity {
        account_id: "customer-1".into(),
        pilot_id: "pilot-1".into(),
    };
    let policy = Policy {
        allowed_ops: [Op::SandboxesDelete].into(),
        replay_journal: Some(dir.path().join("used-approvals.log")),
        approval_key_state: Some(state.clone()),
        approval_rp_id: Some(APPROVAL_RP_ID.into()),
        approval_origins: vec![APPROVAL_ORIGIN.into()],
        ..Policy::default()
    };
    policy.init_state().unwrap();
    let runtime = ObservedRuntime::default();
    let mut session = TestSession::start(policy, runtime.clone()).await;
    let passkey = SoftwarePasskey::Ed25519(SigningKey::generate(&mut OsRng));
    let approval = |sandbox_id: &str, nonce: u8| {
        let params = json!({ "sandbox_id": sandbox_id });
        let payload = ApprovalPayload {
            op: Op::SandboxesDelete.as_str().into(),
            account_id: identity.account_id.clone(),
            pilot_id: identity.pilot_id.clone(),
            params_sha256: Params::parse(Op::SandboxesDelete, &to_raw_value(&params).unwrap())
                .unwrap()
                .sha256(),
            expires_at_ms: unix_ms() + 60_000,
            nonce: hex::encode([nonce; 16]),
        };
        let challenge = Sha256::digest(payload.signing_bytes());
        let signed = passkey.assertion(payload, &challenge, APPROVAL_ORIGIN, APPROVAL_RP_ID, 5);
        (params, signed)
    };
    let first = "00000000-0000-0000-0000-000000000011";
    runtime.insert(first, false);
    let (params, signed) = approval(first, 1);
    let rejected = passkey_call(
        &mut session.socket,
        "no-key",
        Op::SandboxesDelete,
        &params,
        &signed,
    )
    .await;
    assert!(matches!(
        rejected,
        Outcome::Error {
            code: ErrorCode::ApprovalInvalid
        }
    ));
    assert!(runtime.take_mutations().is_empty());

    let ApprovalKeyConfig::WebAuthn {
        public_key_cose, ..
    } = passkey.config()
    else {
        unreachable!()
    };
    let snapshot = json!({
        "identity": identity,
        "challenge": null,
        "keys": [{
            "credential_id": passkey.credential_id(),
            "public_key_cose": public_key_cose,
            "rp_id": APPROVAL_RP_ID,
            "attestation_policy": "hardware"
        }],
    });
    let mut install = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    serde_json::to_writer(&mut install, &snapshot).unwrap();
    install.persist(&state).unwrap();
    expect_ok(
        passkey_call(
            &mut session.socket,
            "with-key",
            Op::SandboxesDelete,
            &params,
            &signed,
        )
        .await,
    );
    assert_eq!(runtime.take_mutations(), [Op::SandboxesDelete]);

    let config = dir.path().join("config.toml");
    let audit_file = toml::Value::String(
        session
            .state
            .path()
            .join("audit.jsonl")
            .to_string_lossy()
            .into_owned(),
    );
    fs::write(
        &config,
        format!(
            r#"
[identity]
account_id = "customer-1"
pilot_id = "pilot-1"
[console]
url = "wss://console.example.test/pilot"
ca_cert = "ca.pem"
client_cert = "client.pem"
client_key = "client.key"
[runtime]
url = "http://127.0.0.1:8080"
operate_token_env = "PILOT_OPERATE_TOKEN"
admin_token_env = "PILOT_ADMIN_TOKEN"
[policy]
allowed_ops = ["runtime.sandboxes.delete"]
replay_journal = "used-approvals.log"
approval_key_state = "approval-keys.json"
approval_rp_id = "{APPROVAL_RP_ID}"
approval_origins = ["{APPROVAL_ORIGIN}"]
[audit]
file = {audit_file}
"#
        ),
    )
    .unwrap();
    let removed = std::process::Command::new(env!("CARGO_BIN_EXE_pilot"))
        .args([
            "approval-key",
            "remove",
            "--credential-id",
            &passkey.credential_id(),
            "--config",
        ])
        .arg(config)
        .output()
        .unwrap();
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stderr)
    );

    let second = "00000000-0000-0000-0000-000000000012";
    runtime.insert(second, false);
    let (params, signed) = approval(second, 2);
    let rejected = passkey_call(
        &mut session.socket,
        "removed-key",
        Op::SandboxesDelete,
        &params,
        &signed,
    )
    .await;
    assert!(matches!(
        rejected,
        Outcome::Error {
            code: ErrorCode::ApprovalInvalid
        }
    ));
    assert!(runtime.take_mutations().is_empty());
    let audit = session.finish().await;
    assert!(
        audit
            .iter()
            .any(|record| record["event"] == "approval_key_remove")
    );
}
