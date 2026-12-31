use super::*;
use crate::{Pilot, admin};
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use pilot_audit::{Audit, IngressCounts};
use pilot_guard::{Guard, Policy};
use pilot_link::{
    Cancellation, Handler, HandlerError, HostAuthorityChallenge, HostedHello, Link, LinkControl,
    OPERATIONS_CAPABILITY, Received, SIGNED_RELEASES_CAPABILITY,
};
use pilot_proto::Response as PilotResponse;
use runtime_client::HttpRuntime;
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::PrivateKeyDer};
use std::{sync::Arc, time::Duration};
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

struct HostedHandler(Arc<Fixture>);

impl HostedHandler {
    const CAPABILITIES: &[&str] = &[
        "hosted.authority_proof.v1",
        "hosted.inventory.v1",
        "hosted.health.v1",
        OPERATIONS_CAPABILITY,
        SIGNED_RELEASES_CAPABILITY,
    ];
}

#[async_trait]
impl Handler for HostedHandler {
    async fn handle(&self, _: Received, _: &Cancellation) -> Result<PilotResponse, HandlerError> {
        unreachable!()
    }

    fn busy(&self, _: Received) -> PilotResponse {
        unreachable!()
    }

    fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
        Ok(())
    }

    fn hosted_hello(&self) -> Option<HostedHello<'_>> {
        Some(HostedHello {
            host_id: "host",
            runtime_revision: "fixture",
            revocation_sequence: 0,
            placement_boot_id: None,
            capabilities: Self::CAPABILITIES.to_vec(),
        })
    }

    fn begin_hosted_session(&self, _: u64) -> bool {
        true
    }

    fn hosted_authority_proof(&self, _: &HostAuthorityChallenge, _: u64, _: &str) -> Option<Value> {
        Some(json!({"type": "host.authority.proof"}))
    }

    fn hosted_revocations_verified(&self, _: u64, nonce: &str, through: u64, proof: &str) -> bool {
        through == 0 && nonce == proof
    }

    fn host_operation(&self, text: &str, epoch: u64) -> Result<&'static str, &'static str> {
        let frame: Value = serde_json::from_str(text).unwrap();
        assert_eq!(frame["session_epoch"], epoch);
        self.0.submit(frame, NOW)
    }

    async fn hosted_report(
        &self,
        _: u64,
        _: u64,
        _: Option<pilot_link::HealthReport>,
        _: bool,
        _: bool,
    ) -> Result<Value, HandlerError> {
        Ok(json!({"type": "host.inventory.report"}))
    }
}

type Console = WebSocketStream<TlsStream<TcpStream>>;

async fn receive(console: &mut Console, kind: &str) -> Value {
    timeout(Duration::from_secs(5), async {
        loop {
            let text = console.next().await.unwrap().unwrap().into_text().unwrap();
            let value: Value = serde_json::from_str(&text).unwrap();
            if value["type"] == kind {
                return value;
            }
            if value["type"] == "heartbeat" {
                send(
                    console,
                    json!({"type": "heartbeat_ack", "seq": value["seq"]}),
                )
                .await;
            }
        }
    })
    .await
    .unwrap()
}

async fn send(console: &mut Console, value: Value) {
    console
        .send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

async fn connect(
    listener: &TcpListener,
    tls: &TlsAcceptor,
    epoch: u64,
    v2: bool,
) -> (Console, Value) {
    let (tcp, _) = timeout(Duration::from_secs(10), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let stream = tls.accept(tcp).await.unwrap();
    let mut console = accept_hdr_async(stream, |_: &Request, mut response: Response| {
        response.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            "paperplanes.pilot.v1".parse().unwrap(),
        );
        Ok(response)
    })
    .await
    .unwrap();
    let hello = receive(&mut console, "hello").await;
    let capabilities = if v2 {
        HostedHandler::CAPABILITIES
    } else {
        &HostedHandler::CAPABILITIES[..3]
    };
    send(
        &mut console,
        json!({"type": "hello_ack", "version": "v1", "session_epoch": epoch,
        "capabilities": capabilities, "create_credit": 1, "usage_event_credit": 32}),
    )
    .await;
    receive(&mut console, "host.inventory.report").await;
    (console, hello)
}

async fn acknowledge(console: &mut Console, hello: &Value, epoch: u64) {
    send(
        console,
        json!({"type": "host.authority.challenge", "request_id": "watermark",
        "path": "/authorize/watermark", "body": "fixture"}),
    )
    .await;
    receive(console, "host.authority.proof").await;
    send(
        console,
        json!({"type": "host.reconcile.ack", "host_id": "host", "session_epoch": epoch,
        "inventory_sequence": 1, "revocation_sequence": 0,
        "revocation_watermark": hello["reconciliation_nonce"]}),
    )
    .await;
}

async fn host_executor(fixture: &Fixture, command: &str) -> String {
    let installer = std::env::var_os("PAPERPLANES_HOST_OPS_INSTALL")
        .expect("set PAPERPLANES_HOST_OPS_INSTALL to the Paperplanes install directory");
    let path = fixture.path().to_owned();
    let command = command.to_owned();
    tokio::task::spawn_blocking(move || {
        let output = std::process::Command::new("python3")
            .arg("-B")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/support/host_ops_executor.py"
            ))
            .arg(installer)
            .arg(path)
            .arg(std::process::id().to_string())
            .arg(command)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    })
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "run the subprocess fixture separately from concurrent journal-lock tests"]
async fn signed_inbox_and_reconciled_admin_socket_drive_real_executor() {
    let fixture = Arc::new(Fixture::new());
    let identity = Identity {
        account_id: "account".into(),
        pilot_id: "pilot".into(),
    };
    let runtime = HttpRuntime::new(
        "http://127.0.0.1:8080".parse().unwrap(),
        "operate".into(),
        "admin".into(),
    )
    .unwrap();
    let pilot = Arc::new(Pilot::new(
        identity.clone(),
        Guard::new(Policy::default(), identity.clone()).unwrap(),
        runtime,
        Audit::open(None).unwrap(),
    ));
    let (control, local) = LinkControl::channel();
    let admin = admin::Server::bind(&fixture.path().join("admin.sock")).unwrap();
    let admin_task = tokio::spawn(admin.serve(local.clone(), pilot, identity.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = certified.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let tls = TlsAcceptor::from(Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap(),
            )
            .unwrap(),
    ));
    let link = Link {
        url: format!("wss://localhost:{}", listener.local_addr().unwrap().port())
            .parse()
            .unwrap(),
        tls: Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ),
        renewal: None,
        identity,
        capabilities: Vec::new(),
        allowed_profiles: Vec::new(),
        pilot_version: "test",
    };
    let (_shutdown, receiver) = watch::channel(false);
    let handler = HostedHandler(fixture.clone());
    let link_task =
        tokio::spawn(async move { link.run_with_control(&handler, receiver, control).await });
    let mut manifest = fixture.manifest();
    manifest["releases"]
        .as_object_mut()
        .unwrap()
        .remove("runtime");
    let vectors = release_statement_vectors().expect("missing shared release statement fixture");
    manifest["releases"]["pilot"] = vectors["release"].clone();
    let mut frame = fixture.frame(&manifest);
    frame["command"]["release_statements"] =
        vectors["message"]["command"]["release_statements"].clone();

    let (mut console, _) = connect(&listener, &tls, 1, false).await;
    send(&mut console, frame.clone()).await;
    assert_eq!(
        receive(&mut console, "host.operation.response.v2").await["code"],
        "host_operations_not_negotiated"
    );
    drop(console);

    let (mut console, hello) = connect(&listener, &tls, 2, true).await;
    frame["session_epoch"] = json!(2);
    send(&mut console, frame.clone()).await;
    assert_eq!(
        receive(&mut console, "host.operation.response.v2").await["code"],
        "host_not_reconciled"
    );
    assert_eq!(host_executor(&fixture, "probe").await, "false");
    acknowledge(&mut console, &hello, 2).await;
    send(&mut console, frame).await;
    assert_eq!(
        receive(&mut console, "host.operation.response.v2").await["disposition"],
        "queued"
    );

    assert_eq!(host_executor(&fixture, "early").await, "queued");
    drop(console);
    let (mut console, hello) = connect(&listener, &tls, 3, true).await;
    assert!(!local.status().hosted_reconciled);
    assert_eq!(host_executor(&fixture, "probe").await, "false");
    acknowledge(&mut console, &hello, 3).await;
    timeout(Duration::from_secs(3), async {
        while !local.status().hosted_reconciled {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let (phase, (mut console, hello)) = tokio::join!(host_executor(&fixture, "apply"), async {
        timeout(Duration::from_secs(5), async {
            while !fixture.path().join("restart-requested").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(console);
        let (console, hello) = connect(&listener, &tls, 4, true).await;
        assert!(!local.status().hosted_reconciled);
        fs::write(fixture.path().join("restart-complete"), []).unwrap();
        (console, hello)
    });
    assert_eq!(phase, "verifying");
    let (status, draining) = fixture
        .operations(&fixture.trust())
        .status("account", "host")
        .unwrap();
    assert_eq!(status["result"]["admission"], "waiting_for_pilot");
    assert!(!draining);
    acknowledge(&mut console, &hello, 4).await;
    timeout(Duration::from_secs(3), async {
        while !local.status().hosted_reconciled {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(host_executor(&fixture, "resume").await, "succeeded");
    let (status, draining) = fixture
        .operations(&fixture.trust())
        .status("account", "host")
        .unwrap();
    assert_eq!(status["phase"], "succeeded");
    assert_eq!(status["result"]["reason"], "verified");
    assert!(!draining);
    link_task.abort();
    admin_task.abort();
}

#[tokio::test]
#[ignore = "run the subprocess fixture separately from concurrent journal-lock tests"]
async fn authentic_owner_approval_still_enforces_local_release_policy() {
    for (tag, digest, action, reason) in [
        (
            "v1.2.3",
            "b",
            "unpinned",
            "The pilot release is missing an approved local pin",
        ),
        (
            "v1.2.4",
            "a",
            "unpinned",
            "The pilot release is missing an approved local pin",
        ),
        (
            "v0.9.9",
            "c",
            "downgrade",
            "Downgrade refused for pilot: 1.0.0 to v0.9.9",
        ),
    ] {
        let fixture = Fixture::new();
        let mut manifest = fixture.manifest();
        manifest["releases"]
            .as_object_mut()
            .unwrap()
            .remove("runtime");
        manifest["releases"]["pilot"] = json!({"tag": tag, "sha256": digest.repeat(64)});
        assert_eq!(fixture.submit(fixture.frame(&manifest), NOW), Ok("queued"));
        assert_eq!(host_executor(&fixture, action).await, "failed");
        let (status, _) = fixture
            .operations(&fixture.trust())
            .status("account", "host")
            .unwrap();
        assert_eq!(status["result"]["reason"], reason);
    }
}
