use super::relay_tests::{
    FEATURES, PLACE, RELEASE_BOOT, Relay, SUPERSEDE, execute, fixture_entry, fresh_claims,
    open_hosted, ready_placement, reconcile, release_features, test_legacy,
};
use super::*;
use std::{io::Write, os::unix::process::ExitStatusExt, process::Stdio, sync::OnceLock};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::oneshot,
};

const CHILD_CONFIG: &str = "PILOT_PLACEMENT_CRASH_TEST_CONFIG";
const CHECKPOINT: &str = "Reached placement crash test boundary";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Boundary {
    BeforeJournal,
    AfterJournal,
    BeforeAcknowledgement,
}

static STOP_AT: OnceLock<Boundary> = OnceLock::new();

pub(super) fn checkpoint(boundary: Boundary) {
    if STOP_AT.get() == Some(&boundary) {
        println!("{CHECKPOINT}");
        std::io::stdout().flush().unwrap();
        loop {
            std::thread::park();
        }
    }
}

#[derive(Deserialize, Serialize)]
struct ChildConfig {
    enrollment: PathBuf,
    identity: Identity,
    wire: Value,
    boundary: Option<Boundary>,
}

#[tokio::test]
#[ignore = "invoked in a separate process by the placement SIGKILL tests"]
async fn crash_child() {
    let config = std::env::var_os(CHILD_CONFIG).unwrap();
    let config: ChildConfig = serde_json::from_slice(&std::fs::read(config).unwrap()).unwrap();
    if let Some(boundary) = config.boundary {
        STOP_AT.set(boundary).unwrap();
    }
    let legacy = test_legacy();
    let hosted = open_hosted(&config.enrollment, &config.identity, &legacy);
    reconcile(&hosted, 1).await;
    panic!(
        "child returned before SIGKILL: {:?}",
        execute(&hosted, &legacy, &config.wire).await
    );
}

fn spawn_pilot(fixture: &Relay, wire: &Value, boundary: Option<Boundary>) -> Child {
    let dir = fixture.dir.path();
    let config = ChildConfig {
        enrollment: dir.join("enrollment.json"),
        identity: fixture.identity.clone(),
        wire: wire.clone(),
        boundary,
    };
    let path = dir.join("crash-test-config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "hosted::placement::crash_tests::crash_child",
            "--nocapture",
        ])
        .env(CHILD_CONFIG, path)
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

async fn await_checkpoint(child: &mut Child) {
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    tokio::time::timeout(RPC_TIMEOUT, async {
        while let Some(line) = stdout.next_line().await.unwrap() {
            if line == CHECKPOINT {
                return;
            }
        }
        panic!("Pilot child exited before the journal checkpoint");
    })
    .await
    .expect("Pilot reached the journal checkpoint");
}

async fn kill_pilot(mut child: Child) {
    child.start_kill().unwrap();
    let status = tokio::time::timeout(RPC_TIMEOUT, child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

async fn receive(
    listener: &TcpListener,
    method: &str,
    path: &str,
) -> (BufReader<TcpStream>, Value) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut socket = BufReader::new(socket);
    let mut line = String::new();
    socket.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim_end(), format!("{method} {path} HTTP/1.1"));
    let mut length = 0;
    let mut authorized = false;
    loop {
        line.clear();
        assert!(socket.read_line(&mut line).await.unwrap() > 0);
        let header = line.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some(value) = header.strip_prefix("content-length: ") {
            length = value.parse().unwrap();
        }
        authorized |= header == "authorization: Bearer test-lifecycle";
    }
    assert!(authorized);
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await.unwrap();
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (socket, body)
}

async fn reply(mut socket: BufReader<TcpStream>, value: &Value) {
    let body = value.to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    socket
        .get_mut()
        .write_all(response.as_bytes())
        .await
        .unwrap();
}

async fn probe(listener: &TcpListener) {
    let (socket, _) = receive(listener, "GET", FEATURES).await;
    reply(socket, &release_features(RELEASE_BOOT)).await;
}

async fn accept_order(
    listener: &TcpListener,
    path: &str,
    expected: &Value,
) -> BufReader<TcpStream> {
    let (socket, request) = receive(listener, "POST", path).await;
    assert_eq!(&request["signed_order"], expected);
    assert!(request["budget"]["remaining_ms"].as_u64().unwrap() > 0);
    socket
}

#[tokio::test]
async fn sigkill_at_each_journal_boundary_keeps_reconciliation_and_replay_safe() {
    for boundary in [
        Boundary::BeforeJournal,
        Boundary::AfterJournal,
        Boundary::BeforeAcknowledgement,
    ] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let fixture = Relay::new(&listener).await;
        let mut claims = fresh_claims("SupersedeClaims", RELEASE_BOOT);
        claims["target"]["host_id"] = json!("dest");
        claims["order"]["successor"]["host_id"] = json!("next");
        let mut wire = fixture.wire(Operation::Supersede, "current", &claims);
        let order = wire["params"]["signed_order"].clone();
        let mut receipt = fixture_entry("placement", "SupersedeResponse")["result"].clone();
        receipt["target"] = claims["target"].clone();
        let saved_receipt = receipt.clone();
        let fake = tokio::spawn(async move {
            let mut stored = BTreeSet::new();
            probe(&listener).await;
            if boundary == Boundary::BeforeAcknowledgement {
                let socket = accept_order(&listener, SUPERSEDE, &order).await;
                stored.insert(order.as_str().unwrap());
                reply(socket, &saved_receipt).await;
            }
            probe(&listener).await;
            let socket = accept_order(&listener, SUPERSEDE, &order).await;
            stored.insert(order.as_str().unwrap());
            reply(socket, &saved_receipt).await;
            stored.len()
        });
        let mut child = spawn_pilot(&fixture, &wire, Some(boundary));
        await_checkpoint(&mut child).await;
        kill_pilot(child).await;

        let hosted = fixture.open();
        assert_eq!(
            hosted.placement_ready(),
            boundary == Boundary::BeforeJournal
        );
        reconcile(&hosted, 2).await;
        wire["session_epoch"] = json!(2);
        assert_eq!(execute(&hosted, &fixture.legacy, &wire).await, Ok(receipt));
        assert!(hosted.placement_ready());
        assert_eq!(fake.await.unwrap(), 1);
        drop(hosted);
        assert!(fixture.open().placement_ready());
    }
}

#[tokio::test]
async fn place_recovers_the_runtime_attempt_after_pilot_is_killed_before_the_reply() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixture = Relay::new(&listener).await;
    let claims = fresh_claims("PlaceClaims", RELEASE_BOOT);
    let ready = ready_placement(&claims);
    let runtime_receipt = ready.clone();
    let mut wire = fixture.wire(Operation::Place, "current", &claims);
    let order = wire["params"]["signed_order"].clone();
    let (applied, wait_for_effect) = oneshot::channel();
    let fake = tokio::spawn(async move {
        let mut attempts = std::collections::BTreeMap::new();
        probe(&listener).await;
        let mut lost_reply = accept_order(&listener, PLACE, &order).await;
        attempts.insert(order.as_str().unwrap(), runtime_receipt.clone());
        applied.send(()).unwrap();
        assert_eq!(lost_reply.read(&mut [0]).await.unwrap(), 0);

        probe(&listener).await;
        let retry = accept_order(&listener, PLACE, &order).await;
        reply(retry, attempts.get(order.as_str().unwrap()).unwrap()).await;
        let (get, body) = receive(&listener, "POST", "/hosted/v1/sandboxes/get").await;
        assert_eq!(body["target"], runtime_receipt["sandbox"]["target"]);
        reply(get, &runtime_receipt["sandbox"]).await;
        attempts.len()
    });
    let child = spawn_pilot(&fixture, &wire, None);
    tokio::time::timeout(RPC_TIMEOUT, wait_for_effect)
        .await
        .unwrap()
        .unwrap();
    kill_pilot(child).await;
    let hosted = fixture.open();
    reconcile(&hosted, 2).await;
    wire["session_epoch"] = json!(2);
    assert_eq!(execute(&hosted, &fixture.legacy, &wire).await, Ok(ready));
    assert_eq!(fake.await.unwrap(), 1);
}
