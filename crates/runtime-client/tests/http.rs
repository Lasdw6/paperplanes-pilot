use pilot_proto::{MAX_EXEC_OUTPUT_BYTES, MAX_FILE_BYTES};
use runtime_client::{HttpRuntime, Runtime, RuntimeError};
use serde_json::{Value, json};
use std::{collections::HashMap, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};
use url::Url;

const ID: &str = "00000000-0000-0000-0000-000000000001";
const OPERATE: &str = "test-operate-credential";
const ADMIN: &str = "test-admin-credential";

struct Request {
    line: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn expect(&self, method: &str, path: &str, token: Option<&str>) {
        assert_eq!(self.line, format!("{method} {path} HTTP/1.1"));
        assert_eq!(
            self.headers.get("authorization").cloned(),
            token.map(|token| format!("Bearer {token}"))
        );
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn server() -> (HttpRuntime, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url: Url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = HttpRuntime::new(url.clone(), OPERATE.into(), ADMIN.into()).unwrap();
    assert!(HttpRuntime::new(url, ADMIN.into(), ADMIN.into()).is_err());
    (client, listener)
}

async fn reply(listener: &TcpListener, status: u16, content_type: &str, body: &[u8]) -> Request {
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let line = line.trim_end().to_owned();
    let mut headers = HashMap::new();
    let mut header = String::new();
    loop {
        header.clear();
        reader.read_line(&mut header).await.unwrap();
        if header.trim_end().is_empty() {
            break;
        }
        let (key, value) = header.split_once(':').unwrap();
        headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
    }
    let mut request_body = vec![
        0;
        headers
            .get("content-length")
            .map(|n| n.parse().unwrap())
            .unwrap_or(0)
    ];
    reader.read_exact(&mut request_body).await.unwrap();
    let response = format!(
        "HTTP/1.1 {status} Test\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    Request {
        line,
        headers,
        body: request_body,
    }
}

#[tokio::test]
async fn uses_scoped_tokens_and_the_vendored_http_endpoints() {
    let (client, listener) = server().await;
    let (result, request) = tokio::join!(
        client.health(),
        reply(&listener, 200, "application/json", br#"{"status":"ok"}"#),
    );
    result.unwrap();
    request.expect("GET", "/v0/healthz", None);

    let sandbox =
        json!({"id": ID, "profile_id": "agent", "state": "running", "labels": {"ppr.ignore": ""}})
            .to_string();
    let (result, request) = tokio::join!(
        client.create_sandbox("agent", "stable-idempotency-key"),
        reply(&listener, 201, "application/json", sandbox.as_bytes()),
    );
    assert!(result.unwrap().ignored);
    request.expect("POST", "/v0/sandboxes", Some(OPERATE));
    assert_eq!(request.json(), json!({"profile_id": "agent"}));
    assert_eq!(request.headers["idempotency-key"], "stable-idempotency-key");

    let argv = ["printf".to_owned(), "value".to_owned()];
    let (result, request) = tokio::join!(
        client.exec_sandbox(ID, &argv, 1_000),
        reply(
            &listener,
            200,
            "application/json",
            br#"{"exit_code":0,"stdout":"value","stderr":"","internal":"unused"}"#
        ),
    );
    assert_eq!(result.unwrap().stdout, "value");
    request.expect("POST", &format!("/v0/sandboxes/{ID}/exec"), Some(OPERATE));
    assert_eq!(request.json(), json!({"argv": argv, "timeout_ms": 1000}));

    let path = "/tmp/file ?=&#";
    let wire_path = format!("/v0/sandboxes/{ID}/files?path=%2Ftmp%2Ffile+%3F%3D%26%23");
    let bytes = [0, 255, 17];
    let (result, request) = tokio::join!(
        client.write_file(ID, path, bytes.to_vec()),
        reply(&listener, 204, "application/octet-stream", &[]),
    );
    result.unwrap();
    request.expect("PUT", &wire_path, Some(OPERATE));
    assert_eq!(request.headers["content-type"], "application/octet-stream");
    assert_eq!(request.body, bytes);

    let (result, request) = tokio::join!(
        client.read_file(ID, path),
        reply(&listener, 200, "application/octet-stream", &bytes),
    );
    assert_eq!(result.unwrap(), bytes);
    request.expect("GET", &wire_path, Some(OPERATE));

    let (result, request) = tokio::join!(
        client.delete_sandbox(ID),
        reply(&listener, 204, "application/json", &[]),
    );
    result.unwrap();
    request.expect("DELETE", &format!("/v0/sandboxes/{ID}"), Some(ADMIN));
}

#[tokio::test]
async fn distinguishes_capacity_and_scrubs_both_credentials() {
    let (client, listener) = server().await;
    let capacity = json!({"error":{"code":"capacity_exceeded","message":ADMIN,
        "details":{"scope":"node","limit":1,"current":1}}})
    .to_string();
    for (body, expected) in [
        (capacity.as_bytes(), "runtime sandbox capacity reached"),
        (
            br#"{"error":{"code":"conflict","message":"idempotency conflict"}}"#,
            "runtime conflict",
        ),
    ] {
        let (result, _) = tokio::join!(
            client.create_sandbox("agent", "stable-idempotency-key"),
            reply(&listener, 409, "application/json", body),
        );
        assert_eq!(result.unwrap_err().to_string(), expected);
    }

    for token in [OPERATE, ADMIN] {
        let profiles = json!({"items":[{"id":format!("name-{token}")}]}).to_string();
        let (result, _) = tokio::join!(
            client.list_profiles(),
            reply(&listener, 200, "application/json", profiles.as_bytes()),
        );
        assert!(matches!(result, Err(RuntimeError::InvalidResponse)));

        let output = json!({"exit_code":0,"stdout":"","stderr":token}).to_string();
        let argv = ["printf".to_owned()];
        let (result, _) = tokio::join!(
            client.exec_sandbox(ID, &argv, 1_000),
            reply(&listener, 200, "application/json", output.as_bytes()),
        );
        assert!(matches!(result, Err(RuntimeError::InvalidResponse)));

        let (result, _) = tokio::join!(
            client.read_file(ID, "/tmp/data"),
            reply(&listener, 200, "application/octet-stream", token.as_bytes()),
        );
        assert!(matches!(result, Err(RuntimeError::InvalidResponse)));
    }

    let output = json!({"exit_code":0,"stdout":"a".repeat(MAX_EXEC_OUTPUT_BYTES + 1),"stderr":""})
        .to_string();
    let argv = ["printf".to_owned()];
    let (result, _) = tokio::join!(
        client.exec_sandbox(ID, &argv, 1_000),
        reply(&listener, 200, "application/json", output.as_bytes()),
    );
    assert!(matches!(result, Err(RuntimeError::InvalidResponse)));

    let oversized_file = vec![0; MAX_FILE_BYTES + 1];
    let (result, _) = tokio::join!(
        client.read_file(ID, "/tmp/data"),
        reply(&listener, 200, "application/octet-stream", &oversized_file),
    );
    assert!(matches!(result, Err(RuntimeError::InvalidResponse)));
    assert!(matches!(
        client.write_file(ID, "/tmp/data", oversized_file).await,
        Err(RuntimeError::InvalidResponse)
    ));
}

#[tokio::test]
async fn hosted_inventory_query_is_optional_and_stays_out_of_the_json_body() {
    use runtime_client::{HostedCredential, HostedHttp};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = HostedHttp::new(url, "lifecycle", "customer-delete", "trust-admin").unwrap();
    let input = json!({"account_id":"customer", "host_id":"host", "limit":100});
    for path in [
        "/hosted/v1/sandboxes/list",
        "/hosted/v1/sandboxes/list?disk_released=1",
    ] {
        let (result, request) = tokio::join!(
            client.send(
                reqwest::Method::POST,
                path,
                HostedCredential::Lifecycle,
                &input,
                Duration::from_secs(5)
            ),
            reply(
                &listener,
                200,
                "application/json",
                br#"{"items":[],"next_cursor":null}"#
            ),
        );
        request.expect("POST", path, Some("lifecycle"));
        assert_eq!(request.json(), input);
        assert_eq!(result.unwrap(), json!({"items":[], "next_cursor":null}));
    }
}
