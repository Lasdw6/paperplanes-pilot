//! Real runtime answers must pass the same checks that Pilot uses for the Console.
//! See `contracts/fixtures/runtime-replies/README.md` for how they are recorded.
use super::*;
use std::collections::BTreeSet;

/// Recorded before hosted answers were kept.
const WITHOUT_HOSTED: [&str; 2] = ["v0.1.0-alpha.27", "commit-b15181f2"];

fn operation(method: &str, path: &str) -> Option<HostedOp> {
    Some(match (method, path) {
        ("POST", "/hosted/v1/sandboxes") => HostedOp::Create,
        ("PATCH", "/hosted/v1/sandboxes") => HostedOp::Patch,
        ("POST", "/hosted/v1/create-status") => HostedOp::CreateStatus,
        ("POST", "/hosted/v1/sandboxes/get") => HostedOp::Get,
        ("POST", "/hosted/v1/sandboxes/list") => HostedOp::List,
        ("POST", "/hosted/v1/sandboxes/delete") => HostedOp::Delete,
        ("POST", "/hosted/v1/sandboxes/sleep") => HostedOp::Sleep,
        ("POST", "/hosted/v1/sandboxes/wake") => HostedOp::Wake,
        ("POST", "/hosted/v1/snapshots/list") => HostedOp::SnapshotList,
        ("POST", "/hosted/v1/snapshots/get") => HostedOp::SnapshotGet,
        ("POST", "/hosted/v1/snapshots/restore") => HostedOp::SnapshotRestore,
        ("PUT", "/hosted/v1/drain") => HostedOp::SetDrain,
        ("POST", "/hosted/v1/revocations") => HostedOp::RevokeAccess,
        ("PUT", "/hosted/v1/signer-set") => HostedOp::InstallSigners,
        ("PUT", "/hosted/v1/types") => HostedOp::TypePut,
        ("GET", "/hosted/v1/types") => HostedOp::TypeList,
        ("POST", "/hosted/v1/placements") => HostedOp::Place,
        ("POST", "/hosted/v1/placements/confirm") => HostedOp::Confirm,
        ("POST", "/hosted/v1/placements/supersede") => HostedOp::Supersede,
        ("PUT", "/hosted/v1/sleep-policy") => HostedOp::SleepPolicy,
        ("GET", "/hosted/v1/capacity" | "/hosted/v1/features") => return None,
        other => panic!("decide how the test checks {other:?}"),
    })
}

/// These operations check the answer against a schema after the request.
fn schema(op: HostedOp) -> Option<&'static str> {
    Some(match op {
        HostedOp::Place => "PlaceResponse",
        HostedOp::Confirm => "ConfirmResponse",
        HostedOp::Supersede => "SupersedeResponse",
        HostedOp::SleepPolicy => "SleepPolicyResponse",
        HostedOp::Sleep => "SleepResponse",
        HostedOp::Wake => "WakeResponse",
        HostedOp::TypePut => "PutResult",
        _ => return None,
    })
}

/// Why Pilot would keep this answer from the Console, if it would.
async fn refused(line: &Value) -> Option<String> {
    let text = |key: &str| line[key].as_str().unwrap().to_owned();
    let (method, path) = (text("method"), text("path"));
    let status = u16::try_from(line["status"].as_u64().unwrap()).unwrap();
    let (route, query) = path.split_once('?').unwrap_or((&path, ""));
    let op = operation(&method, route);
    let answer = &line["response"];

    if let Some((op, schema)) = op.and_then(|op| Some((op, schema(op)?))) {
        // Pilot reads only the code of an error, so its text has no schema.
        let accepted = status >= 300
            || if op == HostedOp::TypePut {
                valid(schema, answer)
            } else {
                let response = json!({
                    "type": "hosted.response", "op": op.as_str(), "id": "recorded",
                    "session_epoch": 1, "status": "ok", "result": answer,
                });
                valid(schema, &response)
            };
        return (!accepted).then(|| format!("not a {schema}"));
    }

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let runtime = HostedHttp::new(origin, "test-lifecycle", "test-delete", "test-trust").unwrap();
    // Pilot also asks for the image, which a runtime that does not know it ignores.
    let asked = match (route, query) {
        ("/hosted/v1/capacity", "") => format!("{route}?image=1"),
        ("/hosted/v1/capacity", "power=1") => format!("{path}&image=1"),
        _ => path.clone(),
    };
    let server = tokio::spawn(types::tests::fake_runtime_requests(
        listener,
        vec![(
            Box::leak(method.into_boxed_str()),
            Box::leak(asked.into_boxed_str()),
            status,
            answer.clone(),
        )],
    ));
    let timeout = Duration::from_secs(5);
    let refusal = match op {
        None if route.ends_with("/features") => features::probe(&runtime, timeout)
            .await
            .is_none_or(|reply| {
                let features = features::Features::from_runtime(&reply);
                !types::runtime_supports_types(&reply) || !features.power
            })
            .then(|| "features not recognized".into()),
        None => {
            let profile = serde_json::from_value(json!({
                "slots": 1, "cpu_millis": 1000, "memory_bytes": 1 << 29, "disk_bytes": 1_u64 << 32,
            }))
            .unwrap();
            capacity::Reader::default()
                .read(&runtime, profile, query.contains("power=1"))
                .await
                .is_none()
                .then(|| "capacity not accepted".into())
        }
        Some(HostedOp::TypeList) => types::fetch_catalog(&runtime, timeout)
            .await
            .is_err()
            .then(|| "catalog not accepted".into()),
        Some(op) => {
            let body = json!({
                "include_power": query.contains("power=1"),
                "include_disk_released": query.contains("disk_released=1"),
                "include_cannot_sleep": query.contains("cannot_sleep=1"),
            });
            match forward(&runtime, op, &body, timeout).await {
                Ok(_) => (status >= 300).then(|| "an error became a result".into()),
                Err((code, _)) => (status < 300 || code == ErrorCode::ResultUnavailable)
                    .then(|| format!("{code:?}")),
            }
        }
    };
    server.await.unwrap();
    refusal
}

#[tokio::test]
async fn recorded_answers_of_every_hosted_operation_reach_the_console() {
    let root = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/fixtures/runtime-replies"
    ));
    let pinned: Value = serde_json::from_str(include_str!(
        "../../../../deploy/controller/release-pins.capacity.example.json"
    ))
    .unwrap();
    let mut releases: BTreeSet<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().into_string().unwrap())
        .filter(|name| !WITHOUT_HOSTED.contains(&name.as_str()))
        .collect();
    // A new pin needs new recordings.
    releases.insert(
        pinned["deployment"]["runtime"]["tag"]
            .as_str()
            .unwrap()
            .into(),
    );

    for release in releases {
        let path = root.join(&release).join("hosted.jsonl");
        let recorded = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let mut accepted = BTreeSet::new();
        let mut refusals = Vec::new();
        for line in recorded.lines() {
            let line: Value = serde_json::from_str(line).unwrap();
            let route = line["path"].as_str().unwrap();
            if let Some(reason) = refused(&line).await {
                refusals.push(format!("{route}: {reason}"));
            } else if line["status"].as_u64().unwrap() < 300 {
                let route = route.split('?').next().unwrap();
                accepted.insert(format!("{} {route}", line["method"].as_str().unwrap()));
            }
        }
        assert!(refusals.is_empty(), "{release}: {refusals:#?}");
        // Every operation, the capacity and the features were answered at least once.
        assert_eq!(accepted.len(), 22, "{release}: {accepted:#?}");
    }
}
