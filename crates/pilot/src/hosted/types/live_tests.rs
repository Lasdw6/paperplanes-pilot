use super::tests::fixtures;
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use pilot_link::Handler;
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair},
};
use runtime_client::HttpRuntime;
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

struct RuntimeProcess(Child);

impl RuntimeProcess {
    fn stop(mut self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for RuntimeProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn token_hash(token: &str, scope: &str) -> Value {
    json!({"scope":scope,"sha256":format!("{:x}", Sha256::digest(token))})
}

#[tokio::test]
#[ignore = "requires built paperplanes binaries at PP_TEST_RUNTIME_BEFORE_TYPES and PP_TEST_RUNTIME_WITH_TYPES"]
async fn live_pilot_reconciles_an_upgrade_and_rollback_with_real_runtime_binaries() {
    let before = PathBuf::from(std::env::var_os("PP_TEST_RUNTIME_BEFORE_TYPES").unwrap());
    let with_types = PathBuf::from(std::env::var_os("PP_TEST_RUNTIME_WITH_TYPES").unwrap());
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path();
    let addresses: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let bound: Vec<SocketAddr> = addresses
        .iter()
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    drop(addresses);
    let [standalone, management, data] = bound[..] else {
        unreachable!()
    };
    let management_origin = format!("http://{management}");
    let standalone_origin = format!("http://{standalone}");
    let onboarding: Value = serde_json::from_str(
        include_str!("../../../../../contracts/onboarding-tenant-trust.ndjson")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let mut enrollment: Value = serde_json::from_slice(
        &STANDARD
            .decode(onboarding["bundle"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    enrollment["management_url"] = json!(management_origin);
    enrollment["state_file"] = json!(path.join("pilot-state.json"));
    for (field, token) in [
        ("lifecycle_token_file", "test-lifecycle"),
        ("customer_delete_token_file", "test-delete"),
        ("trust_admin_token_file", "test-trust"),
        ("local_operator_token_file", "test-local"),
    ] {
        fs::write(
            path.join(format!("{token}.json")),
            json!([token_hash(token, "admin")]).to_string(),
        )
        .unwrap();
        if field != "local_operator_token_file" {
            let token_path = path.join(format!("{token}.txt"));
            fs::write(&token_path, token).unwrap();
            enrollment[field] = json!(token_path);
        }
    }
    fs::write(
        path.join("tokens.json"),
        json!([
            token_hash("test-operator", "operate"),
            token_hash("test-admin", "admin")
        ])
        .to_string(),
    )
    .unwrap();
    let rng = SystemRandom::new();
    let session_key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    fs::write(path.join("session.der"), session_key.as_ref()).unwrap();
    let enrollment_file = path.join("enrollment.json");
    fs::write(&enrollment_file, enrollment.to_string()).unwrap();
    let authority = Hosted::authority_key_path(&enrollment_file);
    fs::write(
        &authority,
        Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref(),
    )
    .unwrap();
    fs::set_permissions(&authority, fs::Permissions::from_mode(0o600)).unwrap();
    let identity = Identity {
        account_id: enrollment["account_id"].as_str().unwrap().into(),
        pilot_id: "live-test-pilot".into(),
    };
    let typed_enrollment = Enrollment::read(&enrollment_file, &identity, None)
        .unwrap()
        .0;
    fs::create_dir(Hosted::state_identity_directory(&enrollment_file)).unwrap();
    StateFile::initialize(
        &typed_enrollment,
        &identity,
        &Hosted::state_identity_path(&enrollment_file),
        true,
        false,
        unix_ms() / 1000,
        async || Ok(0),
    )
    .await
    .unwrap();
    let agent = &enrollment["profiles"][0];
    let config = path.join("runtime.json");
    fs::write(&config, json!({
        "management_bind": management,
        "data_bind": data,
        "enrollment": {
            "account_id": enrollment["account_id"], "host_id": enrollment["host_id"],
            "data_origin": enrollment["data_origin"], "trust_root_id": enrollment["trust_root_id"],
            "profiles": { "agent": { "revision": agent["profile_revision"], "lease": agent["lease_policy"] } }
        },
        "bootstrap_issuer": "https://test.example", "root_public_jwk": enrollment["root_public_jwk"],
        "session_issuer": "https://session.example.test", "session_kid": "test-session",
        "session_key_file": "session.der", "lifecycle_token_file": "test-lifecycle.json",
        "customer_delete_token_file": "test-delete.json", "trust_admin_token_file": "test-trust.json",
        "local_operator_token_file": "test-local.json"
    }).to_string()).unwrap();

    let start = |binary: &Path, database: &str| {
        RuntimeProcess(
            Command::new(binary)
                .current_dir(path)
                .args([
                    "server",
                    "--fake",
                    "--bind",
                    &standalone.to_string(),
                    "--database",
                    database,
                ])
                .args([
                    "--token-file",
                    "tokens.json",
                    "--hosted-config",
                    "runtime.json",
                ])
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        )
    };
    let wait = || async {
        tokio::time::timeout(Duration::from_secs(10), async {
            while tokio::net::TcpStream::connect(management).await.is_err() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("runtime management listener");
    };

    let legacy = start(&before, "pre-upgrade.sqlite");
    wait().await;
    let guard = pilot_guard::Guard::new(pilot_guard::Policy::default(), identity.clone()).unwrap();
    let legacy_api = HttpRuntime::new(
        standalone_origin.parse().unwrap(),
        "test-operator".into(),
        "test-admin".into(),
    )
    .unwrap();
    let pilot = crate::Pilot::new(
        identity,
        guard,
        legacy_api,
        pilot_audit::Audit::open(None).unwrap(),
    )
    .with_hosted(&enrollment_file)
    .unwrap();
    pilot.prepare_hosted_session().await;
    assert!(pilot.begin_hosted_session(1));
    let advertises_types = || {
        pilot
            .hosted_hello()
            .unwrap()
            .capabilities
            .contains(&pilot_link::TYPES_CAPABILITY)
    };
    let report = |epoch, sequence| pilot.hosted_report(epoch, sequence, None, false, false);
    assert!(!advertises_types());
    let baseline = report(1, 1).await.unwrap();
    assert_eq!(baseline["health"], "ready", "{baseline}");
    assert_eq!(baseline["profiles"], json!([agent]));
    legacy.stop();

    // Preserve the pre-upgrade disk so the previous runtime can roll back
    // after the newer runtime migrates its copy.
    fs::copy(
        path.join("pre-upgrade.sqlite"),
        path.join("upgraded.sqlite"),
    )
    .unwrap();
    let upgraded = start(&with_types, "upgraded.sqlite");
    wait().await;
    let mut put = fixtures()["runtime_put"].clone();
    put["account_id"] = enrollment["account_id"].clone();
    put["host_id"] = enrollment["host_id"].clone();
    let runtime = HostedHttp::new(
        management_origin.parse().unwrap(),
        "test-lifecycle",
        "test-delete",
        "test-trust",
    )
    .unwrap();
    runtime
        .send(
            Method::PUT,
            PATH,
            HostedCredential::Lifecycle,
            &put,
            PROBE_TIMEOUT,
        )
        .await
        .unwrap();
    let changed = report(1, 2).await.unwrap();
    assert!(advertises_types());
    assert_eq!(changed["health"], "ready", "{changed}");
    assert_eq!(changed["profiles"][1]["profile_id"], "browser");
    pilot.prepare_hosted_session().await;
    assert!(pilot.begin_hosted_session(2));
    assert_eq!(report(2, 1).await.unwrap()["profiles"], changed["profiles"]);
    let catalog = pilot
        .hosted
        .as_ref()
        .unwrap()
        .types
        .list(&runtime, PROBE_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(catalog["types"][0]["type_id"], "browser");
    upgraded.stop();

    let rollback = start(&before, "pre-upgrade.sqlite");
    wait().await;
    let rolled_back = report(2, 2).await.unwrap();
    assert!(!advertises_types());
    assert_eq!(rolled_back["health"], "ready", "{rolled_back}");
    assert_eq!(rolled_back["profiles"], baseline["profiles"]);
    pilot.prepare_hosted_session().await;
    assert!(pilot.begin_hosted_session(3));
    assert_eq!(
        report(3, 1).await.unwrap()["profiles"],
        baseline["profiles"]
    );
    rollback.stop();
}
