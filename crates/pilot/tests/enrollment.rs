use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    process::{Command, Output},
};

const RP: &str = "console.example.test";
const ORIGIN: &str = "https://console.example.test";
const FORMAT: &str = "paperplanes.passkey-registration.v1";

struct Fixture {
    dir: tempfile::TempDir,
    key: EcdsaKeyPair,
}

impl Fixture {
    fn new(policy: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = format!(
            r#"
[identity]
account_id = "account"
pilot_id = "site"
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
approval_rp_id = "{RP}"
approval_origins = ["{ORIGIN}"]
{policy}
"#
        );
        fs::write(dir.path().join("pilot.toml"), config).unwrap();
        let rand = SystemRandom::new();
        let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rand).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key.as_ref(), &rand).unwrap();
        Self { dir, key }
    }

    fn path(&self, path: &str) -> std::path::PathBuf {
        self.dir.path().join(path)
    }

    fn cmd(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pilot"))
            .args(args)
            .arg("--config")
            .arg(self.path("pilot.toml"))
            .output()
            .unwrap()
    }

    fn challenge(&self) -> String {
        let output = self.cmd(&["approval-key", "challenge"]);
        success(&output);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let challenge = stdout.strip_suffix('\n').unwrap();
        assert_eq!(challenge.len(), 43);
        assert_eq!(URL_SAFE_NO_PAD.decode(challenge).unwrap().len(), 32);
        challenge.into()
    }

    fn credential_id(&self) -> String {
        URL_SAFE_NO_PAD.encode([17; 32])
    }

    fn registration<'a>(&'a self, challenge: &str) -> Registration<'a> {
        Registration {
            fixture: self,
            challenge: challenge.into(),
            origin: ORIGIN,
            kind: "webauthn.create",
            cross_origin: false,
            rp_id: RP,
            flags: 0x45,
        }
    }

    fn add(&self, json: &Json) -> Output {
        let path = self.path("paperplanes-passkey-registration.json");
        fs::write(&path, serde_json::to_vec(json).unwrap()).unwrap();
        self.cmd(&[
            "approval-key",
            "add",
            "--registration",
            path.to_str().unwrap(),
        ])
    }

    fn audit(&self) -> Vec<Json> {
        fs::read_to_string(self.path("approval-keys.json.audit.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

struct Registration<'a> {
    fixture: &'a Fixture,
    challenge: String,
    origin: &'a str,
    kind: &'a str,
    cross_origin: bool,
    rp_id: &'a str,
    flags: u8,
}

impl Registration<'_> {
    fn response(&self, attestation: Attestation<'_>) -> Json {
        let credential_id = self.fixture.credential_id();
        let id_bytes = URL_SAFE_NO_PAD.decode(&credential_id).unwrap();
        let point = self.fixture.key.public_key().as_ref();
        let mut auth_data = Sha256::digest(self.rp_id).to_vec();
        auth_data.push(self.flags);
        auth_data.extend_from_slice(&[0; 20]); // Signature counter and AAGUID.
        auth_data.extend_from_slice(&(id_bytes.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&id_bytes);
        cbor(
            &Value::Map(vec![
                (int(1), int(2)),
                (int(3), int(-7)),
                (int(-1), int(1)),
                (int(-2), Value::Bytes(point[1..33].to_vec())),
                (int(-3), Value::Bytes(point[33..].to_vec())),
            ]),
            &mut auth_data,
        );
        let client = serde_json::to_vec(&json!({
            "type": self.kind,
            "challenge": self.challenge,
            "origin": self.origin,
            "crossOrigin": self.cross_origin,
        }))
        .unwrap();
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let (fmt, fields) = match attestation {
            Attestation::None => ("none", Vec::new()),
            Attestation::SelfSigned { tamper } => {
                ("packed", statement(&self.fixture.key, &signed, tamper))
            }
            Attestation::Hardware(attester) => {
                let mut fields = statement(&attester.key, &signed, false);
                fields.push((
                    text("x5c"),
                    Value::Array(vec![Value::Bytes(attester.leaf.clone())]),
                ));
                ("packed", fields)
            }
        };
        let mut object = Vec::new();
        cbor(
            &Value::Map(vec![
                (text("fmt"), text(fmt)),
                (text("authData"), Value::Bytes(auth_data)),
                (text("attStmt"), Value::Map(fields)),
            ]),
            &mut object,
        );
        json!({
            "format": FORMAT,
            "credential_id": credential_id,
            "attestation_object": URL_SAFE_NO_PAD.encode(object),
            "client_data_json": URL_SAFE_NO_PAD.encode(client),
            "future_field": true,
        })
    }
}

enum Attestation<'a> {
    None,
    SelfSigned { tamper: bool },
    Hardware(&'a Attester),
}

struct Attester {
    key: EcdsaKeyPair,
    leaf: Vec<u8>,
    root: String,
}

impl Attester {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::ExplicitNoCa;
        params.distinguished_name.push(DnType::CountryName, "CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Pilot Test");
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, "Authenticator Attestation");
        params
            .distinguished_name
            .push(DnType::CommonName, "Test Key");
        let leaf = params.signed_by(&key, &ca).unwrap().der().to_vec();
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &key.serialize_der(),
            &SystemRandom::new(),
        )
        .unwrap();
        Self {
            key,
            leaf,
            root: ca.pem(),
        }
    }
}

fn statement(key: &EcdsaKeyPair, message: &[u8], tamper: bool) -> Vec<(Value, Value)> {
    let mut signature = key
        .sign(&SystemRandom::new(), message)
        .unwrap()
        .as_ref()
        .to_vec();
    if tamper {
        let last = signature.last_mut().unwrap();
        *last ^= 1;
    }
    vec![
        (text("alg"), int(-7)),
        (text("sig"), Value::Bytes(signature)),
    ]
}

fn cbor(value: &Value, out: &mut Vec<u8>) {
    ciborium::into_writer(value, out).unwrap();
}

fn int(number: i64) -> Value {
    Value::Integer(number.into())
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn failure(output: &Output, error: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains(error),
        "{stderr}"
    );
}

#[test]
fn cli_challenge_and_tofu_keys_survive_processes_and_are_audited() {
    let f = Fixture::new("attestation_policy = \"any\"");
    success(&f.cmd(&["init-state"]));
    let challenge = f.challenge();
    let response = f.registration(&challenge).response(Attestation::None);
    let output = f.add(&response);
    success(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Trust on first use"));

    failure(&f.add(&response), "fresh approval-key challenge");
    let next = f.challenge();
    assert_ne!(challenge, next);
    failure(
        &f.add(&f.registration(&next).response(Attestation::None)),
        "already enrolled",
    );
    success(&f.cmd(&[
        "approval-key",
        "remove",
        "--credential-id",
        &f.credential_id(),
    ]));
    failure(&f.cmd(&["init-state"]), "journal must be new");

    let audit = f.audit();
    assert_eq!(audit.len(), 4);
    assert_eq!(audit[0]["event"], "approval_key_add_intent");
    assert_eq!(audit[1]["event"], "approval_key_add");
    assert_eq!(audit[2]["event"], "approval_key_remove_intent");
    assert_eq!(audit[3]["event"], "approval_key_remove");
    assert_eq!(audit[0]["change_id"], audit[1]["change_id"]);
    assert_eq!(audit[2]["change_id"], audit[3]["change_id"]);
    assert_ne!(audit[0]["change_id"], audit[2]["change_id"]);
    assert_eq!(audit[1]["attestation_policy"], "any");
    assert!(
        audit[1]["warning"]
            .as_str()
            .unwrap()
            .contains("Trust on first use")
    );
    assert_eq!(
        audit[1]["credential_id_sha256"],
        audit[3]["credential_id_sha256"]
    );
}

#[test]
fn registration_rejects_forgery_expiry_and_legacy_console_keys() {
    let f = Fixture::new("attestation_policy = \"any\"");
    let previous = f.challenge();
    let current = f.challenge();
    let response = f.registration(&previous).response(Attestation::None);
    failure(&f.add(&response), "challenge, type or origin");
    failure(
        &f.add(&f.registration(&current).response(Attestation::None)),
        "fresh approval-key challenge",
    );

    let challenge = f.challenge();
    let state = f.path("approval-keys.json");
    let mut value: Json = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    value["challenge"]["issued_at_ms"] = json!(pilot_proto::unix_ms() - 900_000);
    fs::write(&state, serde_json::to_vec(&value).unwrap()).unwrap();
    failure(
        &f.add(&f.registration(&challenge).response(Attestation::None)),
        "fresh approval-key challenge",
    );

    for (origin, kind, cross_origin) in [
        (
            "https://other.console.example.test",
            "webauthn.create",
            false,
        ),
        (ORIGIN, "webauthn.get", false),
        (ORIGIN, "webauthn.create", true),
    ] {
        let challenge = f.challenge();
        let registration = Registration {
            origin,
            kind,
            cross_origin,
            ..f.registration(&challenge)
        };
        failure(
            &f.add(&registration.response(Attestation::None)),
            "challenge, type or origin",
        );
    }
    for (rp_id, flags) in [(RP, 0x41), (RP, 0x44), ("other.example.test", 0x45)] {
        let challenge = f.challenge();
        let registration = Registration {
            rp_id,
            flags,
            ..f.registration(&challenge)
        };
        failure(
            &f.add(&registration.response(Attestation::None)),
            "attestation failed",
        );
    }
    let challenge = f.challenge();
    let registration = f.registration(&challenge);
    let mut response = registration.response(Attestation::None);
    response["format"] = json!("paperplanes.passkey-registration.v2");
    failure(
        &f.add(&response),
        "unrecognized passkey registration format",
    );
    let challenge = f.challenge();
    let mut response = f.registration(&challenge).response(Attestation::None);
    response["credential_id"] = json!(URL_SAFE_NO_PAD.encode([18; 32]));
    failure(&f.add(&response), "invalid registration file");
    let challenge = f.challenge();
    failure(
        &f.add(
            &f.registration(&challenge)
                .response(Attestation::SelfSigned { tamper: true }),
        ),
        "attestation failed",
    );
    let challenge = f.challenge();
    success(
        &f.add(
            &f.registration(&challenge)
                .response(Attestation::SelfSigned { tamper: false }),
        ),
    );

    use std::io::Write;
    let mut config = fs::OpenOptions::new()
        .append(true)
        .open(f.path("pilot.toml"))
        .unwrap();
    writeln!(config, "\n[[policy.approval_keys]]\ntype = \"webauthn\"\ncredential_id = \"foo\"\npublic_key_cose = \"bar\"\nrp_id = \"{RP}\"\norigins = [\"{ORIGIN}\"]").unwrap();
    failure(
        &f.cmd(&["approval-key", "challenge"]),
        "remove WebAuthn blocks",
    );
}

#[test]
fn hardware_policy_requires_a_verified_trusted_attestation() {
    let trusted = Attester::new();
    let untrusted = Attester::new();
    let f = Fixture::new("attestation_roots = \"roots.pem\"");
    fs::write(f.path("roots.pem"), &trusted.root).unwrap();
    for attestation in [
        Attestation::None,
        Attestation::SelfSigned { tamper: false },
        Attestation::Hardware(&untrusted),
    ] {
        let challenge = f.challenge();
        failure(
            &f.add(&f.registration(&challenge).response(attestation)),
            "attestation",
        );
    }
    let challenge = f.challenge();
    let output = f.add(
        &f.registration(&challenge)
            .response(Attestation::Hardware(&trusted)),
    );
    success(&output);
    assert!(output.stderr.is_empty());
    assert_eq!(f.audit()[0]["attestation_policy"], "hardware");
    assert!(f.audit()[0]["warning"].is_null());
}
