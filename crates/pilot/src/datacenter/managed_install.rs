macro_rules! wire {
    ($file:literal) => {
        include_str!(concat!(
            "../../../../contracts/datacenter-install-v1/",
            $file
        ))
    };
}

macro_rules! wire_v2 {
    ($file:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/datacenter-install-v2/",
            $file
        ))
    };
}

mod certificate;
mod change;
mod disk;
mod endpoint;
mod executor;
#[cfg(target_arch = "x86_64")]
mod formatter;
mod prepare;
mod worker;
pub(super) use executor::check_before_mount;
pub(super) use prepare::managed_address_available;
pub(super) use worker::{
    Refusal, SOCKET, available, can_unpair, cleaning, end_receipt_wait, finished, notice, relay,
    relay_v2, remove_locally, serve,
};

use super::{confirm_phrase, valid_gateway};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonschema::Validator;
use pilot::strict_json;
use pilot_guard::{FleetApproval, FleetAssertion, FleetPasskey};
use pilot_proto::{ErrorCode, Identity, MAX_MESSAGE_BYTES, Op};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::IpAddr, sync::LazyLock};
use url::{Host, Url};

const PIN_BYTES: usize = 8 * 1024;
const PLAN_BYTES: usize = 32 * 1024;
const REMOVE_BYTES: usize = 8 * 1024;
const WEB_AUTHN_CLIENT_DATA_BYTES: usize = 4096;
const APPROVAL_MS: u64 = 240_000;
const FUTURE_ISSUE_SKEW_MS: u64 = 30_000;
const REPORT_BYTES: usize = 128 * 1024;
const PREP_BYTES: usize = 32 * 1024;

/// Which contract an operation belongs to. Version 2 adds a Paperplanes address.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Wire {
    V1,
    V2,
}

static SCHEMAS: LazyLock<BTreeMap<(Wire, &'static str), Validator>> = LazyLock::new(|| {
    let own = [
        ("pin", wire!("pin.schema.json")),
        ("prep", wire!("prep.schema.json")),
        ("prepare-result", wire!("prepare-result.schema.json")),
        ("install-plan", wire!("install-plan.schema.json")),
        ("remove-manifest", wire!("remove-manifest.schema.json")),
        ("prepare", wire!("prepare.schema.json")),
        ("apply", wire!("apply.schema.json")),
        ("status", wire!("status.schema.json")),
        ("stop", wire!("stop.schema.json")),
        ("cancel", wire!("cancel.schema.json")),
        ("resume", wire!("resume.schema.json")),
        ("remove", wire!("remove.schema.json")),
        (
            "activation-evidence",
            wire!("activation-evidence.schema.json"),
        ),
        (
            "activation-ack-claims",
            wire!("activation-ack-claims.schema.json"),
        ),
        (
            "hosted-cleanup-receipt",
            wire!("hosted-cleanup-receipt.schema.json"),
        ),
        #[cfg(test)]
        ("status-result", wire!("status-result.schema.json")),
    ];
    let managed = [
        ("prep", wire_v2!("prep.schema.json")),
        ("prepare-result", wire_v2!("prepare-result.schema.json")),
        ("prepare", wire_v2!("prepare.schema.json")),
        (
            "address-candidates",
            wire_v2!("address-candidates.schema.json"),
        ),
        ("endpoint-proof", wire_v2!("endpoint-proof.schema.json")),
        (
            "endpoint-proof-body",
            wire_v2!("endpoint-proof-body.schema.json"),
        ),
        (
            "endpoint-published",
            wire_v2!("endpoint-published.schema.json"),
        ),
        (
            "endpoint-published-claims",
            wire_v2!("endpoint-published-claims.schema.json"),
        ),
        ("endpoint-confirm", wire_v2!("endpoint-confirm.schema.json")),
        (
            "endpoint-confirm-claims",
            wire_v2!("endpoint-confirm-claims.schema.json"),
        ),
        ("endpoint-prepare", wire_v2!("endpoint-prepare.schema.json")),
        ("endpoint-prep", wire_v2!("endpoint-prep.schema.json")),
        ("endpoint-apply", wire_v2!("endpoint-apply.schema.json")),
        ("endpoint-change", wire_v2!("endpoint-change.schema.json")),
        ("endpoint-status", wire_v2!("endpoint-status.schema.json")),
        ("install-plan", wire_v2!("install-plan.schema.json")),
        (
            "activation-evidence",
            wire_v2!("activation-evidence.schema.json"),
        ),
        (
            "activation-ack-claims",
            wire_v2!("activation-ack-claims.schema.json"),
        ),
        ("remove-manifest", wire_v2!("remove-manifest.schema.json")),
        ("apply", wire_v2!("apply.schema.json")),
        ("stop", wire_v2!("stop.schema.json")),
        ("resume", wire_v2!("resume.schema.json")),
        ("remove", wire_v2!("remove.schema.json")),
        ("status", wire_v2!("status.schema.json")),
        ("cancel", wire_v2!("cancel.schema.json")),
        #[cfg(test)]
        ("status-result", wire_v2!("status-result.schema.json")),
        #[cfg(test)]
        (
            "endpoint-proof-result",
            wire_v2!("endpoint-proof-result.schema.json"),
        ),
        #[cfg(test)]
        (
            "endpoint-prepare-result",
            wire_v2!("endpoint-prepare-result.schema.json"),
        ),
        #[cfg(test)]
        (
            "endpoint-status-result",
            wire_v2!("endpoint-status-result.schema.json"),
        ),
        #[cfg(test)]
        (
            "address-candidates-result",
            wire_v2!("address-candidates-result.schema.json"),
        ),
    ];
    let own = own
        .into_iter()
        .map(|(name, bytes)| ((Wire::V1, name), bytes));
    let managed = managed
        .into_iter()
        .map(|(name, bytes)| ((Wire::V2, name), bytes));
    own.chain(managed)
        .map(|(name, bytes)| {
            let schema: Value =
                serde_json::from_str(bytes).expect("vendored install schema is JSON");
            let validator = jsonschema::draft202012::options()
                .offline()
                .build(&schema)
                .expect("vendored install schema is valid");
            (name, validator)
        })
        .collect()
});

pub(super) fn sha256(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn is_sha256(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn schema(name: &str, value: &Value) -> Result<(), ErrorCode> {
    schema_in(Wire::V1, name, value)
}

fn schema_in(wire: Wire, name: &str, value: &Value) -> Result<(), ErrorCode> {
    if SCHEMAS
        .get(&(wire, name))
        .is_some_and(|schema| schema.is_valid(value))
    {
        Ok(())
    } else {
        Err(ErrorCode::InvalidParams)
    }
}

fn document(name: &str, bytes: &[u8], maximum: usize) -> Result<Value, ErrorCode> {
    document_in(Wire::V1, name, bytes, maximum)
}

fn document_in(wire: Wire, name: &str, bytes: &[u8], maximum: usize) -> Result<Value, ErrorCode> {
    if bytes.len() > maximum {
        return Err(ErrorCode::InvalidParams);
    }
    let value = strict_json(bytes).ok_or(ErrorCode::InvalidParams)?;
    schema_in(wire, name, &value)?;
    Ok(value)
}

fn decode(value: &str, maximum: usize) -> Result<Vec<u8>, ErrorCode> {
    if value.len() > (4 * maximum).div_ceil(3) {
        return Err(ErrorCode::InvalidParams);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ErrorCode::InvalidParams)?;
    if bytes.is_empty() || bytes.len() > maximum || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(ErrorCode::InvalidParams);
    }
    Ok(bytes)
}

pub(super) struct Pin {
    key: FleetPasskey,
    digest: String,
    trust_root: String,
}

impl Pin {
    pub(super) fn read(
        raw: &str,
        original_digest: &str,
        identity: &Identity,
        console: &Url,
        bootstrap_at: Option<u64>,
    ) -> Result<Self, ErrorCode> {
        if sha256(raw) != original_digest {
            return Err(ErrorCode::ApprovalInvalid);
        }
        let pin = document("pin", raw.as_bytes(), PIN_BYTES)?;
        if pin["account_id"] != identity.account_id
            || pin["console_origin"] != console.origin().ascii_serialization()
        {
            return Err(ErrorCode::ApprovalInvalid);
        }
        if bootstrap_at
            .is_some_and(|now| pin["expires_at_ms"].as_u64().is_none_or(|end| now >= end))
        {
            return Err(ErrorCode::ApprovalExpired);
        }
        let key: FleetPasskey = serde_json::from_value(json!({
            "credential_id": pin["credential_id"],
            "public_key_cose": pin["public_key_cose"],
            "rp_id": pin["rp_id"],
            "origins": [pin["console_origin"]]
        }))
        .map_err(|_| ErrorCode::ApprovalInvalid)?;
        if !key.is_valid() {
            return Err(ErrorCode::ApprovalInvalid);
        }
        Ok(Self {
            key,
            digest: original_digest.to_owned(),
            trust_root: text(&pin["approved_hosted_trust_root"])?.to_owned(),
        })
    }

    fn approves(&self, manifest: &str, assertion: FleetAssertion) -> Result<(), ErrorCode> {
        let client = decode(&assertion.client_data_json, WEB_AUTHN_CLIENT_DATA_BYTES)
            .map_err(|_| ErrorCode::ApprovalInvalid)?;
        strict_json(&client).ok_or(ErrorCode::ApprovalInvalid)?;
        let approval = FleetApproval {
            manifest: manifest.to_owned(),
            assertion,
        };
        if approval.verifies(std::slice::from_ref(&self.key)) {
            Ok(())
        } else {
            Err(ErrorCode::ApprovalInvalid)
        }
    }
}

pub(super) fn request(raw: &[u8]) -> Result<Value, ErrorCode> {
    if raw.len() > MAX_MESSAGE_BYTES {
        return Err(ErrorCode::InvalidParams);
    }
    let value = strict_json(raw).ok_or(ErrorCode::InvalidParams)?;
    check(Wire::V1, &value)?;
    Ok(value)
}

/// Check the shape of a request that is not signed, and of the signed parts inside it.
pub(super) fn check(wire: Wire, value: &Value) -> Result<(), ErrorCode> {
    let verb = text(&value["verb"])?;
    schema_in(wire, verb, value)?;
    match verb {
        "prepare" if wire == Wire::V2 => {
            endpoint::addresses(&value["addresses"])?;
        }
        "apply" => {
            document_in(
                wire,
                "install-plan",
                text(&value["manifest"])?.as_bytes(),
                PLAN_BYTES,
            )?;
            let enrollment = &value["enrollment"];
            for field in ["certificate_pem", "client_ca_pem"] {
                if text(&enrollment[field])?.len() > 16 * 1024 {
                    return Err(ErrorCode::InvalidParams);
                }
            }
            decode(text(&enrollment["hosted_trust_bytes"])?, 96 * 1024)?;
        }
        "remove" => {
            document_in(
                wire,
                "remove-manifest",
                text(&value["manifest"])?.as_bytes(),
                REMOVE_BYTES,
            )?;
        }
        _ => {}
    }
    Ok(())
}

/// Whether a request is well formed.
pub(super) fn accepts(op: Op, raw: &[u8]) -> bool {
    if op == Op::HostInstall {
        return request(raw).is_ok();
    }
    raw.len() <= MAX_MESSAGE_BYTES
        && strict_json(raw).is_some_and(|value| check(Wire::V2, &value).is_ok())
}

fn text(value: &Value) -> Result<&str, ErrorCode> {
    value.as_str().ok_or(ErrorCode::InvalidParams)
}

fn number(value: &Value) -> Result<u64, ErrorCode> {
    value.as_u64().ok_or(ErrorCode::InvalidParams)
}

fn decimal(value: &Value) -> Result<u64, ErrorCode> {
    text(value)?.parse().map_err(|_| ErrorCode::InvalidParams)
}

fn freshness(plan: &Value, now: u64) -> Result<(), ErrorCode> {
    let issued = number(&plan["issued_at_ms"])?;
    let expiry = number(&plan["accept_by_ms"])?;
    if expiry <= now {
        return Err(ErrorCode::ApprovalExpired);
    }
    if issued > now.saturating_add(FUTURE_ISSUE_SKEW_MS)
        || expiry <= issued
        || expiry - issued > APPROVAL_MS
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    Ok(())
}

fn words_digest(spki: &[u8]) -> Result<String, ErrorCode> {
    let phrase = confirm_phrase(spki).map_err(|_| ErrorCode::ApprovalInvalid)?;
    let mut hash = Sha256::new();
    hash.update(b"paperplanes.datacenter-install-words.v1\0");
    hash.update(phrase);
    Ok(hex::encode(hash.finalize()))
}

pub(super) struct Preparation {
    report: Vec<u8>,
    raw: Vec<u8>,
    pub(super) value: Value,
}

/// Our own report holds disk sizes with fractions, which `strict_json` refuses.
/// The signed plan binds it by its exact bytes.
fn report_json(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice(bytes).ok()
}

impl Preparation {
    pub(super) fn from_response(wire: Wire, response: &Value) -> Result<Self, ErrorCode> {
        schema_in(wire, "prepare-result", response)?;
        let report = decode(text(&response["report_bytes"])?, REPORT_BYTES)?;
        let raw = decode(text(&response["prep_bytes"])?, PREP_BYTES)?;
        let value = document_in(wire, "prep", &raw, PREP_BYTES)?;
        let report_data = report_json(&report).ok_or(ErrorCode::ResultUnavailable)?;
        verify_profiles(&value)?;
        if value["report_sha256"] != sha256(&report)
            || value["report_id"] != response["report_id"]
            || value["authority_pubkey"] != response["authority_pubkey"]
            || report_data["schema"] != "paperplanes.host-assessment.v1"
        {
            return Err(ErrorCode::ResultUnavailable);
        }
        Ok(Self { report, raw, value })
    }
}

fn verify_profiles(prep: &Value) -> Result<(), ErrorCode> {
    let on = decode(text(&prep["profiles_bytes"])?, 6144)?;
    let off = decode(text(&prep["profiles_off_bytes"])?, 6144)?;
    if prep["profiles_sha256"] != sha256(&on) || prep["profiles_off_sha256"] != sha256(&off) {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let requested = strict_json(&on).ok_or(ErrorCode::InvalidParams)?;
    let closed = strict_json(&off).ok_or(ErrorCode::InvalidParams)?;
    let requested = requested.as_array().ok_or(ErrorCode::InvalidParams)?;
    let closed = closed.as_array().ok_or(ErrorCode::InvalidParams)?;
    if requested.is_empty() || requested.len() > 16 || requested.len() != closed.len() {
        return Err(ErrorCode::InvalidParams);
    }
    let mut previous = None;
    for (on, off) in requested.iter().zip(closed) {
        let id = text(&on["id"])?;
        if !pilot_proto::valid_identifier(id)
            || previous.is_some_and(|last| last >= id)
            || on["schema_version"] != "v0"
            || on["egress"] != json!({"mode": "internet", "allowlist": []})
            || off["egress"] != json!({"mode": "deny_by_default", "allowlist": []})
        {
            return Err(ErrorCode::InvalidParams);
        }
        let mut effective_off = on.clone();
        effective_off["egress"] = off["egress"].clone();
        if effective_off != *off {
            return Err(ErrorCode::ApprovalInvalid);
        }
        previous = Some(id);
    }
    Ok(())
}

pub(super) struct Context<'a> {
    pub(super) pin: &'a Pin,
    pub(super) assessment: &'a Identity,
    pub(super) spki: &'a [u8],
    pub(super) console: &'a Url,
    pub(super) gateway_override: Option<&'a Url>,
}

pub(super) fn verify_install(
    wire: Wire,
    input: &Value,
    prep: &Preparation,
    context: &Context<'_>,
    now: u64,
) -> Result<Value, ErrorCode> {
    let raw = text(&input["manifest"])?;
    let plan = document_in(wire, "install-plan", raw.as_bytes(), PLAN_BYTES)?;
    freshness(&plan, now)?;
    context.pin.approves(raw, assertion(input)?)?;
    if plan["operation_id"] != input["operation_id"]
        || plan["account_id"] != context.assessment.account_id
        || plan["assessment_id"] != context.assessment.pilot_id
        || plan["assessment_spki_sha256"] != sha256(context.spki)
        || plan["words_sha256"] != words_digest(context.spki)?
        || plan["report_sha256"] != sha256(&prep.report)
        || plan["prep_sha256"] != sha256(&prep.raw)
        || plan["install_pin_sha256"] != context.pin.digest
        || plan["managed_pilot_id"] == plan["assessment_id"]
        || plan["data"]["mode"] != prep.value["data_mode"]
        || (plan["internet_enabled"] == true && prep.value["route_scope_sha256"].is_null())
    {
        return Err(ErrorCode::ApprovalInvalid);
    }

    if !matches_preparation(&plan, &prep.value) {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let cap = number(&plan["max_sandboxes"])?;
    let disk = &plan["disk"];
    let disk_capacity = decimal(&plan["selected_disk_capacity_bytes"])?;
    let reserve = decimal(&plan["runtime_reserve_bytes"])?;
    if cap > number(&prep.value["max_sandboxes"])?
        || disk_capacity > decimal(&disk["size_bytes"])?
        || disk_capacity <= reserve
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let evidence = prep.value["disks"]
        .as_array()
        .and_then(|disks| {
            let mut matching = disks.iter().filter(|item| item["id"] == disk["id"]);
            let evidence = matching.next()?;
            matching.next().is_none().then_some(evidence)
        })
        .ok_or(ErrorCode::ApprovalInvalid)?;
    for field in ["model", "size_bytes", "identity_sha256", "sample_sha256"] {
        if evidence[field] != disk[field] {
            return Err(ErrorCode::ApprovalInvalid);
        }
    }
    if disk_capacity != decimal(&evidence["usable_capacity_bytes"])?
        || cap > number(&evidence["max_sandboxes"])?
        || disk["residue_confirmed"] != (evidence["residue"] == "unsigned")
    {
        return Err(ErrorCode::ApprovalInvalid);
    }

    let gateway = Url::parse(text(&plan["gateway_url"])?).map_err(|_| ErrorCode::InvalidParams)?;
    if !valid_gateway(context.console, &gateway, context.gateway_override)
        || gateway.as_str() != plan["gateway_url"]
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    match wire {
        Wire::V1 => check_endpoint(&plan["data"])?,
        Wire::V2 => {
            let same = [
                "hostname",
                "addresses",
                "ca_directory",
                "acme_account_spki_sha256",
            ]
            .into_iter()
            .all(|field| plan["data"][field] == prep.value[field]);
            if !same || plan["caddy"] != prep.value["caddy"] {
                return Err(ErrorCode::ApprovalInvalid);
            }
        }
    }
    let enrollment = &input["enrollment"];
    let ca = text(&enrollment["client_ca_pem"])?;
    let hosted_trust = decode(text(&enrollment["hosted_trust_bytes"])?, 96 * 1024)?;
    if plan["client_ca_sha256"] != sha256(ca)
        || plan["hosted_trust_sha256"] != sha256(&hosted_trust)
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let identity = Identity {
        account_id: text(&plan["account_id"])?.to_owned(),
        pilot_id: text(&plan["managed_pilot_id"])?.to_owned(),
    };
    if wire == Wire::V2
        && !pilot::Hosted::separate_verifier(&hosted_trust, &identity, &plan["endpoint_verifier"])
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let certificate = text(&enrollment["certificate_pem"])?;
    let spki = pilot_link::enrollment_spki(certificate.as_bytes(), &identity)
        .map_err(|_| ErrorCode::ApprovalInvalid)?;
    if plan["csr_spki_sha256"] != sha256(spki) {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let trust = strict_json(&hosted_trust).ok_or(ErrorCode::ApprovalInvalid)?;
    if trust["account_id"] != plan["account_id"]
        || trust["host_id"] != plan["host_id"]
        || trust["data_origin"] != format!("https://{}", text(&plan["data"]["hostname"])?)
        || trust["max_sandboxes"] != plan["max_sandboxes"]
        || trust["state_file"] != "/var/lib/pilot/hosted-state.json"
        || trust["management_url"] != "http://127.0.0.1:8081"
        || trust["lifecycle_token_file"] != "/etc/pilot/hosted-lifecycle.token"
        || trust["customer_delete_token_file"] != "/etc/pilot/hosted-customer-delete.token"
        || trust["trust_admin_token_file"] != "/etc/pilot/hosted-trust-admin.token"
        || trust["data_listener_enabled"] != true
        || root_spki_sha256(&trust["root_public_jwk"])? != context.pin.trust_root
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    Ok(plan)
}

/// Everything the owner approved must still be what this server prepared.
fn matches_preparation(plan: &Value, prep: &Value) -> bool {
    // The plan names the requested profiles, which are the closed ones with internet off.
    let requested = if plan["internet_enabled"] == true {
        "profiles_sha256"
    } else {
        "profiles_off_sha256"
    };
    plan["profiles_sha256"] == prep[requested]
        && [
            "operation_id",
            "account_id",
            "assessment_id",
            "assessment_spki_sha256",
            "report_id",
            "report_sha256",
            "catalog_sha256",
            "pilot",
            "runtime",
            "packages",
            "profiles_off_sha256",
            "runtime_reserve_bytes",
            "csr_spki_sha256",
            "authority_pubkey",
            "guard_sha256",
            "proxy_sha256",
            "route_scope_sha256",
        ]
        .into_iter()
        .all(|field| plan[field] == prep[field])
}

fn assertion(input: &Value) -> Result<FleetAssertion, ErrorCode> {
    serde_json::from_value(input["assertion"].clone()).map_err(|_| ErrorCode::ApprovalInvalid)
}

fn root_spki_sha256(jwk: &Value) -> Result<String, ErrorCode> {
    if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk.get("d").is_some() {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let x = decode(text(&jwk["x"])?, 32)?;
    let y = decode(text(&jwk["y"])?, 32)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(ErrorCode::ApprovalInvalid);
    }
    let mut der = hex::decode("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
        .expect("P-256 uncompressed public SPKI prefix");
    der.extend(x);
    der.extend(y);
    Ok(sha256(der))
}

fn check_endpoint(data: &Value) -> Result<(), ErrorCode> {
    let hostname = text(&data["hostname"])?;
    if !matches!(Host::parse(hostname), Ok(Host::Domain(ref domain)) if domain == hostname)
        || !hostname.contains('.')
        || !hostname.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(ErrorCode::InvalidParams);
    }
    let mut previous = None;
    for address in data["addresses"]
        .as_array()
        .ok_or(ErrorCode::InvalidParams)?
    {
        let raw = text(address)?;
        let ip: IpAddr = raw.parse().map_err(|_| ErrorCode::InvalidParams)?;
        if ip.to_string() != raw
            || ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(ip) if ip.is_link_local() || ip.is_broadcast())
            || matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some())
            || previous.is_some_and(|value| value >= ip)
        {
            return Err(ErrorCode::InvalidParams);
        }
        previous = Some(ip);
    }
    Ok(())
}

fn verify_remove(
    input: &Value,
    accepted: &Value,
    accepted_sha256: &str,
    footprint_sha256: &str,
    endpoint: Option<&change::Endpoint>,
    pin: &Pin,
    now: u64,
) -> Result<Value, ErrorCode> {
    // Only the second version has an address to name.
    let wire = endpoint.map_or(Wire::V1, |_| Wire::V2);
    let raw = text(&input["manifest"])?;
    let plan = document_in(wire, "remove-manifest", raw.as_bytes(), REMOVE_BYTES)?;
    freshness(&plan, now)?;
    pin.approves(raw, assertion(input)?)?;
    for field in [
        "operation_id",
        "account_id",
        "assessment_id",
        "host_id",
        "managed_pilot_id",
    ] {
        if plan[field] != accepted[field] {
            return Err(ErrorCode::ApprovalInvalid);
        }
    }
    if plan["operation_id"] != input["operation_id"]
        || plan["plan_sha256"] != accepted_sha256
        || plan["install_pin_sha256"] != pin.digest
        || plan["footprint_sha256"] != footprint_sha256
        || plan["filesystem_uuid"] != accepted["disk"]["filesystem_uuid"]
        || endpoint.is_some_and(|current| {
            plan["endpoint_revision"] != current.revision
                || plan["endpoint_sha256"] != current.sha256
                || plan["hostname"] != current.data["hostname"]
        })
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_may_hold_fractional_sizes() {
        let report = br#"{"disks":[{"size_gib":46.998046875}]}"#;
        assert!(strict_json(report).is_none());
        assert_eq!(
            report_json(report).unwrap()["disks"][0]["size_gib"],
            46.998046875
        );
    }

    #[test]
    fn exact_shared_approvals_and_binding_failures() {
        let vectors: Value = serde_json::from_str(wire!("vectors.json")).unwrap();
        let now = vectors["now_ms"].as_u64().unwrap();
        let spki = hex::decode(vectors["words"]["spki_der_hex"].as_str().unwrap()).unwrap();
        let identity = Identity {
            pilot_id: "fixture-assessment".into(),
            account_id: "fixture-account".into(),
        };
        let console = Url::parse("https://console.example.test").unwrap();
        let raw_pin = wire!("fixtures/pin.json");
        let pin = Pin::read(raw_pin, &sha256(raw_pin), &identity, &console, Some(now)).unwrap();
        assert!(
            Pin::read(
                raw_pin,
                &sha256(raw_pin),
                &identity,
                &console,
                Some(now + 3_600_000)
            )
            .is_err()
        );
        assert!(Pin::read(raw_pin, &sha256(raw_pin), &identity, &console, None).is_ok());
        assert!(Pin::read(raw_pin, &"0".repeat(64), &identity, &console, Some(now)).is_err());
        let other = Url::parse("https://other.example.test").unwrap();
        assert!(Pin::read(raw_pin, &sha256(raw_pin), &identity, &other, Some(now)).is_err());
        let context = Context {
            pin: &pin,
            assessment: &identity,
            spki: &spki,
            console: &console,
            gateway_override: None,
        };
        let response = serde_json::from_str(wire!("fixtures/prepare-result.json")).unwrap();
        let prep = Preparation::from_response(Wire::V1, &response).unwrap();
        assert_eq!(
            words_digest(&spki).unwrap(),
            vectors["words"]["words_sha256"]
        );

        let mut plan: Value = serde_json::from_str(wire!("fixtures/install-plan.json")).unwrap();
        assert!(matches_preparation(&plan, &prep.value));
        plan["internet_enabled"] = json!(false);
        assert!(!matches_preparation(&plan, &prep.value));
        plan["profiles_sha256"] = plan["profiles_off_sha256"].clone();
        assert!(matches_preparation(&plan, &prep.value));

        let apply = request(wire!("fixtures/apply.json").as_bytes()).unwrap();
        let verified = verify_install(Wire::V1, &apply, &prep, &context, now).unwrap();
        assert!(matches!(
            verify_install(Wire::V1, &apply, &prep, &context, now + APPROVAL_MS),
            Err(ErrorCode::ApprovalExpired)
        ));
        for vector in vectors["negative_assertions"].as_array().unwrap() {
            let mut rejected = apply.clone();
            rejected["assertion"] = vector["assertion"].clone();
            if let Some(manifest) = vector.get("manifest") {
                rejected["manifest"] = manifest.clone();
            }
            assert!(
                verify_install(Wire::V1, &rejected, &prep, &context, now).is_err(),
                "{}",
                vector["name"]
            );
        }
        for vector in vectors["wrong_enrollment"].as_array().unwrap() {
            let mut rejected = apply.clone();
            rejected["enrollment"][text(&vector["field"]).unwrap()] = vector["value"].clone();
            assert!(
                verify_install(Wire::V1, &rejected, &prep, &context, now).is_err(),
                "{}",
                vector["field"]
            );
        }

        let remove = request(wire!("fixtures/remove.json").as_bytes()).unwrap();
        let manifest: Value = serde_json::from_str(wire!("fixtures/remove-manifest.json")).unwrap();
        let digest = sha256(wire!("fixtures/install-plan.json"));
        let footprint = text(&manifest["footprint_sha256"]).unwrap();
        assert!(verify_remove(&remove, &verified, &digest, footprint, None, &pin, now).is_ok());
        assert!(
            verify_remove(
                &remove,
                &verified,
                &digest,
                &"a".repeat(64),
                None,
                &pin,
                now
            )
            .is_err()
        );
    }

    #[test]
    fn version_2_approvals_cover_the_address_and_the_ca() {
        let read = |raw: &str| serde_json::from_str::<Value>(raw).unwrap();
        let vectors = read(wire_v2!("vectors.json"));
        let now = vectors["now_ms"].as_u64().unwrap();
        let words = read(wire!("vectors.json"));
        let spki = hex::decode(words["words"]["spki_der_hex"].as_str().unwrap()).unwrap();
        let identity = Identity {
            pilot_id: "fixture-assessment".into(),
            account_id: "fixture-account".into(),
        };
        let console = Url::parse("https://console.example.test").unwrap();
        let raw_pin = wire_v2!("fixtures/pin.json");
        let pin = Pin::read(raw_pin, &sha256(raw_pin), &identity, &console, Some(now)).unwrap();
        let context = Context {
            pin: &pin,
            assessment: &identity,
            spki: &spki,
            console: &console,
            gateway_override: None,
        };
        let response = read(wire_v2!("fixtures/prepare-result.json"));
        let mut prep = Preparation::from_response(Wire::V2, &response).unwrap();
        let apply = read(wire_v2!("fixtures/apply.json"));
        let verified = verify_install(Wire::V2, &apply, &prep, &context, now).unwrap();
        assert!(verify_install(Wire::V1, &apply, &prep, &context, now).is_err());
        let negative = vectors["negative_approvals"].as_array().unwrap();
        assert_eq!(negative.len(), 8);
        for vector in negative {
            let mut rejected = apply.clone();
            rejected["manifest"] = vector["manifest"].clone();
            rejected["assertion"] = vector["assertion"].clone();
            assert!(
                verify_install(Wire::V2, &rejected, &prep, &context, now).is_err(),
                "{}",
                vector["name"]
            );
        }
        let remove = read(wire_v2!("fixtures/remove.json"));
        let manifest = read(wire_v2!("fixtures/remove-manifest.json"));
        let digest = sha256(wire_v2!("fixtures/install-plan.json"));
        let footprint = text(&manifest["footprint_sha256"]).unwrap();
        let removes = |change: &dyn Fn(&mut change::Endpoint)| {
            let mut current = change::Endpoint::first(&verified, &digest);
            change(&mut current);
            verify_remove(
                &remove,
                &verified,
                &digest,
                footprint,
                Some(&current),
                &pin,
                now,
            )
            .is_ok()
        };
        assert!(removes(&|_| {}));
        // It has to name the address in use, also after a change.
        assert!(!removes(&|current| current.revision = 2));
        assert!(!removes(&|current| current.sha256 = "a".repeat(64)));
        assert!(!removes(
            &|current| current.data["hostname"] = json!("p-other.example.test")
        ));
        // The approved values have to be the prepared ones.
        for field in [
            "hostname",
            "addresses",
            "ca_directory",
            "acme_account_spki_sha256",
            "caddy",
        ] {
            let right = prep.value[field].take();
            assert!(
                verify_install(Wire::V2, &apply, &prep, &context, now).is_err(),
                "{field}"
            );
            prep.value[field] = right;
        }
    }

    #[test]
    fn version_2_fixtures_match_what_this_pilot_reads() {
        let read = |raw: &str| serde_json::from_str::<Value>(raw).unwrap();
        let vectors = read(wire_v2!("vectors.json"));
        for (name, raw) in [
            ("prepare", wire_v2!("fixtures/prepare.json")),
            (
                "endpoint-proof-prepared",
                wire_v2!("fixtures/endpoint-proof-prepared.json"),
            ),
            (
                "address-candidates",
                wire_v2!("fixtures/address-candidates.json"),
            ),
        ] {
            assert_eq!(
                vectors["fixture_sha256"][format!("{name}.json")],
                sha256(raw)
            );
            assert!(accepts(Op::HostInstallManaged, raw.as_bytes()), "{name}");
            // Neither version takes the other one's messages.
            assert!(!accepts(Op::HostInstall, raw.as_bytes()), "{name}");
        }
        assert!(!accepts(
            Op::HostInstallManaged,
            wire!("fixtures/prepare.json").as_bytes()
        ));
        let response = read(wire_v2!("fixtures/prepare-result.json"));
        assert!(Preparation::from_response(Wire::V2, &response).is_ok());
        assert!(Preparation::from_response(Wire::V1, &response).is_err());
        for raw in [
            wire_v2!("fixtures/apply.json"),
            wire_v2!("fixtures/remove.json"),
            wire_v2!("fixtures/endpoint-published.json"),
            wire_v2!("fixtures/endpoint-confirm.json"),
        ] {
            assert_eq!(check(Wire::V2, &read(raw)), Ok(()));
            assert!(check(Wire::V1, &read(raw)).is_err());
        }
        for (name, raw) in [
            (
                "endpoint-proof-result",
                wire_v2!("fixtures/endpoint-proof-prepared-result.json"),
            ),
            (
                "endpoint-proof-body",
                wire_v2!("fixtures/endpoint-proof-prepared-body.json"),
            ),
            (
                "address-candidates-result",
                wire_v2!("fixtures/address-candidates-result.json"),
            ),
        ] {
            schema_in(Wire::V2, name, &read(raw)).unwrap();
        }
    }

    #[test]
    fn closed_request_variants() {
        for raw in [
            wire!("fixtures/prepare.json"),
            wire!("fixtures/status.json"),
            wire!("fixtures/stop.json"),
            wire!("fixtures/resume.json"),
            wire!("fixtures/cancel.json"),
        ] {
            assert!(request(raw.as_bytes()).is_ok());
        }
        let vectors: Value = serde_json::from_str(wire!("vectors.json")).unwrap();
        for vector in vectors["invalid_json"].as_array().unwrap() {
            let raw = text(&vector["input"]).unwrap();
            if vector["fixture"] == "pin" {
                assert!(document("pin", raw.as_bytes(), PIN_BYTES).is_err());
            } else {
                assert!(request(raw.as_bytes()).is_err());
            }
        }
        assert!(request(br#"{"verb":"pin"}"#).is_err());
    }
}
