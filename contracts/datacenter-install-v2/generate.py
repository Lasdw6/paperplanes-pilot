#!/usr/bin/env python3
"""Writes the v2 schemas, exact-byte fixtures and vectors. Run it from any folder.

The v1 folder is only read. Every key here is a public test key. The output is the
same on every run, so `git diff --exit-code` after a run shows whether it is current.
"""

import base64
import copy
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parent
V1 = HERE.parent / "datacenter-install-v1"
NOW = 1798646400000
HOSTNAME = "p-0123456789abcdef0123456789abcdef.run.paperplanes.sh"
NEXT_HOSTNAME = "p-fedcba9876543210fedcba9876543210.run.paperplanes.sh"
# Documentation addresses are not globally routable, so the fixtures use real public ones.
ADDRESSES = ["9.9.9.9", "2620:fe::fe"]
NEXT_ADDRESSES = ["149.112.112.112"]
STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"
ACCOUNT_URL = "https://acme-staging-v02.api.letsencrypt.org/acme/acct/123456789"

SHA = {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
UUID = {"type": "string", "minLength": 36, "maxLength": 36,
        "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"}
ID = {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]*$"}
INTEGER = {"type": "integer", "minimum": 1, "maximum": 9007199254740991}
MANAGED_NAME = {"type": "string", "minLength": 53, "maxLength": 53,
                "pattern": "^p-[0-9a-f]{32}\\.run\\.paperplanes\\.sh$"}
MANAGED_ADDRESSES = {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": True,
                     "items": {"type": "string", "minLength": 2, "maxLength": 39, "pattern": "^[0-9a-f:.]+$"}}
CA = {"type": "string", "minLength": 9, "maxLength": 256, "pattern": "^https://[a-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9/._-]*$"}
CADDY = {"type": "object", "additionalProperties": False, "required": ["version", "archive_sha256"], "properties": {
    "version": {"type": "string", "minLength": 5, "maxLength": 32, "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$"},
    "archive_sha256": SHA}}
B64 = {"type": "string", "minLength": 2, "pattern": "^[A-Za-z0-9_-]+$"}
STATUS_ERRORS = ["address_unreachable", "address_wrong_host", "dns_pending", "dns_conflict", "acme_rate_limited"]


def nullable(schema):
    return {"oneOf": [schema, {"type": "null"}]}


def closed(properties, optional=()):
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": properties,
            "required": [name for name in properties if name not in optional], "additionalProperties": False}


def read(name):
    return json.loads((V1 / name).read_text(encoding="utf-8"))


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def sha(value):
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def b64(value):
    return base64.urlsafe_b64encode(value.encode() if isinstance(value, str) else value).rstrip(b"=").decode()


def unb64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def raw_public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def test_key(name):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"paperplanes fixture {name}".encode()).digest())


PASSKEY = test_key("passkey")
AUTHORITY = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(
    json.loads((HERE.parent / "pilot-protocol/v1/authority-proof.json").read_text())["test_seed"]))


def assertion(manifest, credential, rp_id, origin, key=PASSKEY, flags=5):
    client = compact({"type": "webauthn.get", "challenge": b64(hashlib.sha256(manifest.encode()).digest()),
                      "origin": origin, "crossOrigin": False})
    data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + bytes(4)
    signature = key.sign(data + hashlib.sha256(client.encode()).digest())
    return {"credential_id": credential, "authenticator_data": b64(data), "client_data_json": b64(client),
            "signature": b64(signature)}


def signed_proof(body, request_id, issued_at):
    text = "\n".join(["paperplanes.host-authority.v1", "POST", "/authorize/datacenter-endpoint", sha(body),
                      request_id, str(issued_at)])
    return {"request_id": request_id, "issued_at": issued_at, "body": body, "signature": b64(AUTHORITY.sign(text.encode()))}


def schemas():
    own = {"type": "object", "additionalProperties": False, "required": ["mode", "hostname", "addresses", "acme"],
           "properties": read("install-plan.schema.json")["properties"]["data"]["properties"]}
    managed = {"type": "object", "additionalProperties": False, "properties": {
        "mode": {"const": "managed_public"}, "hostname": MANAGED_NAME, "addresses": MANAGED_ADDRESSES,
        "acme": {"const": "tls_alpn_01"}, "ca_directory": CA, "acme_account_spki_sha256": SHA,
        "reachability_sha256": SHA}}
    managed["required"] = list(managed["properties"])
    out = {}

    prepare = read("prepare.schema.json")
    prepare["properties"].update(data_mode={"const": "managed_public"}, hostname=MANAGED_NAME, addresses=MANAGED_ADDRESSES)
    prepare["required"] += ["hostname", "addresses"]
    out["prepare"] = prepare

    prep = read("prep.schema.json")
    prep["properties"]["schema"] = {"const": "paperplanes.datacenter-install-prep.v2"}
    prep["properties"]["data_mode"] = {"const": "managed_public"}
    del prep["properties"]["certificate_files_ready"]
    prep["required"].remove("certificate_files_ready")
    added = {"hostname": MANAGED_NAME, "addresses": MANAGED_ADDRESSES, "ca_directory": CA,
             "acme_account_spki_sha256": SHA, "tls_proof_spki_sha256": SHA, "caddy": CADDY}
    prep["properties"].update(added)
    prep["required"] += list(added)
    out["prep"] = prep

    plan = read("install-plan.schema.json")
    plan["properties"]["schema"] = {"const": "paperplanes.datacenter-install-plan.v2"}
    plan["properties"]["data"] = managed
    plan["properties"]["caddy"] = CADDY
    plan["required"].append("caddy")
    out["install-plan"] = plan

    out["address-candidates"] = closed({"verb": {"const": "address-candidates"}})
    family = closed({"address": nullable({"type": "string", "minLength": 2, "maxLength": 39, "pattern": "^[0-9a-f:.]+$"}),
                     "reason": {"enum": ["found", "none", "several", "private"]}})
    del family["$schema"]
    out["address-candidates-result"] = closed({"ipv4": family, "ipv6": family})

    proof = {"operation_id": UUID, "revision": INTEGER, "nonce": SHA, "expires_at_ms": INTEGER}
    out["endpoint-proof"] = closed({"verb": {"const": "endpoint-proof"}, **proof})
    out["endpoint-proof-result"] = closed({
        "request_id": UUID, "issued_at": INTEGER, "body": {"type": "string", "minLength": 2, "maxLength": 4096},
        "signature": {**B64, "minLength": 86, "maxLength": 86}})
    out["endpoint-proof-body"] = closed({
        "account_id": ID, "host_id": nullable(ID), "pilot_id": ID, "operation_id": UUID, "revision": INTEGER,
        "plan_sha256": SHA, "session_nonce": nullable({**B64, "maxLength": 128, "minLength": 1}), "nonce": SHA,
        "expires_at_ms": INTEGER, "hostname": MANAGED_NAME, "addresses": MANAGED_ADDRESSES,
        "served_spki_sha256": SHA, "cert_not_after_ms": nullable(INTEGER),
        "acme_account_url": nullable({"type": "string", "minLength": 12, "maxLength": 512, "pattern": "^https://[!-~]+$"}),
        "phase": {"enum": ["prepared", "accepted", "issued", "active"]}})

    status = read("status-result.schema.json")
    steps = status["properties"]["step"]["enum"]
    at = steps.index("check_disk")
    steps[at:at] = ["publishing_dns", "issuing_certificate", "checking_https"]
    steps.insert(steps.index("stage_artifacts"), "checking_address")
    status["properties"]["error_code"]["enum"] += STATUS_ERRORS
    status["properties"]["retry_at_ms"] = INTEGER
    certificate = closed({"not_after_ms": INTEGER, "trusted": {"type": "boolean"},
                          "renewal_error": nullable({"enum": ["acme_rate_limited", "dns_conflict", "address_unreachable", "tls_invalid"]})})
    del certificate["$schema"]
    status["properties"]["certificate"] = certificate
    status["properties"]["endpoint_revision"] = INTEGER
    status["properties"]["endpoint_sha256"] = SHA
    out["status-result"] = status

    evidence = read("activation-evidence.schema.json")
    evidence["properties"]["schema"] = {"const": "paperplanes.datacenter-activation.v2"}
    claims = read("activation-ack-claims.schema.json")
    for document in (evidence, claims):
        added = {"endpoint_revision": INTEGER, "endpoint_sha256": SHA, "https_proof_sha256": SHA}
        document["properties"].update(added)
        document["required"] += list(added)
    out["activation-evidence"] = evidence
    out["activation-ack-claims"] = claims

    remove = read("remove-manifest.schema.json")
    remove["properties"]["schema"] = {"const": "datacenter-remove.v2"}
    added = {"endpoint_revision": INTEGER, "endpoint_sha256": SHA, "hostname": MANAGED_NAME}
    remove["properties"].update(added)
    remove["required"] += list(added)
    out["remove-manifest"] = remove

    data = {"oneOf": [own, managed]}
    base = {"operation_id": UUID, "install_operation_id": UUID, "account_id": ID, "host_id": ID, "managed_pilot_id": ID,
            "base_revision": INTEGER, "base_sha256": SHA, "revision": INTEGER}
    host_name = {"type": "string", "minLength": 1, "maxLength": 253, "pattern": "^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$"}
    selection = {"data_mode": {"enum": ["managed_public", "own_certificate"]}, "hostname": host_name,
                 "addresses": own["properties"]["addresses"]}
    out["endpoint-prepare"] = closed({"operation_id": UUID, "base_revision": INTEGER, "base_sha256": SHA, **selection})
    out["endpoint-prep"] = closed({
        "schema": {"const": "paperplanes.datacenter-endpoint-prep.v1"}, **base, **selection,
        "ca_directory": nullable(CA), "acme_account_spki_sha256": nullable(SHA), "served_spki_sha256": SHA})
    out["endpoint-change"] = closed({
        "schema": {"const": "paperplanes.datacenter-endpoint-change.v1"}, **base,
        "purpose": {"enum": ["address_change", "own_to_managed", "managed_to_own"]},
        "install_plan_sha256": SHA, "install_pin_sha256": SHA, "prep_sha256": SHA, "previous": data, "next": data,
        "previous_hosted_trust_sha256": SHA, "hosted_trust_sha256": SHA, "issued_at_ms": INTEGER, "accept_by_ms": INTEGER})
    apply = read("apply.schema.json")["properties"]
    out["endpoint-apply"] = closed({
        "operation_id": UUID, "manifest": {"type": "string", "minLength": 2, "maxLength": 8192},
        "assertion": apply["assertion"], "hosted_trust_bytes": nullable({**B64, "maxLength": 131072})})
    out["endpoint-status"] = closed({"operation_id": UUID})
    out["endpoint-status-result"] = closed({
        "operation_id": UUID, "seq": INTEGER, "revision": INTEGER, "manifest_sha256": nullable(SHA),
        "phase": {"enum": ["prepared", "accepted", "applying", "active", "restoring", "restored", "operator_recovery", "cancelled"]},
        "error_code": {"enum": STATUS_ERRORS + ["tls_invalid", "https_unreachable", "workloads_active", "local_recovery_required"]},
        "retry_at_ms": INTEGER}, optional=("error_code", "retry_at_ms"))
    # The v0 envelope and these messages do not change. The files are copies, so one folder is enough to build from.
    for name in ("apply", "status", "stop", "resume", "cancel", "remove", "prepare-result"):
        out[name] = read(f"{name}.schema.json")
    out["request"] = {"$schema": "https://json-schema.org/draft/2020-12/schema", "oneOf": [
        {"$ref": f"{name}.schema.json"} for name in
        ("address-candidates", "prepare", "endpoint-proof", "apply", "status", "stop", "resume", "cancel", "remove")]}
    return out


def fixtures():
    out = {}
    old_plan = read("fixtures/install-plan.json")
    old_apply = read("fixtures/apply.json")
    operation = "5b0c3f0e-4d3a-4f0c-9b1e-2f6a7c8d9e01"

    pin = read("fixtures/pin.json")
    # COSE OKP key with EdDSA and Ed25519, the same shape as the v1 pin.
    pin["public_key_cose"] = b64(bytes.fromhex("a4010103272006215820") + raw_public(PASSKEY))
    out["pin"] = compact(pin)
    sign = lambda manifest, **change: assertion(manifest, pin["credential_id"], pin["rp_id"], pin["console_origin"], **change)

    out["address-candidates"] = compact({"verb": "address-candidates"})
    out["address-candidates-result"] = compact({"ipv4": {"address": ADDRESSES[0], "reason": "found"},
                                                "ipv6": {"address": None, "reason": "several"}})
    prep = read("fixtures/prep.json")
    del prep["certificate_files_ready"]
    account_spki = sha("fixture ACME account key")
    proof_spki = sha("fixture address proof key")
    caddy = {"version": "2.11.9", "archive_sha256": "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb"}
    prep.update(schema="paperplanes.datacenter-install-prep.v2", operation_id=operation, data_mode="managed_public",
                hostname=HOSTNAME, addresses=ADDRESSES, ca_directory=STAGING, acme_account_spki_sha256=account_spki,
                tls_proof_spki_sha256=proof_spki, caddy=caddy, authority_pubkey=raw_public(AUTHORITY).hex())
    out["prep"] = compact(prep)
    out["prepare"] = compact({"verb": "prepare", "operation_id": operation, "catalog_sha256": prep["catalog_sha256"],
                              "data_mode": "managed_public", "hostname": HOSTNAME, "addresses": ADDRESSES})
    result = read("fixtures/prepare-result.json")
    result.update(prep_bytes=b64(out["prep"]), authority_pubkey=prep["authority_pubkey"])
    out["prepare-result"] = compact(result)

    def proof(name, request, **fields):
        nonce, expires = sha(f"fixture nonce {name}"), NOW + 30_000
        body = {"account_id": prep["account_id"], "host_id": None, "pilot_id": prep["assessment_id"],
                "operation_id": operation, "revision": 1, "plan_sha256": sha(out["prep"]), "session_nonce": None,
                "nonce": nonce, "expires_at_ms": expires, "hostname": HOSTNAME, "addresses": ADDRESSES,
                "served_spki_sha256": proof_spki, "cert_not_after_ms": None, "acme_account_url": None,
                "phase": "prepared", **fields}
        out[f"endpoint-proof-{name}"] = compact({"verb": "endpoint-proof", "operation_id": body["operation_id"],
                                                 "revision": body["revision"], "nonce": nonce, "expires_at_ms": expires})
        out[f"endpoint-proof-{name}-body"] = compact(body)
        out[f"endpoint-proof-{name}-result"] = compact(signed_proof(compact(body), request, NOW // 1000 + 1))

    proof("prepared", "0d4b2c1e-8c55-4a53-8f0e-6f1d0f5f7a10")
    trust = read("fixtures/hosted-trust.json")
    trust["data_origin"] = f"https://{HOSTNAME}"
    out["hosted-trust"] = compact(trust)

    plan = copy.deepcopy(old_plan)
    plan.update(schema="paperplanes.datacenter-install-plan.v2", operation_id=operation, prep_sha256=sha(out["prep"]),
                install_pin_sha256=sha(out["pin"]), hosted_trust_sha256=sha(out["hosted-trust"]),
                authority_pubkey=prep["authority_pubkey"], caddy=caddy, data={
                    "mode": "managed_public", "hostname": HOSTNAME, "addresses": ADDRESSES, "acme": "tls_alpn_01",
                    "ca_directory": STAGING, "acme_account_spki_sha256": account_spki,
                    "reachability_sha256": sha(out["endpoint-proof-prepared-body"])})
    out["install-plan"] = compact(plan)
    digest = sha(out["install-plan"])
    out["apply"] = compact({"verb": "apply", "operation_id": operation, "manifest": out["install-plan"],
                            "assertion": sign(out["install-plan"]),
                            "enrollment": {**old_apply["enrollment"], "hosted_trust_bytes": b64(out["hosted-trust"])}})
    proof("accepted", "4f1d7c1a-52f5-4b6f-9b59-0d3f7f4c2b11", host_id=plan["host_id"], plan_sha256=digest,
          acme_account_url=ACCOUNT_URL, phase="accepted")
    out["status-waiting"] = compact({"operation_id": operation, "plan_sha256": digest, "seq": 5, "phase": "staging",
                                     "step": "publishing_dns", "error_code": "dns_pending", "retry_at_ms": NOW + 60_000,
                                     "counts": {"installed_packages": len(plan["packages"]), "active_sandboxes": 0},
                                     "endpoint_revision": 1, "endpoint_sha256": digest})

    completion = read("fixtures/local-completion.json")
    completion.update(operation_id=operation, canary_id=operation, plan_sha256=digest)
    out["local-completion"] = compact(completion)
    evidence = read("fixtures/activation-evidence.json")
    evidence.update(schema="paperplanes.datacenter-activation.v2", operation_id=operation, plan_sha256=digest,
                    completion_bytes=b64(out["local-completion"]), endpoint_revision=1, endpoint_sha256=digest,
                    https_proof_sha256=sha("fixture HTTPS evidence"))
    out["activation-evidence"] = compact(evidence)
    claims = read("fixtures/activation-ack-claims.json")
    claims.update(operation_id=operation, plan_sha256=digest, completion_sha256=sha(out["local-completion"]),
                  endpoint_revision=1, endpoint_sha256=digest, https_proof_sha256=evidence["https_proof_sha256"])
    out["activation-ack-claims"] = compact(claims)
    session = evidence["session_nonce"]
    proof("active", "7a2f8a6e-0c0b-4f73-9d4a-3a5c8e1f6d12", host_id=plan["host_id"], pilot_id=plan["managed_pilot_id"],
          plan_sha256=digest, session_nonce=session, served_spki_sha256=sha("fixture serving key"),
          cert_not_after_ms=NOW + 90 * 86_400_000, acme_account_url=ACCOUNT_URL, phase="active")

    remove = read("fixtures/remove-manifest.json")
    remove.update(schema="datacenter-remove.v2", operation_id=operation, plan_sha256=digest,
                  install_pin_sha256=plan["install_pin_sha256"], endpoint_revision=1, endpoint_sha256=digest, hostname=HOSTNAME)
    out["remove-manifest"] = compact(remove)
    out["remove"] = compact({"verb": "remove", "operation_id": operation, "manifest": out["remove-manifest"],
                             "assertion": sign(out["remove-manifest"])})

    change_id = "c1a4e0b7-6b0d-4c58-a0c9-8d2b7e5f4a13"
    base = {"operation_id": change_id, "install_operation_id": operation, "account_id": plan["account_id"],
            "host_id": plan["host_id"], "managed_pilot_id": plan["managed_pilot_id"], "base_revision": 1,
            "base_sha256": digest, "revision": 2}
    selection = {"data_mode": "managed_public", "hostname": HOSTNAME, "addresses": NEXT_ADDRESSES}
    out["endpoint-prepare"] = compact({"operation_id": change_id, "base_revision": 1, "base_sha256": digest, **selection})
    out["endpoint-prep"] = compact({"schema": "paperplanes.datacenter-endpoint-prep.v1", **base, **selection,
                                    "ca_directory": STAGING, "acme_account_spki_sha256": account_spki,
                                    "served_spki_sha256": sha("fixture serving key")})
    proof("change", "b8f0c7d4-7f0a-45a1-8a41-5b9e2d6c3e14", host_id=plan["host_id"], pilot_id=plan["managed_pilot_id"],
          operation_id=change_id, revision=2, plan_sha256=sha(out["endpoint-prep"]), session_nonce=session,
          addresses=NEXT_ADDRESSES, served_spki_sha256=sha("fixture serving key"),
          cert_not_after_ms=NOW + 90 * 86_400_000, acme_account_url=ACCOUNT_URL, phase="prepared")
    trust_sha = plan["hosted_trust_sha256"]
    change = {"schema": "paperplanes.datacenter-endpoint-change.v1", **base, "purpose": "address_change",
              "install_plan_sha256": digest, "install_pin_sha256": plan["install_pin_sha256"],
              "prep_sha256": sha(out["endpoint-prep"]), "previous": plan["data"],
              "next": {**plan["data"], "addresses": NEXT_ADDRESSES,
                       "reachability_sha256": sha(out["endpoint-proof-change-body"])},
              "previous_hosted_trust_sha256": trust_sha, "hosted_trust_sha256": trust_sha,
              "issued_at_ms": NOW, "accept_by_ms": NOW + 240_000}
    out["endpoint-change"] = compact(change)
    out["endpoint-apply"] = compact({"operation_id": change_id, "manifest": out["endpoint-change"],
                                     "assertion": sign(out["endpoint-change"]), "hosted_trust_bytes": None})
    out["endpoint-status"] = compact({"operation_id": change_id})
    out["endpoint-status-result"] = compact({"operation_id": change_id, "seq": 4, "revision": 2,
                                             "manifest_sha256": sha(out["endpoint-change"]), "phase": "active"})
    hosted = lambda kind, name, id: compact({
        "type": "host.operation.request.v2", "account_id": plan["account_id"], "host_id": plan["host_id"],
        "session_epoch": 1, "command": {"kind": kind, "id": id, "params": json.loads(out[name])}})
    out["hosted-endpoint-proof"] = hosted("datacenter_endpoint_proof", "endpoint-proof-active", "7a2f8a6e-0c0b-4f73-9d4a-3a5c8e1f6d12")
    out["hosted-endpoint-prepare"] = hosted("datacenter_endpoint_prepare", "endpoint-prepare", "d3b0f1a2-1c2d-4e3f-8a4b-5c6d7e8f9a15")
    out["hosted-endpoint-apply"] = hosted("datacenter_endpoint_apply", "endpoint-apply", "e4c1a2b3-2d3e-4f4a-9b5c-6d7e8f9a0b16")
    out["hosted-endpoint-status"] = hosted("datacenter_endpoint_status", "endpoint-status", "f5d2b3c4-3e4f-4a5b-8c6d-7e8f9a0b1c17")

    changed = compact({**plan, "data": {**plan["data"], "addresses": NEXT_ADDRESSES}})
    production = compact({**plan, "data": {**plan["data"], "ca_directory": STAGING.replace("-staging", "")}})
    vectors = {
        "now_ms": NOW, "authority_test_seed": AUTHORITY.private_bytes_raw().hex(), "passkey_test_seed": PASSKEY.private_bytes_raw().hex(),
        "caa": [f"0 issue \"letsencrypt.org; accounturi={ACCOUNT_URL}; validationmethods=tls-alpn-01\"", "0 issuewild \";\""],
        "negative_approvals": [
            {"name": "changed_address", "manifest": changed, "assertion": sign(out["install-plan"])},
            {"name": "signed_other_address", "manifest": changed, "assertion": sign(changed)},
            {"name": "signed_production_ca", "manifest": production, "assertion": sign(production)},
            {"name": "other_key", "manifest": out["install-plan"], "assertion": sign(out["install-plan"], key=test_key("other"))},
            {"name": "no_user_verification", "manifest": out["install-plan"], "assertion": sign(out["install-plan"], flags=1)},
            {"name": "remove_approval", "manifest": out["install-plan"], "assertion": sign(out["remove-manifest"])}],
        "refused_addresses": [
            [], ["10.0.0.1"], ["100.64.0.1"], ["127.0.0.1"], ["169.254.1.1"], ["172.16.0.1"], ["192.0.0.9"], ["192.0.2.1"],
            ["192.88.99.1"], ["192.168.0.1"], ["198.18.0.1"], ["198.51.100.7"], ["203.0.113.7"], ["224.0.0.1"], ["240.0.0.1"],
            ["255.255.255.255"], ["0.0.0.0"], ["::"], ["::1"], ["::ffff:9.9.9.9"], ["64:ff9b::909:909"], ["100::1"],
            ["2001:4:112::1"], ["2001:db8::1"], ["2002:909:909::1"], ["3fff::1"], ["5f00::1"], ["fc00::1"], ["fe80::1"], ["ff02::1"],
            ["2620:fe::fe", "9.9.9.9"], ["9.9.9.9", "9.9.9.10"], ["2620:fe::fe", "2620:fe::9"], ["9.9.9.9", "9.9.9.9"],
            ["09.9.9.9"], ["2620:FE::FE"], ["2620:fe:0::fe"], ["9.9.9.9:443"]],
        "accepted_addresses": [["9.9.9.9"], ["2620:fe::fe"], ["9.9.9.9", "2620:fe::fe"]],
        "fixture_sha256": {f"{name}.json": sha(text) for name, text in sorted(out.items())}}
    return out, vectors


def main():
    from jsonschema import Draft202012Validator
    documents = schemas()
    made, vectors = fixtures()
    same = {"status-waiting": "status-result"}
    for name, text in made.items():
        base = same.get(name, name)
        if name.startswith("endpoint-proof-"):
            suffix = next((part for part in ("body", "result") if name.endswith(f"-{part}")), None)
            base = f"endpoint-proof-{suffix}" if suffix else "endpoint-proof"
        if base in documents:
            Draft202012Validator(documents[base]).validate(json.loads(text))
        elif base not in ("pin", "hosted-trust", "local-completion") and not base.startswith("hosted-"):
            raise SystemExit(f"{name} has no schema")
    for name, schema in documents.items():
        Draft202012Validator.check_schema(schema)
        (HERE / f"{name}.schema.json").write_bytes((json.dumps(schema, indent=2) + "\n").encode())
    (HERE / "fixtures").mkdir(exist_ok=True)
    for name, text in made.items():
        (HERE / "fixtures" / f"{name}.json").write_bytes(text.encode())
    (HERE / "vectors.json").write_bytes((json.dumps(vectors, indent=2) + "\n").encode())


if __name__ == "__main__":
    main()
