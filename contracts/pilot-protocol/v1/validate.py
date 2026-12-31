"""Validate both Pilot wire versions and the pinned runtime forwarding traces."""
from base64 import urlsafe_b64encode
from hashlib import sha256
import json
import os
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource


HERE = Path(__file__).resolve().parent
V0 = HERE.parent / "v0"
ROOT = HERE.parents[2]


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


pin = read(HERE / "runtime-pin.json")
pinned = {}
for name, item in pin["files"].items():
    content = (ROOT / item["path"]).read_bytes()
    assert sha256(content).hexdigest() == item["sha256"], item["path"]
    pinned[name] = json.loads(content)

pilot = read(HERE / "schema.json")
v0 = {file.name: read(file) for file in V0.glob("*.schema.json")}
registry = Registry()
for schema in (pilot, pinned["schema.json"], *v0.values()):
    Draft202012Validator.check_schema(schema)
    registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))


def validator(schema):
    return Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())


protocol = validator(pilot)
installer = os.environ.get("PAPERPLANES_HOST_OPS_INSTALL")
if installer:
    vectors = read(Path(installer) / "host-upgrade-vectors.json")

    def definition(name):
        return Draft202012Validator({"$ref": pilot["$id"] + "#/$defs/" + name},
                                  registry=registry, format_checker=FormatChecker())

    inbox = definition("HostUpgradeInbox")
    for case in vectors["inbox_cases"]:
        request = {**vectors["inbox_base"], **case["replace"]}
        if "omit" in case:
            del request[case["omit"]]
        valid = inbox.is_valid(request)
        if valid:
            # JSON Schema cannot compare values in independent properties.
            valid = request.get("not_before_ms", 0) < request.get("deadline_ms", 2**53)
        assert valid == case["valid"], case["name"]
    release_vectors = read(Path(installer) / "host-release-statement-vectors.json")
    message = release_vectors["message"]
    protocol.validate(message)
    command = message["command"]
    manifest = json.loads(command["approval"]["manifest"])
    request = {key: value for key, value in manifest.items() if key not in {"purpose", "expires_at_ms"}}
    inbox.validate(dict(request, protocol=2, kind="upgrade", release_statements=command["release_statements"]))
    approval = definition("HostUpgradeApproval")
    for case in vectors["assertion_cases"]:
        sample = {"credential_id": "AA", "authenticator_data": "A" * 50,
                  "client_data_json": "AA", "signature": "AA"}
        sample[case["field"]] = urlsafe_b64encode(bytes(case["bytes"])).decode().rstrip("=")
        assert approval.is_valid({"manifest": "{}", "assertion": sample}) == case["valid"], case

fixtures = read(HERE / "conformance.json")
messages = fixtures["messages"]
for name, message in messages.items():
    errors = list(protocol.iter_errors(message))
    assert not errors, (name, errors)
for item in fixtures["invalid"]:
    assert not protocol.is_valid(item), item

hello, ack = messages["hello"], messages["hello_ack"]
assert hello["runtime_contract_revision"] == pin["revision"]
assert set(ack["capabilities"]) <= set(hello["capabilities"])
assert ack["create_credit"] <= hello["create_credit"]
assert ack["usage_event_credit"] <= hello["usage_event_credit"]
type_caps = ["hosted.types.v1", "hosted.types.sleep.v1"]
protocol.validate({**hello, "capabilities": [*hello["capabilities"], *type_caps]})
protocol.validate({**ack, "capabilities": [*ack["capabilities"], *type_caps]})
assert not protocol.is_valid({**ack, "capabilities": [*ack["capabilities"], type_caps[1]]})
snapshot, delta = messages["inventory_snapshot"], messages["inventory_delta"]
assert snapshot["sequence"] == delta["base_sequence"] == messages["ready"]["inventory_sequence"]
protocol.validate({**snapshot, "operation": {
    "id": "00000000-0000-4000-8000-000000000001", "phase": "succeeded",
    "result": {"phase": "succeeded", "executor_update": "pending"},
}})
assert delta["sequence"] == snapshot["sequence"] + 1

measured = messages["inventory_snapshot_with_capacity"]
assert "hosted.capacity.v1" in hello["capabilities"] and "hosted.capacity.v1" in ack["capabilities"]
assert "capacity" not in snapshot
assert set(measured["capacity"]) == set(measured["headroom"])
assert all(measured["headroom"][key] <= total for key, total in measured["capacity"].items())

v0_messages = read(V0 / "conformance.json")
for message in v0_messages["pilot"] + v0_messages["console"]:
    kind = message["type"].split("_", 1)[0]
    name = "cert-renewal" if kind == "cert" else kind
    validator(v0[f"{name}.schema.json"]).validate(message)
    is_guest = message.get("request", {}).get("op") == "runtime.sandboxes.exec"
    assert protocol.is_valid(message) == (kind != "hello" and not is_guest)


def legacy_allowed(case):
    # Contract policy evaluated after wire negotiation and local target lookup.
    action = case["op"].removeprefix("runtime.sandboxes.")
    if action in {"exec", "files.read", "files.write"}:
        return case["version"] == "v0" and case["enrollment"] == "standalone"
    if action == "delete":
        return case["approval"]
    return case["target"] == "standalone" or action == "get"


for case in fixtures["authorization_cases"]:
    assert legacy_allowed(case) == case["allowed"], case

runtime = pinned["conformance.json"]
for index, sample in enumerate(runtime["samples"]):
    if sample["schema"] == "RevokeAccess":
        request = sample["value"]
        protocol.validate({
            "type": "hosted.request", "session_epoch": 3, "id": f"binding-{index}",
            "op": "runtime.hosted.revoke_access",
            "params": {"request": request, "authorization": "fixture.revocation.signature"},
        })

seen = set()
for case, trace in runtime["cases"].items():
    for index, step in enumerate(trace):
        request = step["request"]
        mapping = fixtures["runtime_forwarding"].get(request["schema"])
        if not mapping:
            assert request["schema"] in {"SessionChallengeRequest", "SessionRequest"}
            continue
        seen.add(request["schema"])
        params = request["value"]
        if mapping["op"] == "runtime.hosted.revoke_access":
            params = {"request": params, "authorization": "fixture.revocation.signature"}
        if mapping["op"] == "runtime.hosted.delete":
            # The runtime may discover local protection after ingress authorized
            # the exact target. It must still refuse the operation.
            protected = step["response"]["value"].get("reason") == "not_found"
            name = "protected_delete_authorization" if protected else "delete_authorization"
            params = {"request": params, "authorization": runtime["signed_examples"][name]}
        if mapping["op"] == "runtime.hosted.create" and "customer_intent" in params.get("binding", {}):
            assert "hosted.customer_binding.v1" in ack["capabilities"]
        frame = {"id": f"{case}-{index}", "op": mapping["op"], "session_epoch": ack["session_epoch"]}
        if case == "lost_reply" and request["schema"] == "Create":
            frame["id"] = "create-1"
        assert mapping["capability"] in ack["capabilities"]
        protocol.validate({"type": "hosted.request", "params": params, **frame})
        result = step["response"]
        if result is None:
            assert messages["lost_reply"]["id"] == frame["id"]
            assert messages["lost_reply"]["dispatch"] == "outcome_unknown"
            continue
        assert result["schema"] == mapping["response_schema"]
        protocol.validate({"type": "hosted.response", "status": "ok", "result": result["value"], **frame})
assert seen == set(fixtures["runtime_forwarding"])

events = [row["value"] for row in runtime["samples"] if row["schema"] == "UsageEvent"]
base = {"session_epoch": ack["session_epoch"], "host_id": hello["host_id"], "incarnation": snapshot["incarnation"]}
batch = {"type": "usage.batch", "events": events, **base}
protocol.validate(batch)
protocol.validate(batch)  # The exact same events can be replayed until acknowledged.
def usage_matches_enrollment(frame):
    return frame["session_epoch"] == ack["session_epoch"] and frame["host_id"] == hello["host_id"] and all(
        event["target"]["host_id"] == hello["host_id"]
        and event["target"]["account_id"] == hello["identity"]["account_id"]
        and event["incarnation"] == frame["incarnation"]
        for event in frame["events"]
    )


assert usage_matches_enrollment(batch)
for conflicting in ({"account_id": "other-account"}, {"host_id": "other-host"}):
    forged_event = {**events[0], "target": {**events[0]["target"], **conflicting}}
    conflicting_batch = {**batch, "events": [forged_event, *events[1:]]}
    protocol.validate(conflicting_batch)
    assert not usage_matches_enrollment(conflicting_batch)
assert [event["event_sequence"] for event in events] == list(range(1, len(events) + 1))
assert len(events) <= ack["usage_event_credit"]
usage_ack = messages["usage_ack"]
assert usage_ack["through_sequence"] == events[-1]["event_sequence"]
assert usage_ack["credit"] <= ack["usage_event_credit"]
assert messages["usage_gap"]["first_unavailable_sequence"] == usage_ack["through_sequence"] + 1
