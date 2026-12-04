"""Validate both Pilot wire versions and the pinned runtime forwarding traces."""
from hashlib import sha256
import json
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
snapshot, delta = messages["inventory_snapshot"], messages["inventory_delta"]
assert snapshot["sequence"] == delta["base_sequence"] == messages["ready"]["inventory_sequence"]
assert delta["sequence"] == snapshot["sequence"] + 1

v0_messages = read(V0 / "conformance.json")
for message in v0_messages["pilot"] + v0_messages["console"]:
    kind = message["type"].split("_", 1)[0]
    name = "cert-renewal" if kind == "cert" else kind
    validator(v0[f"{name}.schema.json"]).validate(message)
    is_guest = message.get("request", {}).get("op") == "runtime.sandboxes.exec"
    assert protocol.is_valid(message) == (kind != "hello" and not is_guest)

runtime = pinned["conformance.json"]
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
        if mapping["op"] == "runtime.hosted.delete":
            # This fixture's protected target is rejected before the ingress can
            # issue an authorization. Only valid delete requests are forwarded.
            if step["response"]["value"].get("reason") == "not_found":
                continue
            params = {"request": params, "authorization": runtime["signed_examples"]["delete_authorization"]}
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
assert all(
    event["target"]["host_id"] == hello["host_id"]
    and event["target"]["account_id"] == hello["identity"]["account_id"]
    and event["incarnation"] == snapshot["incarnation"]
    for event in events
)
assert [event["event_sequence"] for event in events] == list(range(1, len(events) + 1))
assert len(events) <= ack["usage_event_credit"]
usage_ack = messages["usage_ack"]
assert usage_ack["through_sequence"] == events[-1]["event_sequence"]
assert usage_ack["credit"] <= ack["usage_event_credit"]
assert messages["usage_gap"]["first_unavailable_sequence"] == usage_ack["through_sequence"] + 1
