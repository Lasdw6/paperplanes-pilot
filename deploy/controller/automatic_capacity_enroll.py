"""Enroll an extra server the way the main server was enrolled: same attestation, same channel, same installer.

The server gets its own host ID, address and keys. The approved plan stands in for the Terraform operation.
"""
import json
from pathlib import Path
import sys
import tempfile
import threading

from automatic_capacity_plan import canonical, parse
from elastic_receipt import decode
from fleet_gate import PILOT, digest, run, write
from fleet_host import Host


def extra_host_id(name, attempt_id):
    """New for every server, because a retired server ID never comes back."""
    return f"{name}-x{attempt_id[:8]}"


def extra_gate(gate, plan, attempt_id):
    """The manager's own settings, limited to this one server."""
    deployment = gate["deployment"]
    if deployment["endpoint"]["mode"] != "public":
        raise ValueError("an extra server needs a public endpoint")
    kind, slot = plan["server"]["instance_type"], plan["slot"]
    return {**{key: value for key, value in gate.items() if key != "sandbox_backup"},
            "host_id": extra_host_id(deployment["name"], attempt_id),
            "aws_guard": {**gate["aws_guard"], "instance_types": [kind]},
            "deployment": {**deployment, "instance_type": kind, "virtualization": "nested", "purchase": "on-demand",
                           "max_sandboxes": plan["server"]["sandboxes"], "ami_id": slot["image_id"],
                           "endpoint": {**deployment["endpoint"], "hostname": slot["hostname"]}}}


class ExtraHost(Host):
    def __init__(self, gate, config, plan, attempt, folder):
        self.main_host = gate["host_id"]
        super().__init__(extra_gate(gate, plan, attempt["id"]), config, caller="automatic-capacity")
        self.cache = folder / "host-enrollment.json"

    def trust(self):
        """The main server's approved document, with this server's own ID, address and size."""
        main = json.loads(Path(self.config["trust_file"]).read_bytes())
        if main["account_id"] != self.gate["account_id"] or main["host_id"] != self.main_host:
            raise ValueError("the main server's trust is outside the installation")
        zone = self.deployment["availability_zones"][0]
        document = {**main, "host_id": self.gate["host_id"], "max_sandboxes": self.deployment["max_sandboxes"],
                    "data_origin": "https://" + self.deployment["endpoint"]["hostname"],
                    "placement": {**main["placement"], "zone": zone}}
        raw = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with tempfile.NamedTemporaryFile(dir=self.cache.parent) as local:
            local.write(raw.encode())
            local.flush()
            run(PILOT, "check-hosted-enrollment", "--trust", local.name, "--account-id", self.gate["account_id"],
                "--sha256", digest(raw), timeout=5)
        return raw, None

    def wait_for_launch_evidence(self, context):
        """The manager's journal and the server's signed AWS identity take the place of the launch log."""

    def record_enrollment(self, operation, context, instance_id):
        """The journal already keeps this server until it has ended."""


class Servers:
    """`Worker` asks again and again, and one enrollment works in the background. A restart continues it."""

    def __init__(self, gate, config, private, *, network, plans, host=ExtraHost):
        self.gate, self.config, self.private = gate, config, Path(private)
        self.network, self.plans, self.host = network, plans, host
        self.working = None

    def enroll(self, attempt):
        folder = self.private / ("extra-" + attempt["id"])
        done = folder / "enrolled.json"
        if done.exists():
            return json.loads(done.read_bytes())
        if self.working is None or not self.working.is_alive():
            self.working = threading.Thread(target=self.attempt, args=(dict(attempt), folder), daemon=True)
            self.working.start()
        return None

    def attempt(self, attempt, folder):
        try:
            self.work(attempt, folder)
        except Exception as error:
            # The next question from the worker continues. Only the kind goes to the log, like every other step.
            print(canonical({"event": "extra_server_enrollment_failed", "kind": type(error).__name__}),
                  file=sys.stderr, flush=True)

    def work(self, attempt, folder):
        exact = self.plans(attempt["revision"])
        plan = parse(exact)
        folder.mkdir(mode=0o700, exist_ok=True)
        host = self.host(self.gate, self.config, plan, attempt, folder)
        origin = "https://" + plan["slot"]["hostname"]
        handoff = folder / "handoff.json"
        write(handoff, {
            "account_id": host.account, "region": host.region, "installation": host.name,
            "pilot_host_id": host.gate["host_id"], "operation_id": attempt["id"], "manifest_sha256": digest(exact),
            "revision": plan["revision"], "endpoint": {"mode": "public", "data_origin": origin},
            "enrollment": {"build_digest": host.deployment["build_digest"]},
            "host": {"instance_id": attempt["instance"]}, "network": self.network()})
        host.enroll(handoff, verify_only=True)
        key = host.remote(attempt["instance"], "receipt-key", json.loads(host.cache.read_bytes())["host_key"])
        if (key["issuer"] != origin or set(key["key"]) != {"kid", "x", "y"}
                or any(len(decode(key["key"][half])) != 32 for half in "xy")):
            raise ValueError("the extra server returned another receipt key")
        write(folder / "enrolled.json", {"host_id": host.gate["host_id"], "issuer": origin, "key": key["key"]})
