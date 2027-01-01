import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import automatic_capacity_enroll as enroll
import fleet_host_remote
from automatic_capacity_plan import parse
from test_automatic_capacity import EXACT

PLAN, KIND = parse(EXACT), "c8i.2xlarge"
ATTEMPT = {"id": "30100000-0000-4000-8000-00000000000a", "revision": 1, "instance": "i-00000000000000009"}
MAIN = {"account_id": "alice", "host_id": "ppr-main", "data_origin": "https://main.example.net", "max_sandboxes": 32,
        "placement": {"region": "us-east-2", "zone": "us-east-2a", "labels": {}}, "profiles": [{"profile_id": "agent"}]}


class EnrollTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "trust.json").write_text(json.dumps(MAIN))
        self.gate = {
            "account_id": "alice", "host_id": "ppr-main", "pilot_id": "p", "sandbox_backup": {"bucket": "b"},
            "aws_home": folder.name, "passkeys": "/none", "release_signing_keys": [],
            "aws_guard": {"instance_types": ["m8i.8xlarge"], "max_hosts": 1, "log_group": "x"},
            "deployment": {"name": "ppr-main", "owner": "alice", "account_id": "123456789012", "region": "us-east-2",
                           "instance_type": "m8i.8xlarge", "virtualization": "nested", "purchase": "spot",
                           "max_sandboxes": 32, "availability_zones": ["us-east-2a", "us-east-2b"], "build_digest": "d",
                           "endpoint": {"mode": "public", "hostname": "main.example.net"}}}
        self.config = {"profile": "host", "trust_file": str(self.folder / "trust.json"),
                       "session_arn_prefix": "arn:aws:sts::123456789012:assumed-role/host", "gateway_url": "https://console.example"}
        self.sent, self.failures, self.issuer = [], [], "https://" + PLAN["slot"]["hostname"]
        patches = (
            patch.object(enroll.ExtraHost, "aws", lambda host, *args: {
                "Account": "123456789012", "Arn": self.config["session_arn_prefix"] + "/x"}),
            patch.object(enroll.ExtraHost, "instance", lambda host, name: {
                "InstanceType": KIND, "Placement": {"AvailabilityZone": "us-east-2a"}}),
            patch.object(enroll.ExtraHost, "ssm", lambda host, *args: (
                "csr\n-----END CERTIFICATE REQUEST-----\nssh-ed25519 " + "A" * 60 + " root\n")),
            patch.object(enroll.ExtraHost, "remote", self.remote), patch.object(enroll.ExtraHost, "api", self.api),
            patch.object(enroll.ExtraHost, "host_operations", lambda host: {}), patch.object(enroll, "run", self.check),
            patch("sys.stderr"),
            patch("fleet_host.check_endpoint"), patch("fleet_host.time.sleep"))
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def check(self, *args, **options):
        path, account, sha = args[3], args[5], args[7]
        self.assertEqual((account, hashlib.sha256(Path(path).read_bytes()).hexdigest()), ("alice", sha))

    def remote(self, instance, action, key, payload=None, **options):
        self.assertEqual(instance, ATTEMPT["instance"])
        self.sent.append((action, payload))
        if action == "enroll":
            return {"verified": True}
        half = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
        return {"enrollment-attestation": {"authority_public_key": "c" * 64}, "activation-sign": {"signature": "s"},
                "receipt-key": {"issuer": self.issuer, "key": {"kid": "k", "x": half, "y": half}},
                }.get(action, {"verified": True, "seconds": 1})

    def api(self, action, context, **fields):
        self.sent.append((action, {**{key: context[key] for key in ("operation_id", "manifest_sha256", "instance_id")}, **fields}))
        if self.failures and self.failures[0] == action:
            self.failures.pop(0)
            raise ValueError("manager stopped here")
        return {"enrollment-status": {"enrollment": None}, "enrollment-nonce": {"nonce": "b" * 64},
                "enroll": {"pilot_id": ATTEMPT["id"], "certificate": "c", "client_ca": "a"},
                "activation": {"verified": True}, "status": {"verified": True}}[action]

    def servers(self):
        return enroll.Servers(self.gate, self.config, self.folder, network=lambda: {"guest_egress": "runtime-profile"},
                              plans=lambda revision: EXACT)

    def finish(self, servers):
        self.assertIsNone(servers.enroll(ATTEMPT))
        servers.working.join(10)
        self.assertFalse(servers.working.is_alive())
        return servers

    def test_the_server_gets_its_own_id_address_and_size(self):
        result = self.finish(self.servers()).enroll(ATTEMPT)
        self.assertEqual((result["host_id"], result["issuer"]), ("ppr-main-x30100000", "https://extra.example.internal"))
        actions = [action for action, _ in self.sent]
        self.assertNotIn("record-deployment", actions)
        self.assertNotIn("backup-probe", actions)
        bundle = next(payload for action, payload in self.sent if action == "enroll" and "trust" in payload)
        trust = json.loads(bundle["trust"])
        self.assertEqual({key: value for key, value in trust.items() if value != MAIN[key]}, {
            "host_id": "ppr-main-x30100000", "data_origin": "https://extra.example.internal", "max_sandboxes": 7})
        self.assertIn("max_concurrent_sandboxes = 7", bundle["pilot_toml"])
        asked = next(payload for action, payload in self.sent if action == "enroll" and "csr_pem" in payload)
        self.assertEqual((asked["operation_id"], asked["manifest_sha256"], asked["instance_id"]),
                         (ATTEMPT["id"], hashlib.sha256(EXACT.encode()).hexdigest(), ATTEMPT["instance"]))

    def test_a_restart_continues_and_a_second_question_does_not_enroll_twice(self):
        self.failures = ["activation"]
        self.finish(self.servers())
        self.assertFalse((self.folder / ("extra-" + ATTEMPT["id"]) / "enrolled.json").exists())
        first = self.finish(self.servers())
        self.assertEqual(first.enroll(ATTEMPT), self.servers().enroll(ATTEMPT))
        certificates = [payload for action, payload in self.sent if action == "enroll" and "csr_pem" in payload]
        self.assertEqual(len(certificates), 1)

    def test_only_a_public_setup_and_the_right_main_server(self):
        private = {**self.gate, "deployment": {**self.gate["deployment"], "endpoint": {"mode": "private", "hostname": "x"}}}
        with self.assertRaisesRegex(ValueError, "public endpoint"):
            enroll.extra_gate(private, PLAN, ATTEMPT["id"])
        (self.folder / "trust.json").write_text(json.dumps({**MAIN, "host_id": "another"}))
        self.finish(self.servers())
        self.assertEqual(self.sent, [])

    def test_a_receipt_key_of_another_server_is_not_accepted(self):
        self.issuer = "https://main.example.net"
        self.assertIsNone(self.finish(self.servers()).enroll(ATTEMPT))

    def test_the_receipt_key_is_the_public_half(self):
        key = self.folder / "session.pkcs8"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-outform", "DER",
                        "-out", str(key)], check=True, capture_output=True)
        config = self.folder / "hosted.json"
        config.write_text(json.dumps({"session_issuer": "https://x", "session_kid": "runtime-session-1",
                                      "session_key_file": "session.pkcs8"}))
        with patch.object(fleet_host_remote, "HOSTED_CONFIG", config):
            result = fleet_host_remote.receipt_key()
        text = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", str(key), "-pubout", "-outform", "DER"],
                              check=True, capture_output=True).stdout
        self.assertEqual(b"".join(enroll.decode(result["key"][half]) for half in "xy"), text[-64:])
        self.assertEqual((result["issuer"], result["key"]["kid"]), ("https://x", "runtime-session-1"))


if __name__ == "__main__":
    unittest.main()
