import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

from fleet_gate import Gate, deployment_for, digest, encoded, write


class GateTests(unittest.TestCase):
    def test_local_deployment_has_to_match_the_reviewed_revision(self):
        local = {
            "account_id": "123456789012", "region": "us-east-2", "instance_type": "c8i.4xlarge",
            "purchase": "spot", "host_count": 1, "availability_zones": ["us-east-2a"],
            "virtualization": "nested", "vpc_cidr": "10.50.0.0/16", "max_sandboxes": 4,
            "build_digest": "sha256:" + "a" * 64, "endpoint": {"mode": "private"},
        }
        config = {"deployment": local, "stack_arn": "stack-fixture", "profile_ref": "agent@1"}
        revision = {
            "aws": {"aws_account_id": local["account_id"], "stack_arn": config["stack_arn"]},
            "host": {"region": local["region"], "instance": local["instance_type"], "market": "spot", "type": "nested",
                     "count": 1, "zones": local["availability_zones"]},
            "network": {"mode": "new-vpc", "egress": "nat", "vpcCidr": local["vpc_cidr"]},
            "endpoint": {"mode": "private", "clientReachable": True}, "blockers": [], "awsChecksConfirmed": True,
            "mappings": [{"imageDigest": local["build_digest"], "profile": "agent@1", "peak": 1}],
        }
        self.assertEqual(deployment_for(revision, config), {"deployment": local})
        revision["host"]["market"] = "on-demand"
        with self.assertRaises(ValueError):
            deployment_for(revision, config)

    def test_teardown_requires_the_exact_local_confirmation_before_dispatch(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            gate = Gate.__new__(Gate)
            gate.config = {"passkeys": "/fake/trust"}
            gate.hook = Mock()
            gate.emit = Mock()
            gate.runtime = Mock()
            gate.environment = Mock(return_value={})
            gate.terraform = Mock(return_value='{"lineage":"fixture-state","serial":1}')
            manifest = {"action": "teardown", "revision_sha256": "a" * 64, "expires_at_ms": 9999999999999,
                        "plan_sha256": "b" * 64, "receipt_sha256": "c" * 64,
                        "state_lineage": "fixture-state", "state_serial": 1}
            exact = encoded(manifest)
            write(operation / "prepared.json", exact)
            frame = {"operation_id": str(uuid.uuid4()), "revision_sha256": manifest["revision_sha256"],
                     "command": {"manifest": exact, "assertion": {}}}
            with patch("fleet_gate.run"):
                gate.execute(frame, operation)
                gate.runtime.assert_not_called()
                gate.emit.assert_not_called()
                write(operation / "teardown-confirmation.json", hashlib.sha256((exact + " ").encode()).hexdigest())
                with self.assertRaises(ValueError):
                    gate.execute(frame, operation)
                gate.runtime.assert_not_called()
                write(operation / "teardown-confirmation.json", hashlib.sha256(exact.encode()).hexdigest())
                gate.execute(frame, operation)
            self.assertEqual([call.args[1] for call in gate.runtime.call_args_list], ["destroy", "verify-empty"])
            self.assertEqual([call.args[1] for call in gate.emit.call_args_list], ["destroying", "empty"])
            self.assertEqual([call.args[0] for call in gate.hook.call_args_list],
                             ["drain-check", "preflight", "teardown-complete"])

    def test_recovery_reconstructs_handoff_without_replaying_apply(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            gate = Gate.__new__(Gate)
            gate.config = {"host_id": "fixture-host"}
            gate.hook = Mock()
            gate.emit = Mock()
            gate.runtime = Mock(return_value='{"installation":"fixture"}')
            gate.environment = Mock(return_value={})
            gate.terraform = Mock(return_value='{"host":{"instance_id":"fixture-instance"}}')
            exact = encoded({"action": "apply"})
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact + " "))
            gate.reconcile({}, operation)
            gate.runtime.assert_not_called()
            write(operation / "dispatch.json", digest(exact))
            gate.reconcile({}, operation)
            gate.runtime.assert_called_once_with({}, "receipt", operation / "deployment.tfvars.json")
            gate.terraform.assert_called_once_with({}, "output", "-json", "handoff")
            gate.hook.assert_called_once_with("verify-enrollment", operation / "handoff.json")
            gate.emit.assert_called_once_with({}, "verified")


if __name__ == "__main__":
    unittest.main()
