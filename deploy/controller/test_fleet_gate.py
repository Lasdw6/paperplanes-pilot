import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

from fleet_gate import Gate, deployment_for, digest, encoded, write
from fleet_host import Host


class GateTests(unittest.TestCase):
    def test_teardown_recovers_only_the_approved_detached_nat_allocation(self):
        with tempfile.TemporaryDirectory() as scratch:
            receipt = Path(scratch) / 'receipt.json'
            allocation = 'eipalloc-0123456789abcdef0'
            address = 'module.host.aws_eip.nat[0]'
            write(receipt, {'ids': {'aws_eip': [allocation]}})
            manifest = {'receipt_sha256': digest(receipt.read_bytes()), 'state_lineage': 'fleet-lineage', 'state_serial': 1,
                        'delete_targets': [{'address': address, 'id': allocation}], 'region': 'us-east-2'}
            state = {'lineage': 'fleet-lineage', 'serial': 2, 'resources': [
                {'mode': 'managed', 'type': 'aws_eip', 'instances': [{'attributes': {'id': allocation}}]}]}
            gate = Gate.__new__(Gate)
            gate.config = {'deployment': {'name': 'fleet', 'owner': 'operator'}}
            gate.terraform = Mock(side_effect=[encoded(state), address, ''])
            gate.state_version = Mock(return_value=('fleet-lineage', 2))
            env = {'AWS_PROFILE': 'teardown'}
            gate.describe_address = Mock(return_value={'Tags': [{'Key': 'Name', 'Value': 'foreign'}]})
            with patch('fleet_gate.run') as run:
                self.assertFalse(gate.finish_detached_address(env, receipt, manifest))
                run.assert_not_called()
                self.assertEqual(gate.terraform.call_count, 2)
                gate.terraform.side_effect = [encoded(state), address, '']
                gate.describe_address.side_effect = [
                    {'Tags': [{'Key': key, 'Value': value} for key, value in
                              {'Name': 'fleet', 'PaperplanesDeployment': 'fleet', 'ppr.owner': 'operator'}.items()]}, None]
                self.assertTrue(gate.finish_detached_address(env, receipt, manifest))
                run.assert_called_once_with('aws', '--profile', 'teardown', '--region', 'us-east-2', 'ec2', 'release-address',
                                            '--allocation-id', allocation, env=env, timeout=30)
                gate.terraform.assert_called_with(env, 'state', 'rm', '-lock-timeout=2m', address)

    def test_seeded_empty_terraform_state_has_no_lineage(self):
        gate = Gate.__new__(Gate)
        gate.terraform = Mock(return_value='{"lineage":"","serial":0,"resources":[]}')
        self.assertEqual(gate.state_version({}), (None, 0))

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
            gate.current = {"phase": "prepared"}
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
            write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
            frame = {"operation_id": str(uuid.uuid4()), "revision_sha256": manifest["revision_sha256"],
                     "command": {"manifest": exact, "assertion": {}}}
            with patch("fleet_gate.run") as run:
                self.assertFalse(gate.execute(frame, operation))
                gate.runtime.assert_not_called()
                gate.emit.assert_called_once_with(frame, "waiting_for_confirmation")
                gate.emit.reset_mock()
                run.reset_mock()
                with self.assertRaises(ValueError):
                    gate.execute({**frame, "command": {**frame["command"], "manifest": exact + " "}}, operation)
                run.assert_not_called()
                write(operation / "teardown-confirmation.json", hashlib.sha256((exact + " ").encode()).hexdigest())
                with self.assertRaises(ValueError):
                    gate.execute(frame, operation)
                gate.runtime.assert_not_called()
                write(operation / "teardown-confirmation.json", hashlib.sha256(exact.encode()).hexdigest())
                gate.execute(frame, operation)
            self.assertEqual([call.args[1] for call in gate.runtime.call_args_list], ["destroy", "verify-empty"])
            self.assertEqual([call.args[1] for call in gate.emit.call_args_list], ["destroying", "empty"])
            self.assertEqual([call.args[0] for call in gate.hook.call_args_list],
                             ["drain-check", "teardown-complete"])

    def test_drain_refusal_prevents_terraform_dispatch_with_both_approvals(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            gate = Gate.__new__(Gate)
            gate.config = {"passkeys": "/fake/trust"}
            gate.runtime = Mock()
            gate.emit = Mock()
            gate.hook = Mock(side_effect=subprocess.CalledProcessError(1, 'drain-check'))
            exact = encoded({"action": "teardown", "revision_sha256": "a" * 64, "expires_at_ms": 9999999999999})
            frame = {"operation_id": str(uuid.uuid4()), "revision_sha256": "a" * 64,
                     "command": {"manifest": exact, "assertion": {}}}
            write(operation / "prepared.json", exact)
            write(operation / "teardown-confirmation.json", digest(exact))
            with patch("fleet_gate.run"), self.assertRaises(subprocess.CalledProcessError):
                gate.execute(frame, operation)
            gate.hook.assert_called_once_with('drain-check', operation / 'receipt.json')
            gate.runtime.assert_not_called()
            gate.emit.assert_not_called()
            self.assertFalse((operation / 'dispatch.json').exists())

    def test_tampered_revision_is_rejected_before_planning(self):
        gate = Gate.__new__(Gate)
        gate.pin_module = Mock()
        with self.assertRaisesRegex(ValueError, 'reviewed revision did not match'):
            gate.prepare({'revision_sha256': digest('{}'), 'command': {'revision': 1, 'revision_json': '{"changed":true}'}}, None)
        gate.pin_module.assert_not_called()

    def test_host_drain_refuses_retained_console_inventory_before_ssh(self):
        with tempfile.TemporaryDirectory() as scratch:
            host = Host.__new__(Host)
            host.cache = Path(scratch) / 'enrollment.json'
            host.account, host.region, host.name = '123456789012', 'us-east-2', 'fleet'
            host.instance = Mock()
            host.api = Mock(return_value={'verified': False})
            host.remote = Mock()
            instance_id = 'i-0123456789abcdef0'
            write(host.cache, {'instance_id': instance_id, 'host_key': 'test-only'})
            with self.assertRaisesRegex(ValueError, 'protected or retained'):
                host.drain({'account_id': host.account, 'region': host.region, 'name': host.name, 'instance_id': instance_id})
            host.remote.assert_not_called()

    def test_hosted_profile_uses_the_same_digest_as_the_terraform_contract(self):
        host = Host.__new__(Host)
        host.region = 'us-east-2'
        host.gate = {'account_id': 'tenant', 'host_id': 'fleet-host'}
        revision = 'a' * 64
        host.deployment = {'endpoint': {'mode': 'public', 'hostname': 'sandbox.example'},
                           'max_sandboxes': 2, 'profile_revision': 'sha256:' + revision}
        trust = {'account_id': 'tenant', 'host_id': 'fleet-host', 'data_origin': 'https://sandbox.example',
                 'max_sandboxes': 2, 'placement': {'region': host.region},
                 'profiles': [{'profile_revision': 'sha256-' + revision}]}
        expected = encoded(trust)
        host.config = {'trust_file': '/fixture/hosted.json', 'trust_sha256': digest(expected)}
        with patch('fleet_host.protected', return_value=expected):
            self.assertEqual(host.trust(), (expected, None))
        trust['profiles'][0]['profile_revision'] = 'sha256-' + 'b' * 64
        wrong = encoded(trust)
        host.config['trust_sha256'] = digest(wrong)
        with patch('fleet_host.protected', return_value=wrong), self.assertRaises(ValueError):
            host.trust()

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
