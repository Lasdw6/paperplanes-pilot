from contextlib import nullcontext
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from urllib.error import HTTPError
from unittest.mock import Mock, call, patch
import uuid
from urllib.parse import parse_qs, urlsplit
import zipfile

from bootstrap import request
from aws_guard import GuardDenied
from cleanup_inventory import RemainingResources
from fleet_gate import LIMIT, PILOT, Gate, deployment_for, digest, encoded, read, read_request, run, still_in_aws, teardown_finding, write
from fleet_host import Host
import fleet_host_remote
from provisioner_terraform import TF_SHA256, TF_URL


# The parts of the runtime's deployment.py that price a saved plan. A resource it does not know has no price.
RUNTIME_PRICES = """
import json, subprocess, sys
from decimal import Decimal
PRICES = {"regions": {"us-east-2": {"instances": {}}}, "sources": {}}

def costs(plan):
    region = plan["variables"]["deployment"]["value"]["region"]
    total, resources = Decimal(0), []
    for row in plan["resource_changes"]:
        after = row["change"]["after"]
        if row["type"] == "aws_instance":
            price = 730 * PRICES["regions"][region]["instances"][after["instance_type"]]["on_demand"]
        else:
            price = {"aws_nat_gateway": Decimal("32.85"), "aws_iam_role_policy": Decimal(0)}.get(row["type"])
        total = None if total is None or price is None else total + price
        resources.append({"address": row["address"], "monthly_usd": {"on_demand": None if price is None else float(price)}})
    return {"monthly_base_estimate_usd": {"on_demand": None if total is None else float(round(total, 2))}, "resources": resources}

def main():
    plan = json.loads(subprocess.check_output(["terraform", "show", "-json", sys.argv[-1]]))
    print(json.dumps(costs(plan) | {"plan_sha256": "b" * 64, "deployment_sha256": "c" * 64, "delete_targets": [],
        "account_id": "123456789012", "region": "us-east-2", "deployment": "fixture", "data_origin": "https://fixture.example"}))
"""


class GateTests(unittest.TestCase):
    def test_a_failed_stack_delete_blocks_initial_launch_and_relaunch(self):
        gate = Gate.__new__(Gate)
        arn = "arn:aws:cloudformation:us-east-2:123456789012:stack/ppr-example/fixture"
        gate.config = {"aws_transport": True, "stack_arn": arn}
        gate.environment = Mock(return_value={"AWS_PROFILE": "teardown"})
        gate.launch_ledger = Mock(return_value={"active": None})
        gate.latest_unfinished_apply = Mock(return_value=None)
        gate.managed_state = Mock(return_value=({}, False))
        gate.verify_nothing_left = Mock()
        gate.aws = Mock(return_value=Mock(stdout=json.dumps({"Stacks": [{"StackId": arn, "StackStatus": "DELETE_FAILED"}]})))
        for planning, version in ((True, (None, 0)), (False, ("existing-lineage", 1))):
            with self.subTest(planning=planning), self.assertRaisesRegex(GuardDenied, "deletion failed.*Remove any remaining server"):
                gate.verify_relaunch({}, version=version, planning=planning)
        gate.launch_ledger.assert_not_called()
        gate.aws.assert_called_with({"AWS_PROFILE": "teardown"}, "cloudformation", "describe-stacks",
                                    "--stack-name", arn, "--output", "json", check=True, timeout=45)
        gate.aws.return_value.stdout = json.dumps({"Stacks": [{"StackId": arn, "StackStatus": "CREATE_COMPLETE"}]})
        gate.verify_relaunch({}, version=(None, 0), planning=True)
        gate.launch_ledger.assert_called_once_with({})

    def test_teardown_can_verify_inventory_after_the_runtime_boundary_blocks_stack_deletion(self):
        account = "123456789012"
        stack_arn = f"arn:aws:cloudformation:us-east-2:{account}:stack/ppr-example/fixture"
        name, bucket, hostname, cidr = "ppr-example", "example-state", "runtime.example.test", "10.40.0.0/16"
        boundary = f"arn:aws:iam::{account}:policy/{name}-runtime-boundary"
        gate = Gate.__new__(Gate)
        gate.config = {
            "stack_arn": stack_arn, "pilot_id": "fixture", "deployment": {
                "account_id": account, "region": "us-east-2", "name": name, "vpc_cidr": cidr,
                "runtime_permissions_boundary_arn": boundary,
                "endpoint": {"mode": "private", "hostname": hostname},
                "state": {"bucket": bucket, "key": f"installations/{name}/terraform.tfstate"},
            },
        }
        gate.guarded_env = nullcontext
        gate.scoped_command = Mock(return_value=["unused"])
        stack = {
            "StackId": stack_arn, "StackStatus": "DELETE_FAILED",
            "Parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in {
                "RuntimeHostname": hostname, "RuntimeVpcCidr": cidr, "RuntimeEndpointMode": "private",
                "SetupAttemptId": "fixture"}.items()],
        }
        resources = [{"LogicalResourceId": logical, "ResourceType": kind, "PhysicalResourceId": physical,
                      "ResourceStatus": "CREATE_COMPLETE"}
                     for logical, kind, physical in (
                         ("Controller", "AWS::EC2::Instance", "i-example"),
                         ("StateBucket", "AWS::S3::Bucket", bucket),
                         ("ManagementVpc", "AWS::EC2::VPC", "vpc-example"),
                         ("ManagementSubnet", "AWS::EC2::Subnet", "subnet-example"),
                     )]
        for stack_status, boundary_status, policy_arn, controller_status, allowed in (
            ("DELETE_FAILED", "DELETE_FAILED", boundary, "CREATE_COMPLETE", True),
            ("DELETE_FAILED", "CREATE_COMPLETE", boundary, "CREATE_COMPLETE", False),
            ("DELETE_FAILED", "DELETE_FAILED", boundary + "-other", "CREATE_COMPLETE", False),
            ("DELETE_FAILED", "DELETE_FAILED", boundary, "DELETE_COMPLETE", False),
            ("DELETE_IN_PROGRESS", "DELETE_FAILED", boundary, "CREATE_COMPLETE", False),
        ):
            with self.subTest(stack_status=stack_status, boundary_status=boundary_status,
                              policy_arn=policy_arn, controller_status=controller_status):
                stack["StackStatus"] = stack_status
                resources[0]["ResourceStatus"] = controller_status
                boundary_resource = {"LogicalResourceId": "RuntimeBoundary", "ResourceType": "AWS::IAM::ManagedPolicy",
                                     "PhysicalResourceId": policy_arn, "ResourceStatus": boundary_status}
                with (patch("fleet_gate.run", return_value=json.dumps({"Stacks": [stack]})),
                      patch("fleet_gate.stack_resources", return_value=[*resources, boundary_resource]),
                      patch("fleet_gate.backend_versions", return_value={}),
                      patch("fleet_gate.inspect_backend"),
                      patch("fleet_gate.assert_inventory_empty", return_value=set()) as verify):
                    env, receipt = {"AWS_PROFILE": "teardown"}, {"instance_id": None}
                    if allowed:
                        with self.assertRaisesRegex(ValueError, "verify the inventory scope"):
                            gate.verify_teardown_inventory(env, receipt, for_removal=False)
                        self.assertEqual(gate.verify_teardown_inventory(env, receipt), set())
                        verify.assert_called_once()
                    else:
                        with self.assertRaisesRegex(ValueError, "verify the inventory scope"):
                            gate.verify_teardown_inventory(env, receipt)
                        verify.assert_not_called()

    def test_unreadable_requests_are_rejected_before_the_next_approval_and_removal(self):
        config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40, "host_id": "host"}
        revision = encoded({"host": {"fixture": "parser failure"}})
        load = json.loads

        def parse(value, *args, **kwargs):
            if value == revision:
                raise RecursionError("simulated input parser depth limit")
            return load(value, *args, **kwargs)

        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox"):
                (base / directory).mkdir()

            def request(number, **command):
                operation = f"00000000-0000-4000-8000-{number:012}"
                frame = {"type": "fleet.operation.request", "account_id": config["account_id"], "pilot_id": config["pilot_id"],
                         "operation_id": operation, "revision_sha256": digest(command.get("revision_json", "{}")),
                         "command": command}
                return base / "inbox" / f"{operation}.{command['kind']}.json", frame

            malformed = [
                request(1, kind="prepare", action="apply", revision=1, revision_json=revision),
                request(2, kind="prepare", action="teardown", revision=1, revision_json=revision, recovery=True),
                request(3, kind="prepare", action="teardown", revision=True, revision_json="{}", recovery=True),
                request(4, kind="prepare", action="apply", revision=1, revision_json="[]"),
                request(5, kind="execute", manifest="{}", assertion="wrong type"),
                request(6, kind="unknown"),
            ]
            for path, frame in malformed:
                write(path, frame)
            bad_utf8 = base / "inbox" / "invalid-encoding.json"
            bad_utf8.write_bytes(b'"\xff"')
            oversized = base / "inbox" / "oversized.json"
            oversized.write_bytes(b" " * (LIMIT + 1))
            bad_outer = base / "inbox" / "wrong-shape.json"
            write(bad_outer, [])

            approval_path, approval = request(7, kind="execute", manifest="{}", assertion={"fixture": "owner"})
            teardown_path, teardown = request(8, kind="prepare", action="teardown", revision=2, revision_json="{}", recovery=True)
            write(approval_path, approval)
            write(teardown_path, teardown)

            gate = Gate(config, base, verify_paths=False)
            gate.step = Mock(return_value=True)
            with patch("fleet_gate.json.loads", side_effect=parse):
                for path in [*(path for path, _ in malformed), bad_utf8, oversized, bad_outer, approval_path, teardown_path]:
                    gate.process_inbox(path)
            self.assertEqual(gate.step.call_args_list, [call(approval), call(teardown)])
            self.assertEqual(len(list((gate.private / "rejected").glob("*.json"))), len(malformed) + 3)
            restarted = Gate(config, base, verify_paths=False)
            self.assertEqual(list(restarted.inbox.glob("*.json")), [])

    def test_early_gate_treats_unreadable_replacement_as_busy(self):
        gate = Gate.__new__(Gate)
        gate.config = {"early_stack": True}
        good_manifest = encoded({"format": "paperplanes.fleet.execution.v1", "action": "apply"})
        prior = {"operation_id": "first", "phase": "prepared", "manifest": good_manifest}
        proposal = {"operation_id": "next", "command": {"action": "apply", "revision_json": "fixture"}}
        load = json.loads

        def parse(value):
            if value == "fixture":
                raise RecursionError("simulated input parser depth limit")
            return load(value)

        with patch("fleet_gate.json.loads", side_effect=parse):
            self.assertTrue(gate.busy_for_prepare(prior, proposal))

    def test_internal_gate_errors_are_not_classified_as_bad_inbox_input(self):
        config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40, "host_id": "host"}
        operation, check = str(uuid.uuid4()), str(uuid.uuid4())
        identity = {key: config[key] for key in ("account_id", "pilot_id")}
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox"):
                (base / directory).mkdir()
            gate = Gate(config, base, verify_paths=False)
            prepare = gate.inbox / f"{operation}.prepare.json"
            write(prepare, {"type": "fleet.operation.request", **identity, "operation_id": operation,
                            "revision_sha256": digest("{}"),
                            "command": {"kind": "prepare", "action": "apply", "revision": 1, "revision_json": "{}"}})
            gate.step = Mock(side_effect=RecursionError("internal error"))
            with self.assertRaisesRegex(RecursionError, "internal error"):
                gate.process_inbox(prepare)
            self.assertTrue(prepare.exists())

            ack = gate.inbox / f"ack-{check}.json"
            write(ack, {"type": "fleet.operation.reconcile.ack", **identity, "operation_id": operation, "check_id": check,
                        "revision_sha256": digest("{}"), "sequence": 1})
            (gate.results / f"{check}.json").write_text("invalid internal result")
            with self.assertRaises(json.JSONDecodeError):
                gate.process_inbox(ack)
            self.assertTrue(ack.exists())
            self.assertFalse((gate.private / "rejected").exists())

    @unittest.skipUnless(os.environ.get("PPR_TEST_PINNED_TERRAFORM") == "1", "requires the pinned Terraform download")
    def test_pinned_terraform_preserves_backend_change_detection(self):
        class EmptyState(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                query = parse_qs(urlsplit(self.path).query)
                if "list-type" in query:
                    self.send_response(200)
                    body = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
                else:
                    self.send_response(404)
                    body = b"<Error><Code>NoSuchKey</Code></Error>"
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_HEAD(self):
                self.send_response(404)
                self.end_headers()

        archive = request(TF_URL, 64 * 1024 * 1024)
        self.assertEqual(digest(archive), TF_SHA256)
        with tempfile.TemporaryDirectory() as scratch, ThreadingHTTPServer(("127.0.0.1", 0), EmptyState) as server:
            root = Path(scratch)
            with zipfile.ZipFile(io.BytesIO(archive)) as package:
                terraform = root / "terraform"
                terraform.write_bytes(package.read("terraform"))
                terraform.chmod(0o700)
            worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            worker.start()
            try:
                endpoint = f"http://127.0.0.1:{server.server_port}"
                env = {"PATH": str(root), "HOME": str(root), "TF_CLI_CONFIG_FILE": str(root / "terraform.rc"),
                       "AWS_ACCESS_KEY_ID": "fixture", "AWS_SECRET_ACCESS_KEY": "fixture",
                       "AWS_EC2_METADATA_DISABLED": "true", "AWS_ENDPOINT_URL": endpoint,
                       "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}
                (root / "terraform.rc").touch()
                version = subprocess.check_output([terraform, "version", "-json"], env=env, timeout=10)
                self.assertEqual(json.loads(version)["terraform_version"], "1.14.3")
                (root / "main.tf").write_text('terraform {\n  backend "s3" {}\n}\n')
                backend = root / "backend.hcl"
                tfvars = root / "deployment.tfvars.json"
                tfvars.write_text("{}")
                settings = (f'bucket = "fixture-state"\nregion = "us-east-2"\nendpoints = {{ s3 = "{endpoint}" }}\n'
                            'use_path_style = true\nskip_credentials_validation = true\nskip_requesting_account_id = true\n'
                            'skip_metadata_api_check = true\nskip_region_validation = true\n')
                backend.write_text(settings + 'key = "original.tfstate"\n')
                gate = Gate.__new__(Gate)
                gate.root = gate.private = root
                gate.config = {}
                gate.module_commit = "pinned"

                def initialize():
                    with patch("fleet_gate.run", side_effect=partial(run, stderr=subprocess.PIPE, timeout=20)):
                        gate.init_backend(env, backend, tfvars)

                initialize()
                state = root / ".terraform/terraform.tfstate"
                original = state.read_bytes()
                self.assertEqual(read(state)["backend"]["config"]["key"], "original.tfstate")
                self.assertIsNotNone(gate.terraform_backend_metadata(state))
                initialize()
                backend.write_text(settings + 'key = "different.tfstate"\n')
                with self.assertRaises(subprocess.CalledProcessError) as failure:
                    initialize()
                self.assertIn("Backend configuration changed", failure.exception.stderr)
                self.assertEqual(state.read_bytes(), original)
                self.assertEqual(list(root.glob("terraform-backend-corrupt-*.json")), [])
            finally:
                server.shutdown()
                worker.join()

    def test_prepare_reuses_only_matching_initialized_backend(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            gate = Gate.__new__(Gate)
            gate.root = gate.private = base
            gate.module_commit = "pinned"
            gate.config = {"aws_transport": True}
            data = base / ".terraform"
            provider = data / "providers/registry.example/hashicorp/aws/1.0/linux_amd64/terraform-provider-aws"
            modules = data / "modules/modules.json"
            metadata = data / "terraform.tfstate"
            cli = base / "terraform.rc"
            executable = base / "terraform"
            cli.write_text("provider installation")
            executable.write_text("fixture binary")
            executable.chmod(0o700)
            lockfile = base / ".terraform.lock.hcl"
            lockfile.write_text("pinned provider")
            backend = base / "backend.hcl"
            backend.write_text("approved backend")
            tfvars = base / "deployment.tfvars.json"
            tfvars.write_text("{}")
            backend_metadata = {"version": 3, "terraform_version": "1.14.3",
                                "backend": {"type": "s3", "config": {"bucket": "fixture", "key": "state"}, "hash": 42}}
            observed_metadata = []

            def initialize(*_args):
                observed_metadata.append(read(metadata) if metadata.is_file() else None)
                provider.parent.mkdir(parents=True, exist_ok=True)
                provider.write_text("provider binary")
                provider.chmod(0o700)
                modules.parent.mkdir(parents=True, exist_ok=True)
                modules.write_text('{"Modules":[{"Key":"","Dir":"."}]}')
                metadata.write_text(json.dumps(backend_metadata))

            gate.terraform = Mock(side_effect=initialize)
            env = {"PATH": str(base)}
            gate.init_backend(env, backend, tfvars)
            gate.init_backend(env, backend, tfvars)
            self.assertEqual(gate.terraform.call_count, 1)
            tfvars.write_text('{"changed": true}')
            gate.init_backend(env, backend, tfvars)
            changed_backend = {**backend_metadata, "backend": {
                **backend_metadata["backend"], "config": {"bucket": "different", "key": "state"}}}
            metadata.write_text(json.dumps(changed_backend))
            gate.init_backend(env, backend, tfvars)
            self.assertEqual(observed_metadata[-1], changed_backend)
            lockfile.write_text("new provider pin")
            gate.init_backend(env, backend, tfvars)
            self.assertEqual(gate.terraform.call_count, 4)
            files = [(base / "terraform-initialized.json", "{"), (cli, "new install config"),
                     (executable, "new binary"), (modules, "{"), (provider, None)]
            for expected, (path, content) in enumerate(files, 5):
                with self.subTest(path=path.name):
                    if content is None:
                        path.unlink()
                    else:
                        path.write_text(content)
                    gate.init_backend(env, backend, tfvars)
                    self.assertEqual(gate.terraform.call_count, expected)
                    gate.init_backend(env, backend, tfvars)
                    self.assertEqual(gate.terraform.call_count, expected)
            for corrupt in ("{", '{"version":3,"backend":{"type":"s3","config":[],"hash":42}}'):
                with self.subTest(corrupt=corrupt):
                    metadata.write_text(corrupt)
                    count = gate.terraform.call_count
                    gate.init_backend(env, backend, tfvars)
                    self.assertEqual(gate.terraform.call_count, count + 1)
                    self.assertIsNone(observed_metadata[-1])
                    self.assertIn(corrupt, [path.read_text() for path in base.glob("terraform-backend-corrupt-*.json")])
                    gate.init_backend(env, backend, tfvars)
                    self.assertEqual(gate.terraform.call_count, count + 1)
            metadata.write_text("invalid teardown cache")
            count = gate.terraform.call_count
            gate.init_backend(env, backend, tfvars, reuse=False)
            self.assertEqual(gate.terraform.call_count, count + 1)
            self.assertIsNone(observed_metadata[-1])

    def test_restarting_apply_preparation_resets_the_operation_timeline(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox"):
                (base / directory).mkdir()
            gate = Gate({"module_commit": "a" * 40, "host_id": "host"}, base, verify_paths=False)
            frame = {"operation_id": str(uuid.uuid4()), "revision_sha256": digest("{}"),
                     "command": {"kind": "prepare", "action": "apply", "revision": 1, "revision_json": "{}", "recovery": True}}
            gate.emit(frame, "preparing")
            gate.onboarding_time(frame, "preparing", generation=1)
            gate.emit(frame, "prepared", "{}")
            gate.emit(frame, "recovery_required")
            with patch("fleet_gate.deployment_for", side_effect=ValueError("fixture")):
                self.assertTrue(gate.step(frame))
            timing = read(base / "onboarding-timing.json")
            self.assertEqual(timing["generation"], 4)
            self.assertEqual(set(timing["timings"]), {"preparing", "failed"})
            self.assertEqual(gate.current["phase"], "recovery_required")

    def test_invalid_or_unwritable_timing_never_blocks_fleet_progress(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox"):
                (base / directory).mkdir()
            gate = Gate({"module_commit": "a" * 40, "host_id": "host"}, base, verify_paths=False)
            frame = {"operation_id": str(uuid.uuid4()), "revision_sha256": "b" * 64}
            path = base / "onboarding-timing.json"
            for saved in (None, [], {**frame, "timings": None}, {**frame, "timings": []}):
                with self.subTest(saved=saved):
                    write(path, saved)
                    gate.emit(frame, "verifying")
                    self.assertEqual(read(gate.progress)["phase"], "verifying")
            def fail_timing(target, *args, **kwargs):
                if target == path.with_suffix(".pending"):
                    raise OSError("fixture")
                return write(target, *args, **kwargs)
            gate.onboarding_time(frame, "preparing", generation=gate.current["sequence"])
            with patch("fleet_gate.write", side_effect=fail_timing):
                gate.emit(frame, "verified")
            self.assertEqual(read(gate.progress)["phase"], "verified")

    def test_failed_timing_reset_cannot_append_retry_milestones_to_the_previous_generation(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox"):
                (base / directory).mkdir()
            config = {"module_commit": "a" * 40, "host_id": "host"}
            gate = Gate(config, base, verify_paths=False)
            frame = {"operation_id": str(uuid.uuid4()), "revision_sha256": digest("{}"),
                     "command": {"kind": "prepare", "action": "apply", "revision": 1, "revision_json": "{}", "recovery": True}}
            gate.emit(frame, "preparing")
            gate.onboarding_time(frame, "preparing", generation=1)
            gate.emit(frame, "recovery_required")
            path = base / "onboarding-timing.json"
            old_timing = read(path)
            timing_writes = []

            def fail_reset(target, value, **kwargs):
                if target == path.with_suffix(".pending"):
                    timing_writes.append(value["generation"])
                    if value["generation"] == 3:
                        raise OSError("fixture")
                return write(target, value, **kwargs)

            with (patch("fleet_gate.write", side_effect=fail_reset),
                  patch("fleet_gate.deployment_for", return_value={}),
                  patch.object(gate, "pin_module", side_effect=ValueError("fixture"))):
                self.assertTrue(gate.step(frame))
            self.assertEqual(timing_writes, [3])
            self.assertEqual(read(path), old_timing)
            self.assertEqual(gate.current["phase"], "recovery_required")
            self.assertGreater(gate.current["sequence"], old_timing["sequence"])

            restarted = Gate(config, base, verify_paths=False)
            self.assertIsNone(restarted.onboarding_timing)
            restarted.emit(frame, "recovery_required")
            self.assertEqual(read(path), old_timing)

    def test_timing_reset_renamed_before_a_failed_directory_sync_is_not_published(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox"):
                (base / directory).mkdir()
            config = {"module_commit": "a" * 40, "host_id": "host"}
            gate = Gate(config, base, verify_paths=False)
            frame = {"operation_id": str(uuid.uuid4()), "revision_sha256": digest("{}"),
                     "command": {"kind": "prepare", "action": "apply"}}
            gate.emit(frame, "preparing")
            gate.onboarding_time(frame, "preparing", generation=1)
            resumed = Gate(config, base, verify_paths=False)
            with patch("fleet_gate.publish_progress_attachment") as publish:
                resumed.onboarding_time(frame, "preparing", generation=1)
            publish.assert_not_called()
            gate.emit(frame, "recovery_required")
            old_timing = read(base / "onboarding-timing.json")
            gate.emit(frame, "preparing")
            preparing = read(base / "preparing.json")
            staged = base / "onboarding-timing.pending"
            renamed = False
            sync_failed = False
            replace = os.replace
            fsync = os.fsync

            def observe_rename(source, target):
                nonlocal renamed
                replace(source, target)
                if target == staged:
                    renamed = True

            def fail_after_rename(fd):
                nonlocal sync_failed
                if renamed:
                    sync_failed = True
                    raise OSError("directory sync failed")
                fsync(fd)

            with patch("fleet_gate.os.replace", side_effect=observe_rename), patch("fleet_gate.os.fsync", side_effect=fail_after_rename):
                gate.onboarding_time(frame, "preparing", generation=preparing["sequence"])

            self.assertTrue(sync_failed)
            self.assertEqual(read(staged)["sequence"], preparing["sequence"])
            self.assertEqual(read(base / "onboarding-timing.json"), old_timing)
            self.assertIsNone(Gate(config, base, verify_paths=False).onboarding_timing)

    def test_apply_failure_reports_the_category_without_terraform_stderr(self):
        gate = Gate.__new__(Gate)
        gate.config = {"deployment": {"virtualization": "nested"}}
        gate.root = Path(".")
        gate.current = {"operation_id": "approved-operation"}
        failed = subprocess.CalledProcessError(1, ["terraform"], stderr="sensitive value\nError: context deadline exceeded")
        with patch("fleet_gate.run", side_effect=failed), patch("builtins.print") as report:
            with self.assertRaises(subprocess.CalledProcessError):
                gate.runtime({"AWS_PROFILE": "apply"}, "apply-approved", "plan.tfplan")
        report.assert_called_once_with('{"operation_id":"approved-operation","terraform_failure":"request_timeout"}', flush=True)

    def test_apply_and_verify_timeouts_cover_metal_boot(self):
        for kind, apply_timeout, verify_timeout in (("nested", 1800, 1800), ("metal", 2700, 3600)):
            with self.subTest(kind=kind), patch("fleet_gate.run") as run:
                gate = Gate.__new__(Gate)
                gate.config = {"deployment": {"virtualization": kind}, "host_helper": "fixture-helper"}
                gate.root = Path(".")
                gate.current = {"operation_id": "approved-operation"}
                gate.runtime({"AWS_PROFILE": "apply"}, "apply-approved", "plan.tfplan")
                self.assertEqual(run.call_args.kwargs["timeout"], apply_timeout)
                run.return_value = '{"verified":true}'
                gate.hook("verify-enrollment", Path("handoff.json"))
                self.assertEqual(run.call_args.kwargs["timeout"], verify_timeout)
                gate.hook("internet-close", Path("request.json"))
                self.assertEqual(run.call_args.kwargs["timeout"], 10)
                gate.hook("verify-empty", Path("receipt.json"))
                self.assertEqual(run.call_args.kwargs["timeout"], 900)

    def test_bundled_host_helper_uses_the_checksum_pinned_controller_environment(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for name in ("private", "inbox"):
                (base / name).mkdir()
            config = {"module_commit": "a" * 40, "host_id": "host", "host_helper": "/controller/fleet_host.py",
                      "bundled_module": True, "python": "/usr/bin/python3.12"}
            gate = Gate(config, base, verify_paths=False)
            manifest = base / "deployment.json"
            with patch("fleet_gate.run", return_value='{"verified":true}') as run:
                gate.hook("preflight", manifest)
            run.assert_called_once_with("/usr/bin/python3.12", "/controller/fleet_host.py", "preflight",
                                        str(manifest), timeout=900)

    def test_bundled_teardown_fence_release_and_renew_use_configured_python(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            fence = operation / "teardown-fence.json"
            write(fence, {"destroy_started": False})
            gate = Gate.__new__(Gate)
            gate.config = {"bundled_module": True, "python": "/usr/bin/python3.12",
                           "host_helper": "/controller/fleet_host.py"}
            gate.runtime = Mock(return_value="destroyed")
            with (patch("fleet_gate.threading", Thread=Thread) as threads,
                  patch("fleet_gate.run") as run):
                threads.Event.return_value.wait.side_effect = [False, True]
                gate.release_teardown_fence(operation)
                self.assertEqual(gate.runtime_with_fence_renew(operation, {}, "destroy"), "destroyed")
            self.assertEqual(run.call_args_list, [
                call("/usr/bin/python3.12", "/controller/fleet_host.py", "teardown-fence-release", str(fence), timeout=120),
                call("/usr/bin/python3.12", "/controller/fleet_host.py", "teardown-fence-renew", str(fence), timeout=120),
            ])
            gate.runtime.assert_called_once_with({}, "destroy")

    def test_replacement_before_enrollment_uses_its_own_ssh_key_through_teardown(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            host = Host.__new__(Host)
            host.cache = root / 'host-enrollment.json'
            host.account, host.region, host.name = '123456789012', 'us-east-2', 'fleet'
            host.api = Mock(return_value={'verified': True})
            host.instance = Mock()
            host.ssm = Mock(return_value='ssh-ed25519 replacement-key comment')
            old, replacement = 'i-0123456789abcdef0', 'i-0123456789abcdef1'
            old_cache = {'instance_id': old, 'host_key': 'ssh-ed25519 former-key'}
            write(host.cache, old_cache)
            host.complete_teardown({'instance_id': old}, revoke=True)
            self.assertFalse(host.cache.exists())
            # A controller updated after the first teardown can still have its old cache.
            write(host.cache, old_cache)
            operation = root / str(uuid.uuid4())
            operation.mkdir()
            receipt = operation / 'receipt.json'
            write(receipt, {'instance_id': replacement, 'account_id': host.account, 'region': host.region, 'name': host.name})
            pending = {'operation_id': operation.name, 'fence_token': 'new-token', 'destroy_started': False}
            host.remote = Mock(side_effect=[{'verified': True, 'fence': pending},
                                            {'verified': True, 'fence': {**pending, 'destroy_started': True}}])
            host.drain(receipt)
            host.teardown_fence('teardown-fence-begin', operation / 'teardown-fence.json')
            self.assertTrue(read(operation / 'teardown-fence.json')['destroy_started'])
            self.assertEqual([args.args[:3] for args in host.remote.call_args_list], [
                (replacement, 'drain', 'ssh-ed25519 replacement-key'),
                (replacement, 'teardown-fence-begin', 'ssh-ed25519 replacement-key'),
            ])
            host.complete_teardown({'instance_id': replacement}, revoke=True)
            self.assertFalse(host.cache.exists())
            self.assertEqual(host.api.call_args_list, [call('revoke', {'instance_id': old}, timeout=10),
                                                       call('revoke', {'instance_id': replacement}, timeout=10)])

    def test_apply_prepares_elb_role_only_for_an_approved_public_endpoint(self):
        from aws_transport import ElbApprovalExpired

        for mode, existing_network, approved, expired in (("public", False, True, False), ("private", False, True, False),
                                                          ("public", True, True, False), ("public", False, False, False),
                                                          ("public", False, True, True)):
            with self.subTest(mode=mode, existing_network=existing_network, approved=approved), tempfile.TemporaryDirectory() as scratch:
                gate = Gate.__new__(Gate)
                gate.private = Path(scratch)
                gate.config = {"aws_transport": {"apply": ["iam:CreateServiceLinkedRole"]},
                               "deployment": {"endpoint": {"mode": mode}, "existing_network": existing_network}}
                operation = gate.private / "operation"
                operation.mkdir()
                manifest = {"action": "apply", "state_lineage": "state", "state_serial": 1, "plan_sha256": "b" * 64,
                            "expires_at_ms": 9999999999999}
                exact = encoded(manifest)
                write(operation / "prepared.json", exact)
                frame = {"operation_id": operation.name, "command": {"manifest": exact}}
                env = {"AWS_PROFILE": "apply"}
                gate.environment = Mock(return_value=env)
                gate.state_version = Mock(return_value=("state", 1))
                gate.verify_execute_approvals = Mock(return_value=approved)
                gate.hook, gate.onboarding_time, gate.verify_relaunch, gate.emit = Mock(), Mock(), Mock(), Mock()
                gate.capture_handoff, gate.verify_host = Mock(), Mock()
                calls = Mock()
                gate.aws_transport = Mock(return_value=calls.transport)
                gate.runtime = calls.runtime

                def prepare_role(expiration):
                    self.assertEqual(expiration, manifest["expires_at_ms"])
                    gate.verify_execute_approvals.assert_called_once()
                    gate.emit.assert_not_called()
                    self.assertFalse((operation / "dispatch.json").exists())
                    if expired:
                        raise ElbApprovalExpired()

                calls.transport.ensure_elb_service_role.side_effect = prepare_role
                self.assertEqual(gate.execute_plan(frame, operation), approved)
                expected = [call.runtime({**env, "PPR_TF_LOCK_OWNER": operation.name}, "apply-approved",
                                         operation / "plan.tfplan", "--sha256", manifest["plan_sha256"])]
                if expired:
                    self.assertEqual(read(operation / "execute-cancelled.json"), digest(exact))
                    self.assertFalse((operation / "dispatch.json").exists())
                    gate.emit.assert_called_once_with(frame, "recovery_required")
                    expected = []
                if mode == "public" and not existing_network and approved:
                    gate.aws_transport.assert_called_once_with(env)
                    expected.insert(0, call.transport.ensure_elb_service_role(manifest["expires_at_ms"]))
                else:
                    gate.aws_transport.assert_not_called()
                self.assertEqual(calls.method_calls, expected if approved else [])

    def test_inconclusive_durable_reconcile_stays_in_inbox_without_emitting_a_result(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ('private', 'inbox'):
                (base / directory).mkdir()
            config = {'account_id': 'tenant', 'pilot_id': str(uuid.uuid4()), 'module_commit': 'a' * 40, 'host_id': 'host'}
            gate = Gate(config, base, verify_paths=False)
            operation, check = str(uuid.uuid4()), str(uuid.uuid4())
            frame = {'type': 'fleet.operation.request', 'account_id': 'tenant', 'pilot_id': config['pilot_id'],
                     'operation_id': operation, 'revision_sha256': 'b' * 64}
            gate.emit(frame, 'recovery_required')
            frame['command'] = {'kind': 'reconcile', 'check_id': check, 'durable_result': True}
            path = gate.inbox / f'{operation}.reconcile-{check}.json'
            write(path, frame)
            gate.reconcile = Mock(return_value=False)
            gate.process_inbox(path)
            self.assertTrue(path.exists())
            self.assertFalse((gate.results / f'{check}.json').exists())
            self.assertEqual(gate.current['sequence'], 1)

    def test_teardown_after_failed_launch_or_terminated_enrolled_instance(self):
        for state in ('failed', 'failed-recovery', 'terminated'):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as scratch:
                base = Path(scratch)
                for directory in ('private', 'inbox'):
                    (base / directory).mkdir()
                config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40,
                          "host_id": "fixture-host", "stack_arn": "fixture-stack", "passkeys": "fixture-trust",
                          "deployment": {"region": "us-east-1"}}
                gate = Gate(config, base, verify_paths=False)
                gate.verify_teardown_inventory = Mock()
                target = {"address": "module.vpc.aws_vpc.this[0]", "id": "vpc-12345678"}
                live = set()
                launches = []
                planning = {"destroy": False}
                instance = 'i-0123456789abcdef0' if state == 'terminated' else None
                receipt = {"instance_id": instance, "ids": {"vpc": target["id"]}}
                revocations = []
                revision = encoded({"estimates": {"selected": {"high": 100}}})

                def terraform(_env, command, *args):
                    if command == 'plan':
                        planning['destroy'] = '-destroy' in args
                    return '{}'

                def runtime(_env, command, *args):
                    if command == 'apply-approved':
                        live.add(target['id'])
                        launches.append('RunInstances')
                        if instance is None:
                            raise subprocess.CalledProcessError(1, ['aws', 'ec2', 'run-instances'])
                        live.add(instance)
                    if command == 'receipt':
                        self.assertIn(target['id'], live)
                        return encoded(receipt)
                    if command == 'destroy':
                        self.assertEqual(read(args[args.index('--receipt') + 1]), receipt)
                        live.remove(target['id'])
                    if command == 'verify-empty':
                        self.assertEqual(read(args[0]), receipt)
                        self.assertFalse(live)
                    if command == 'summary':
                        return encoded({"delete_targets": [target] if planning['destroy'] else [],
                                        "monthly_base_estimate_usd": {"on_demand": 50}, "account_id": "123456789012",
                                        "region": "us-east-1", "deployment": "fixture", "plan_sha256": "b" * 64,
                                        "deployment_sha256": "c" * 64, "data_origin": "https://fixture.example"})
                    return '{}'

                def hook(action, path):
                    if action == 'teardown-complete':
                        self.assertEqual(read(path)['instance_id'], instance)
                        revocations.append(instance)
                        if instance and len(revocations) == 1:
                            raise subprocess.CalledProcessError(1, ['host-helper'])
                    elif action != 'preflight' and not (instance and action == 'enroll-and-verify'):
                        raise ValueError(f'{action} requires a runtime instance')

                gate.pin_module = Mock()
                gate.environment = Mock(return_value={'AWS_PROFILE': 'fixture'})
                gate.state_version = Mock(side_effect=lambda _: (str(uuid.NAMESPACE_URL) if live else None, len(live)))
                gate.terraform = Mock(side_effect=terraform)
                gate.runtime = Mock(side_effect=runtime)
                gate.hook = Mock(side_effect=hook)
                frame = {"type": "fleet.operation.request", **{key: config[key] for key in ('account_id', 'pilot_id')},
                         "operation_id": str(uuid.uuid4()), "revision_sha256": digest(revision)}

                def prepare(action, recovery=False):
                    gate.step({**frame, 'command': {'kind': 'prepare', 'action': action, 'revision': 1,
                                                    'revision_json': revision, 'recovery': recovery}})
                    self.assertEqual(gate.current['phase'], 'prepared')

                def execute():
                    exact = gate.current['manifest']
                    return gate.step({**frame, 'command': {'kind': 'execute', 'manifest': exact, 'assertion': {}}})

                def ec2(argv, **_options):
                    self.assertEqual(argv[5:9], ['ec2', 'describe-instances', '--instance-ids', instance])
                    self.assertNotIn(instance, live)
                    return subprocess.CompletedProcess(argv, 0, encoded({'Reservations': [{'Instances': [
                        {'InstanceId': instance, 'State': {'Name': 'terminated'}}]}]}), '')

                with patch('fleet_gate.deployment_for', return_value={'deployment': {'purchase': 'on-demand'}}), \
                        patch('fleet_gate.run'), patch('fleet_gate.subprocess.run', side_effect=ec2) as describe, \
                        patch('fleet_gate.time.time', return_value=100) as clock:
                    prepare('apply')
                    execute()
                    self.assertEqual(gate.current['phase'], 'verified' if instance else 'quarantined')
                    if instance:
                        live.remove(instance)
                    if state == 'failed-recovery':
                        operation = gate.private / frame['operation_id']
                        prepared = read(operation / 'prepared.json')
                        dispatch = read(operation / 'dispatch.json')
                        gate.step({**frame, 'command': {'kind': 'prepare', 'action': 'apply', 'revision': 1,
                                                        'revision_json': revision, 'recovery': True}})
                        self.assertEqual(gate.current['phase'], 'quarantined')
                        self.assertEqual(read(operation / 'prepared.json'), prepared)
                        self.assertEqual(read(operation / 'dispatch.json'), dispatch)
                    self.assertEqual(len(launches), 1)
                    frame['operation_id'] = str(uuid.uuid4())
                    prepare('teardown')
                    approved = json.loads(gate.current['manifest'])
                    self.assertEqual(approved['delete_targets'], [target])
                    self.assertEqual(approved['host_instance_id'], instance)
                    self.assertTrue(execute())
                    if instance:
                        self.assertEqual(gate.current['phase'], 'recovery_required')
                        clock.return_value = 115
                        gate.step({**frame, 'command': {'kind': 'prepare', 'action': 'teardown', 'revision': 1,
                                                        'revision_json': revision, 'recovery': True}})
                        self.assertEqual(revocations, [instance, instance])
                    self.assertEqual(gate.current['phase'], 'empty')
                    self.assertFalse(live)
                    self.assertEqual(describe.call_count, 2 if instance else 0)
                    self.assertEqual([entry.args[1] for entry in gate.runtime.call_args_list].count('destroy'), 1)

    def test_reconcile_result_survives_crash_after_marking_request_complete(self):
        class Crash(BaseException):
            pass

        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ('private', 'inbox'):
                (base / directory).mkdir()
            config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40,
                      "host_id": "fixture-host"}
            gate = Gate(config, base, verify_paths=False)
            check, op = str(uuid.uuid4()), str(uuid.uuid4())
            (gate.private / op).mkdir()
            frame = {"type": "fleet.operation.request", **{key: config[key] for key in ('account_id', 'pilot_id')},
                     "operation_id": op, "revision_sha256": "b" * 64,
                     "command": {"kind": "reconcile", "check_id": check}}
            path = gate.inbox / f"{op}.reconcile-{check}.json"
            write(path, frame)
            gate.emit(frame, 'recovery_required')
            gate.reconcile = Mock(return_value=None)

            def crash_after_marker(path, value, **kwargs):
                write(path, value, **kwargs)
                if path.name == f'checked-{check}':
                    raise Crash()

            with patch('fleet_gate.write', side_effect=crash_after_marker), self.assertRaises(Crash):
                gate.process_inbox(path)
            restarted = Gate(config, base, verify_paths=False)
            restarted.process_inbox(path)
            self.assertFalse(path.exists())
            self.assertEqual(read(restarted.progress)['sequence'], 2)

    def test_durable_reconcile_replays_exact_result_at_each_filesystem_boundary(self):
        class Crash(BaseException):
            pass

        for boundary in ('before-result', 'after-result', 'after-snapshot', 'after-ack'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as scratch:
                base = Path(scratch)
                for directory in ('private', 'inbox'):
                    (base / directory).mkdir()
                config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40,
                          "host_id": "fixture-host"}
                gate = Gate(config, base, verify_paths=False)
                check, op = str(uuid.uuid4()), str(uuid.uuid4())
                (gate.private / op).mkdir()
                identity = {key: config[key] for key in ('account_id', 'pilot_id')}
                frame = {"type": "fleet.operation.request", **identity, "operation_id": op, "revision_sha256": "b" * 64,
                         "command": {"kind": "reconcile", "check_id": check, "durable_result": True}}
                request = gate.inbox / f"{op}.reconcile-{check}.json"
                pending = gate.results / f"{check}.json"
                marker = gate.private / op / f"ack-{check}"
                write(request, frame)
                gate.emit({"operation_id": op, "revision_sha256": frame['revision_sha256']}, 'recovery_required')
                gate.reconcile = Mock(side_effect=lambda frame, _: gate.emit(frame, 'verified'))

                def crash_around_write(path, value, **kwargs):
                    if boundary == 'before-result' and path == pending:
                        raise Crash()
                    write(path, value, **kwargs)
                    if ((boundary == 'after-result' and path == pending)
                            or (boundary == 'after-snapshot' and path == gate.progress)):
                        raise Crash()

                with patch('fleet_gate.write', side_effect=crash_around_write):
                    if boundary == 'after-ack':
                        gate.process_inbox(request)
                    else:
                        with self.assertRaises(Crash):
                            gate.process_inbox(request)
                gate = Gate(config, base, verify_paths=False)
                gate.reconcile = Mock(side_effect=lambda frame, _: gate.emit(frame, 'verified'))
                gate.process_inbox(request)
                self.assertEqual(gate.reconcile.call_count, int(boundary == 'before-result'))
                self.assertFalse(request.exists())
                expected = {"check_id": check, "operation_id": op, "revision_sha256": frame['revision_sha256'],
                            "sequence": 2, "phase": "verified"}
                self.assertEqual(read(pending), expected)
                self.assertEqual(read(gate.progress)['sequence'], 2)
                ack = gate.inbox / f'ack-{check}.json'
                ack_frame = {key: expected[key] for key in ('check_id', 'operation_id', 'revision_sha256', 'sequence')}
                ack_frame.update(identity, type='fleet.operation.reconcile.ack')
                write(ack, {**ack_frame, 'sequence': 3})
                gate.process_inbox(ack)
                self.assertEqual(read(pending), expected)
                write(ack, ack_frame)

                def crash_after_ack(path, value, **kwargs):
                    write(path, value, **kwargs)
                    if path == marker:
                        raise Crash()

                if boundary == 'after-ack':
                    with patch('fleet_gate.write', side_effect=crash_after_ack), self.assertRaises(Crash):
                        gate.process_inbox(ack)
                    self.assertTrue(pending.exists())
                    gate = Gate(config, base, verify_paths=False)
                gate.process_inbox(ack)
                self.assertTrue(marker.exists())
                self.assertFalse(pending.exists())
                write(request, frame)
                gate.reconcile = Mock(side_effect=AssertionError('acknowledged check was executed again'))
                gate.process_inbox(request)
                self.assertFalse(pending.exists())
                self.assertFalse(request.exists())

    def test_new_check_reads_aws_and_reports_a_resource_recreated_after_removal(self):
        from test_provisioner import CleanupAws

        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox"):
                (base / directory).mkdir()
            fixture = CleanupAws()
            config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40,
                      "host_id": "fixture-host", "stack_arn": fixture.arn, "deployment": {
                          "account_id": fixture.account, "region": fixture.region, "name": fixture.name,
                          "vpc_cidr": fixture.cidr, "state": {"bucket": fixture.bucket, "key": fixture.state_key},
                          "endpoint": {"mode": "public", "hostname": fixture.hostname, "public_zone_id": "ZFIXTURE"},
                      }}
            gate = Gate(config, base, verify_paths=False)
            operation_id, check_id = str(uuid.uuid4()), str(uuid.uuid4())
            frame = {"type": "fleet.operation.request", "account_id": config["account_id"], "pilot_id": config["pilot_id"],
                     "operation_id": operation_id, "revision_sha256": "b" * 64}
            operation = gate.private / operation_id
            operation.mkdir()
            receipt = operation / "receipt.json"
            write(receipt, {"instance_id": None})
            write(operation / "original-teardown.json", encoded({
                "operation_id": operation_id, "revision_sha256": frame["revision_sha256"], "action": "teardown",
                "receipt_sha256": digest(receipt.read_bytes()),
            }))
            gate.emit(frame, "empty", inventory_verified=True)
            gate = Gate(config, base, verify_paths=False)
            gate.environment = Mock(return_value={"AWS_PROFILE": "teardown"})
            gate.runtime = Mock(return_value="{}")
            gate.hook = Mock()

            interface = "eni-0123456789abcdef0"
            fixture.network[("describe-network-interfaces", f"Name=vpc-id,Values={fixture.management_vpc}")] = [
                {"NetworkInterfaceId": interface},
            ]
            request = gate.inbox / f"{operation_id}.reconcile-{check_id}.json"
            write(request, {**frame, "command": {"kind": "reconcile", "check_id": check_id, "durable_result": True}})

            def cli(*argv, **_options):
                return encoded(fixture("test", fixture.region, *argv[7:]))

            with patch("fleet_gate.run", side_effect=cli):
                gate.process_inbox(request)
            self.assertIn("describe-network-interfaces", fixture.actions())
            self.assertTrue(request.exists())
            self.assertFalse((gate.results / f"{check_id}.json").exists())
            finding = read(operation / "verify-empty-retry.json")
            self.assertEqual(finding["check"], check_id)
            self.assertIn(interface, finding["detail"])
            gate.hook.assert_not_called()

    def test_unsnapshotted_empty_result_is_rechecked_on_restart_and_before_replay(self):
        for boundary in ("restart", "unreadable snapshot", "inbox replay"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as scratch:
                base = Path(scratch)
                for directory in ("private", "inbox"):
                    (base / directory).mkdir()
                config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40,
                          "host_id": "fixture-host"}
                gate = Gate(config, base, verify_paths=False)
                operation_id, check_id = str(uuid.uuid4()), str(uuid.uuid4())
                operation = gate.private / operation_id
                operation.mkdir()
                receipt = operation / "receipt.json"
                write(receipt, {"instance_id": None})
                frame = {"type": "fleet.operation.request", "account_id": config["account_id"], "pilot_id": config["pilot_id"],
                         "operation_id": operation_id, "revision_sha256": "b" * 64,
                         "command": {"kind": "reconcile", "check_id": check_id, "durable_result": True}}
                exact = encoded({"operation_id": operation_id, "revision_sha256": frame["revision_sha256"], "action": "teardown",
                                 "receipt_sha256": digest(receipt.read_bytes())})
                write(operation / "prepared.json", exact)
                write(operation / "original-teardown.json", exact)
                request = gate.inbox / f"{operation_id}.reconcile-{check_id}.json"
                write(request, frame)
                prior = {"operation_id": operation_id, "revision_sha256": frame["revision_sha256"],
                         "sequence": 4, "phase": "recovery_required"}
                gate.save_progress(prior)
                pending = gate.results / f"{check_id}.json"
                interrupted_result = {**prior, "sequence": 5, "phase": "empty", "check_id": check_id}
                if boundary != "inbox replay":
                    write(pending, interrupted_result)
                    if boundary == "unreadable snapshot":
                        pending.with_suffix(".snapshot").write_text("{")
                    gate = Gate(config, base, verify_paths=False)
                    self.assertFalse(pending.exists())
                else:
                    write(pending, interrupted_result)
                self.assertEqual(read(gate.progress), prior)
                gate.environment = Mock(return_value={})
                gate.runtime = Mock(return_value="{}")
                gate.verify_teardown_inventory = Mock(side_effect=[ValueError("AWS inventory unavailable"), None])
                gate.hook = Mock()
                with patch("fleet_gate.time.time", return_value=100) as clock:
                    gate.process_inbox(request)
                    self.assertTrue(request.exists())
                    self.assertFalse(pending.exists())
                    self.assertEqual(read(gate.progress), {**prior, "sequence": 5, "reason": "verify_empty_inconclusive"})
                    gate.hook.assert_not_called()
                    gate.verify_teardown_inventory.assert_called_once_with({}, receipt)
                    clock.return_value = 115
                    gate.process_inbox(request)
                self.assertFalse(request.exists())
                self.assertEqual(gate.verify_teardown_inventory.call_count, 2)
                confirmed_result = {**interrupted_result, "sequence": 6}
                self.assertEqual(read(pending), confirmed_result)
                self.assertEqual(read(pending.with_suffix(".snapshot")), confirmed_result)
                self.assertEqual(read(gate.progress), confirmed_result)
                gate = Gate(config, base, verify_paths=False)
                gate.verify_teardown_inventory = Mock(side_effect=AssertionError("a committed result was rechecked"))
                write(request, frame)
                gate.process_inbox(request)
                self.assertFalse(request.exists())
                self.assertEqual(read(pending), confirmed_result)

    def test_invalid_frames_are_retained_in_private_quarantine(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            gate = Gate.__new__(Gate)
            gate.config = {'account_id': 'tenant', 'pilot_id': str(uuid.uuid4())}
            gate.private = root / 'private'
            gate.private.mkdir(mode=0o700)
            gate.step = Mock()
            malformed = root / 'malformed.json'
            malformed.write_text('{"broken":')
            foreign = root / 'foreign.json'
            foreign.write_text(encoded({'type': 'fleet.operation.request', 'operation_id': str(uuid.uuid4()),
                                        'command': {'kind': 'prepare'}, 'account_id': 'foreign'}))
            expected = {malformed.read_bytes(), foreign.read_bytes()}
            for path in (malformed, foreign):
                gate.process_inbox(path)
                self.assertFalse(path.exists())
            rejected = gate.private / 'rejected'
            self.assertEqual({path.read_bytes() for path in rejected.glob('*.json')}, expected)
            if os.name != 'nt':
                self.assertEqual(rejected.stat().st_mode & 0o777, 0o700)
            gate.step.assert_not_called()

    def test_approved_different_manifest_bytes_never_reach_dispatch(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            gate = Gate.__new__(Gate)
            gate.config = {'passkeys': '/test/passkeys'}
            gate.environment = Mock()
            revision = 'a' * 64
            exact = encoded({'action': 'teardown', 'revision_sha256': revision, 'expires_at_ms': 9999999999999})
            replacement = exact + '\n'  # Still the same JSON fields, with a distinct passkey challenge.
            assertion = {'signed_challenge': digest(replacement)}
            write(operation / 'prepared.json', exact)
            frame = {'revision_sha256': revision, 'command': {'manifest': replacement, 'assertion': assertion}}

            def verify(*_, data, **__):
                challenge = json.loads(data)
                self.assertEqual(challenge['assertion']['signed_challenge'], digest(challenge['manifest']))

            verify(data=encoded(frame['command']))
            with patch('fleet_gate.run', side_effect=verify) as run, self.assertRaisesRegex(ValueError, 'match prepared bytes'):
                gate.execute(frame, operation)
            run.assert_not_called()
            gate.environment.assert_not_called()
            self.assertFalse((operation / 'dispatch.json').exists())

    @unittest.skipUnless(os.name == 'posix' and shutil.which('flock'), 'Linux bootstrap entrypoint')
    def test_failed_cloud_init_repairs_only_official_ubuntu_mirror_and_retries(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / 'ubuntu.sources'
            bootstrap = root / 'paperplanes-bootstrap'
            ready = root / 'ready'
            source.write_text('URIs: https://archive.ubuntu.com/ubuntu/\n'
                              'URIs: https://security.ubuntu.com/ubuntu/\n'
                              'URIs: https://custom.example/ubuntu/\nSigned-By: /usr/share/keyrings/ubuntu.gpg\n')
            (root / 'cloud-init').write_text('#!/bin/sh\nprintf "status: %s\\n" "$CLOUD_STATE"\nexit 1\n')
            (root / 'systemctl').write_text('#!/bin/sh\nprintf "%s\\n" "$FINAL_STATE"\n')
            bootstrap.write_text(f'#!/bin/sh\nset -eu\ngrep -q "https://us-east-2.ec2.archive.ubuntu.com/" "{source}"\ntouch "{ready}"\n')
            for path in (bootstrap, root / 'cloud-init', root / 'systemctl'):
                path.chmod(0o700)
            script = Path(__file__).with_name('fleet_host_bootstrap.sh').read_text()
            keys = root / 'handoff'
            keys.mkdir()
            for name in ('client.key', 'client.csr', 'authority.der'):
                (keys / name).write_text('fixture\n')
            host_key = root / 'host.pub'
            host_key.write_text('fixture host key\n')
            for original, fixture in (('/etc/apt/sources.list.d/ubuntu.sources', source),
                                      ('/usr/local/sbin/paperplanes-bootstrap', bootstrap),
                                      ('/var/lib/paperplanes-bootstrap/ready', ready),
                                      ('/run/paperplanes-fleet-bootstrap.lock', root / 'bootstrap.lock'),
                                      ('/var/log/cloud-init-output.log', root / 'first.log'),
                                      ('/var/log/paperplanes-setup-retry.log', root / 'retry.log'),
                                      ('/var/lib/paperplanes-bootstrap/fleet-handoff', keys),
                                      ('/etc/ssh/ssh_host_ed25519_key.pub', host_key),
                                      ('${AWS::Region}', 'us-east-2'), ('/var/lib/paperplanes-bootstrap', root)):
                script = script.replace(original, str(fixture))

            def run_bootstrap(cloud, final, operation='Bootstrap'):
                env = {**os.environ, 'PATH': f'{root}:' + os.environ['PATH'], 'CLOUD_STATE': cloud, 'FINAL_STATE': final}
                return subprocess.run(['sh', '-c', script.replace('{{Operation}}', operation)],
                                      capture_output=True, env=env).returncode

            self.assertEqual(run_bootstrap('running', 'activating'), 75)
            self.assertEqual(run_bootstrap('running', 'activating', 'RetrySetup'), 75)
            self.assertFalse(ready.exists())
            self.assertEqual(run_bootstrap('error', 'failed'), 76)
            self.assertFalse(ready.exists())
            self.assertEqual(run_bootstrap('error', 'failed', 'RetrySetup'), 0)
            self.assertTrue(ready.exists())
            self.assertEqual(source.read_text(), 'URIs: https://us-east-2.ec2.archive.ubuntu.com/ubuntu/\n'
                             'URIs: https://security.ubuntu.com/ubuntu/\n'
                             'URIs: https://custom.example/ubuntu/\nSigned-By: /usr/share/keyrings/ubuntu.gpg\n')
            bootstrap.unlink()
            self.assertEqual(run_bootstrap('error', 'failed'), 0)

    @unittest.skipUnless(os.name == 'posix', 'Linux enrollment entrypoint')
    def test_enrollment_validates_local_service_and_leaves_connection_to_the_gateway_check(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / 'client.key').write_text('test key')
            pilot = root / 'pilot'
            pilot.write_text('#!/bin/sh\n[ "$1" = check-config ]\n')
            systemctl = root / 'systemctl'
            systemctl.write_text('#!/bin/sh\n[ "$*" = "is-active --quiet pilot.service" ]\n')
            for executable in (pilot, systemctl):
                executable.chmod(0o700)
            bootstrap = root / 'bootstrap.json'
            bootstrap.write_text('{"max_sandboxes": 7}')
            runtime = root / 'server.env'
            runtime.write_text('MAX_SANDBOXES=7\n')
            installed = root / 'installed-pilot.toml'
            document = {'operation_id': str(uuid.uuid4()), 'pilot_toml': '[policy]\nmax_concurrent_sandboxes=7\n',
                        'trust': '{"max_sandboxes": 7}',
                        'trust_sha256': 'digest', 'gateway': 'wss://fixture/pilot',
                        'console_ca': 'ca', 'enrollment': {'certificate': 'cert', 'client_ca': 'ca'}}

            def installer(*args, env):
                self.assertEqual(args[:4], ('/usr/bin/timeout', '--kill-after=5s', '120s',
                                           '/usr/local/sbin/paperplanes-enroll'))
                shim = Path(env['PATH'].split(':')[0]) / 'pilot'
                fixture = shim.read_text().replace('/usr/local/bin/pilot', str(pilot)).replace('systemctl ', f'{systemctl} ')
                subprocess.run(['sh', '-c', fixture, 'pilot', 'status'], check=True, env=env)
                self.assertEqual(Path(env['PPR_FLEET_GATEWAY_CA']).read_text(), 'ca')
                self.assertEqual(env['PP_GUIDED_RELEASE_FINISHED_DISKS'], '1')
                if not installed.exists():
                    installed.write_text(document['pilot_toml'])
                    raise subprocess.CalledProcessError(124, ['/usr/bin/timeout'])
                self.assertEqual(installed.read_text(), document['pilot_toml'])


            with patch.multiple(fleet_host_remote, ROOT=root, BOOTSTRAP_CONFIG=bootstrap, SERVER_ENV=runtime, PILOT_CONFIG=installed), \
                    patch.object(fleet_host_remote, 'check_host_pilot_version'), \
                    patch.object(fleet_host_remote, 'command', side_effect=installer) as launch:
                for mismatch in ({'trust': '{"max_sandboxes": 6}'},
                                 {'pilot_toml': '[policy]\nmax_concurrent_sandboxes=6\n'}):
                    with self.assertRaisesRegex(ValueError, 'sandbox limit differs'):
                        fleet_host_remote.enroll(document | mismatch)
                for path, contents in ((bootstrap, '{"max_sandboxes": 6}'), (runtime, 'MAX_SANDBOXES=6\n')):
                    original = path.read_text()
                    path.write_text(contents)
                    with self.assertRaisesRegex(ValueError, 'sandbox limit differs'):
                        fleet_host_remote.enroll(document)
                    path.write_text(original)
                launch.assert_not_called()
                with self.assertRaises(subprocess.CalledProcessError):
                    fleet_host_remote.enroll(document)
                self.assertFalse((root / 'installed').exists())
                self.assertEqual(installed.read_text(), document['pilot_toml'])
                for found in ('0', '6', 'missing'):
                    original = ('[policy]\n' if found == 'missing' else f'[policy]\nmax_concurrent_sandboxes={found}\n')
                    installed.write_text(original)
                    expected = repr(found) if found == 'missing' else found
                    with self.assertRaisesRegex(ValueError, f'expected 7, found {expected}'):
                        fleet_host_remote.enroll(document)
                    self.assertEqual(installed.read_text(), original)
                    self.assertFalse((root / 'installed').exists())
                self.assertEqual(launch.call_count, 1)

                # Restore the file from the interrupted alpha.8 setup. Its
                # ordinary retry keeps the installed policy and completes.
                installed.write_text(document['pilot_toml'])
                fleet_host_remote.enroll(document)
                fleet_host_remote.enroll(document)
                self.assertEqual((root / 'installed').read_text(), document['operation_id'])
                self.assertEqual(launch.call_count, 2)
                self.assertEqual(installed.read_text(), document['pilot_toml'])
                self.assertEqual((root / 'client.key').read_text(), 'test key')

    def test_teardown_releases_only_the_approved_detached_nat_address(self):
        allocation, address = "eipalloc-0123456789abcdef0", "module.host.aws_eip.nat[0]"
        ours = [{"Key": key, "Value": value} for key, value in
                {"Name": "fleet", "PaperplanesDeployment": "fleet", "ppr.owner": "operator"}.items()]
        eip = {"mode": "managed", "type": "aws_eip", "instances": [{"attributes": {"id": allocation}}]}
        # Terraform keeps these after a launch that failed, for resources with a count of zero.
        empty = [{"mode": "managed", "type": "aws_route53_record", "instances": []}, {"mode": "data", "type": "aws_vpc", "instances": []}]
        vpc = {"mode": "managed", "type": "aws_vpc", "instances": [{"attributes": {"id": "vpc-1"}}]}
        note = {"mode": "managed", "type": "terraform_data", "instances": [{"attributes": {"id": "note"}}]}
        free, held = {"Tags": ours}, {"Tags": ours, "AssociationId": "eipassoc-1"}

        def attempt(resources=(eip,), described=(free, None), serial=2, lineage="fleet-lineage", after=2, target=address,
                    ids=(allocation,), expires_at_ms=9999999999999):
            with tempfile.TemporaryDirectory() as scratch, patch("fleet_gate.run") as run, patch("fleet_gate.time.sleep"), \
                    patch("builtins.print") as log:
                receipt = Path(scratch) / "receipt.json"
                write(receipt, {"ids": {"aws_eip": list(ids)}})
                manifest = {"receipt_sha256": digest(receipt.read_bytes()), "state_lineage": "fleet-lineage", "state_serial": 1,
                            "delete_targets": [{"address": target, "id": allocation}], "region": "us-east-2",
                            "expires_at_ms": expires_at_ms}
                gate = Gate.__new__(Gate)
                gate.config = {"deployment": {"name": "fleet", "owner": "operator"}}
                gate.terraform = Mock(side_effect=lambda env, *args: {
                    ("state", "pull"): encoded({"lineage": lineage, "serial": serial, "resources": list(resources)}),
                    ("state", "list"): address}.get(args[:2], ""))
                gate.state_version = Mock(return_value=("fleet-lineage", after))
                gate.describe_address = Mock(side_effect=described)
                finished = gate.finish_detached_address({"AWS_PROFILE": "teardown"}, receipt, manifest)
                forgot = [call.args[1:] for call in gate.terraform.call_args_list if call.args[2] == "rm"]
                self.assertIn(forgot, ([], [("state", "rm", "-lock-timeout=2m", address)]))
                for call in run.call_args_list:
                    self.assertEqual(call.args, ("aws", "--profile", "teardown", "--region", "us-east-2", "ec2", "release-address",
                                                 "--allocation-id", allocation))
                kept = [json.loads(call.args[0])["failure"] for call in log.call_args_list]
                self.assertEqual(finished, not kept)
                return run.call_count, len(forgot), *kept

        self.assertEqual(attempt(), (1, 1))
        self.assertEqual(attempt(expires_at_ms=1), (0, 0, "approval_expired"))
        self.assertEqual(attempt([eip, *empty]), (1, 1))
        self.assertEqual(attempt(empty), (0, 0))
        self.assertEqual(attempt(described=[held, held, free, None]), (1, 1))
        # Nothing in AWS belongs to this entry, so the address is still the last thing there.
        self.assertEqual(attempt([note, eip], described=[held, held, free, None]), (1, 1))
        self.assertEqual(attempt([note]), (0, 0))
        self.assertEqual(attempt(described=[None, None]), (0, 1))
        self.assertEqual(attempt([eip, vpc]), (1, 1, "other_resources_left"))
        for options, reason in (
                ({"resources": [vpc]}, "0_addresses_in_state"), ({"resources": [eip, eip]}, "2_addresses_in_state"),
                ({"resources": [eip, vpc], "described": [held]}, "address_still_attached"),
                ({"described": [held] * 6}, "address_still_attached"), ({"described": [{"Tags": [{"Key": "Name", "Value": "other"}]}]}, "address_tags"),
                ({"described": subprocess.TimeoutExpired("aws", 30)}, "TimeoutExpired"), ({"lineage": "other"}, "state_lineage"),
                ({"serial": 1}, "state_serial"), ({"target": "module.other"}, "address_not_approved"), ({"ids": ()}, "address_not_approved")):
            with self.subTest(reason=reason, options=options):
                self.assertEqual(attempt(**options), (0, 0, reason))
        self.assertEqual(attempt(described=[free, free]), (1, 0, "address_still_in_aws"))
        self.assertEqual(attempt(after=3), (1, 0, "state_changed"))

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

        storage = {"bucket": "sandbox-backup-fixture", "account": "account-fixture", "region": local["region"]}
        with self.assertRaisesRegex(ValueError, "reviewed backup storage"):
            deployment_for(revision, config | {"sandbox_backup": storage})
        reviewed = revision | {"sandbox_backups": {"bucket": storage["bucket"], "retention_days": 7}}
        self.assertEqual(deployment_for(reviewed, config | {"sandbox_backup": storage}), {"deployment": local})
        with self.assertRaisesRegex(ValueError, "reviewed backup storage"):
            deployment_for(reviewed, config)
        self.assertEqual(deployment_for(revision | {"sandbox_backups": False}, config), {"deployment": local})

        revision["network"]["egress"] = "nat-with-sandbox-internet"
        with self.assertRaisesRegex(ValueError, "requires a controller with compatible runtime"):
            deployment_for(revision, config)
        config["sandbox_internet"] = True
        self.assertEqual(deployment_for(revision, config), {"deployment": local | {"guest_egress": "internet"}})
        self.assertNotIn("guest_egress", local)
        revision["network"]["egress"] = "nat"
        self.assertEqual(deployment_for(revision, config), {"deployment": local})
        with self.assertRaisesRegex(ValueError, "explicitly selected"):
            deployment_for(revision, config | {"deployment": local | {"guest_egress": "internet"}})

        revision["host"]["market"] = "on-demand"
        with self.assertRaises(ValueError):
            deployment_for(revision, config)

        local.update(instance_type="c7i.metal-24xl", purchase="on-demand", virtualization="metal", max_sandboxes=96)
        config["sandbox_internet_toggle"] = True
        revision["host"].update(instance=local["instance_type"], type="bare-metal")
        revision["mappings"][0]["peak"] = 96
        revision["network"]["egress"] = "nat-with-sandbox-internet"
        self.assertEqual(deployment_for(revision, config), {
            "deployment": local | {"guest_egress": "internet", "managed_guest_egress": True},
        })
        local["max_sandboxes"] = 100
        self.assertTrue(deployment_for(revision, config)["deployment"]["managed_guest_egress"])
        local["max_sandboxes"] = 101
        with self.assertRaisesRegex(ValueError, "up to 100 sandbox slots"):
            deployment_for(revision, config)
        revision["network"]["egress"] = "nat"
        self.assertEqual(deployment_for(revision, config), {"deployment": local})

    def test_standalone_teardown_uses_the_pinned_passkey(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            operation_id = str(uuid.uuid4())
            gate = Gate.__new__(Gate)
            gate.verify_teardown_inventory = Mock()
            gate.config = {"passkeys": "/fake/trust"}
            gate.current = {"phase": "prepared"}
            gate.hook = Mock()
            gate.emit = Mock()
            gate.runtime = Mock()
            gate.environment = Mock(return_value={})
            gate.terraform = Mock(return_value='{"lineage":"fixture-state","serial":1}')
            write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
            manifest = {"operation_id": operation_id, "action": "teardown", "revision_sha256": "a" * 64, "expires_at_ms": 9999999999999,
                        "plan_sha256": "b" * 64, "receipt_sha256": digest((operation / "receipt.json").read_bytes()),
                        "state_lineage": "fixture-state", "state_serial": 1}
            exact = encoded(manifest)
            write(operation / "prepared.json", exact)
            frame = {"operation_id": operation_id, "revision_sha256": manifest["revision_sha256"],
                     "command": {"manifest": exact, "assertion": {}}}
            with patch("fleet_gate.run") as run:
                with self.assertRaises(ValueError):
                    gate.execute({**frame, "command": {**frame["command"], "manifest": exact + " "}}, operation)
                run.assert_not_called()
                gate.config.pop("passkeys")
                write(operation / "teardown-confirmation.json", digest(exact))
                with self.assertRaises(KeyError):
                    gate.execute(frame, operation)
                run.assert_not_called()
                gate.runtime.assert_not_called()
                gate.config["passkeys"] = "/fake/trust"
                write(operation / "teardown-confirmation.json", digest(exact + " "))
                gate.execute(frame, operation)
                run.assert_called_once_with(PILOT, "verify-fleet-approval", "--trust", "/fake/trust",
                                            data=encoded({"manifest": exact, "assertion": {}}), timeout=5)
            self.assertEqual([call.args[1] for call in gate.runtime.call_args_list], ["destroy", "verify-empty"])
            self.assertEqual([call.args[1] for call in gate.emit.call_args_list], ["destroying", "empty"])
            self.assertEqual([call.args[0] for call in gate.hook.call_args_list],
                             ["drain-check", "teardown-fence-begin", "teardown-complete"])

    def test_manager_teardown_executes_from_prepared_or_waiting_with_only_the_passkey(self):
        for phase in ("prepared", "waiting_for_confirmation"):
            for verdict in ("valid", "expired", "altered", "revision", "rejected", "malformed"):
                with self.subTest(phase=phase, verdict=verdict), tempfile.TemporaryDirectory() as scratch:
                    gate = Gate.__new__(Gate)
                    gate.private = Path(scratch)
                    operation = gate.private / str(uuid.uuid4())
                    operation.mkdir()
                    gate.config = {"aws_transport": {"plan": ["ec2:DescribeInstances"]}, "passkeys": "/fake/trust"}
                    if phase == "waiting_for_confirmation":
                        gate.config["teardown_parameter"] = "/paperplanes/ppr-0123456789abcdef/teardown"
                        gate.config["aws_transport"]["plan"].append("ssm:GetParameter")
                    gate.aws = Mock(side_effect=AssertionError("the legacy parameter must not be read"))
                    gate.emit = Mock()
                    gate.controller_instance_gone = Mock(return_value=True)
                    gate.environment = Mock(return_value={})
                    gate.terraform = Mock(return_value='{"lineage":"fixture-state","serial":1}')
                    gate.finish_teardown = Mock(return_value=True)
                    write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
                    manifest = {
                        "operation_id": operation.name, "action": "teardown",
                        "revision_sha256": "b" * 64 if verdict == "revision" else "a" * 64,
                        "expires_at_ms": 1 if verdict == "expired" else 9999999999999,
                        "plan_sha256": "c" * 64,
                        "receipt_sha256": digest((operation / "receipt.json").read_bytes()),
                        "state_lineage": "fixture-state", "state_serial": 1,
                    }
                    if verdict == "malformed":
                        manifest["expires_at_ms"] = float("inf")
                    exact = encoded(manifest)
                    write(operation / "prepared.json", exact)
                    assertion = {"fixture": True}
                    frame = {"operation_id": operation.name, "revision_sha256": "a" * 64, "command": {
                        "kind": "execute", "manifest": exact + " " if verdict == "altered" else exact,
                        "assertion": assertion,
                    }}
                    gate.current = {**frame, "phase": phase}
                    with patch("fleet_gate.run") as verify:
                        if verdict == "rejected":
                            verify.side_effect = subprocess.CalledProcessError(1, [str(PILOT), "verify-fleet-approval"])
                        self.assertTrue(gate.step(frame))
                    gate.aws.assert_not_called()
                    if verdict in {"valid", "rejected"}:
                        verify.assert_called_once_with(PILOT, "verify-fleet-approval", "--trust", "/fake/trust",
                                                       data=encoded({"manifest": exact, "assertion": assertion}), timeout=5)
                    else:
                        verify.assert_not_called()
                    if verdict == "valid":
                        gate.finish_teardown.assert_called_once_with(
                            frame, operation, manifest, {"PPR_TF_LOCK_OWNER": operation.name}, True)
                        gate.emit.assert_called_once_with(frame, "destroying")
                    else:
                        self.assertFalse((operation / "dispatch.json").exists())
                        gate.finish_teardown.assert_not_called()
                        self.assertEqual(gate.emit.call_args.args[1], "recovery_required")

    def test_drain_refusal_prevents_terraform_dispatch_after_passkey_approval(self):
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
            with patch("fleet_gate.run"), self.assertRaises(subprocess.CalledProcessError):
                gate.execute(frame, operation)
            gate.hook.assert_has_calls([
                call('drain-check', operation / 'receipt.json'),
            ])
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
            operation = Path(scratch)
            receipt = operation / 'receipt.json'
            write(receipt, {'account_id': host.account, 'region': host.region, 'name': host.name, 'instance_id': instance_id})
            with self.assertRaisesRegex(ValueError, 'protected or retained'):
                host.drain(str(receipt))
            host.remote.assert_not_called()

    def test_teardown_prepare_reports_http_drain_refusal_without_console_response_body(self):
        from contextlib import redirect_stdout
        import fleet_host

        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            (base / "private").mkdir()
            (base / "inbox").mkdir()
            config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40,
                      "host_id": "fixture", "host_helper": "fleet_host.py", "aws_guard": {"on": True}}
            gate = Gate(config, base, verify_paths=False)
            frame = {"operation_id": str(uuid.uuid4()), "revision_sha256": "b" * 64,
                     "command": {"kind": "prepare", "action": "teardown"}}
            host = Host.__new__(Host)
            host.cache = base / "enrolled.json"
            host.account, host.region, host.name = "123456789012", "us-east-2", "fixture"
            host.instance = Mock()
            host.api = Mock(side_effect=HTTPError("https://fixture.example", 409, "private fixture message", {}, None))
            host.remote = Mock()
            instance_id = "i-0123456789abcdef0"
            write(host.cache, {"instance_id": instance_id, "host_key": "fixture"})

            def prepare(_frame, operation):
                receipt = operation / "receipt.json"
                write(receipt, {"account_id": host.account, "region": host.region,
                                "name": host.name, "instance_id": instance_id})
                return gate.hook("drain-check", receipt)

            def run_helper(*command, **_options):
                output = io.StringIO()
                with (patch("fleet_host.sys.argv", list(command)),
                      patch("fleet_host.os.umask"),
                      patch("fleet_host.protected", return_value="{}"),
                      patch("fleet_host.Host", return_value=host), redirect_stdout(output)):
                    try:
                        fleet_host.main()
                    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                        raise subprocess.CalledProcessError(1, command) from error
                return output.getvalue()

            gate.prepare = prepare
            with patch("fleet_gate.run", side_effect=run_helper), patch("builtins.print", side_effect=print) as journal:
                self.assertTrue(gate.step(frame))
            self.assertEqual(gate.current["phase"], "recovery_required")
            denial = read(gate.private / "aws-guard-denial.json")
            self.assertEqual(denial["operation_id"], frame["operation_id"])
            self.assertEqual(denial["code"], "teardown_drain")
            self.assertIn("HTTP 409", denial["message"])
            self.assertNotIn("private fixture message", denial["message"])
            self.assertTrue(any("HTTP 409" in str(entry.args[0]) for entry in journal.call_args_list))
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

    def test_release_teardown_fence_reads_persisted_state(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            fence = operation / "teardown-fence.json"
            write(fence, {"destroy_started": False, "fence_token": "token"})
            gate = Gate.__new__(Gate)
            gate.config = {"host_helper": "/fixture/host-helper"}
            with patch("fleet_gate.run") as run:
                gate.release_teardown_fence(operation)
            run.assert_called_once()
            write(fence, {"destroy_started": True, "fence_token": "token"})
            with patch("fleet_gate.run") as run:
                gate.release_teardown_fence(operation)
            run.assert_not_called()

    def test_original_teardown_is_saved_before_destroy_without_runtime_host(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch) / str(uuid.uuid4())
            operation.mkdir()
            gate = Gate.__new__(Gate)
            gate.config = {}
            gate.environment, gate.emit, gate.hook = Mock(), Mock(), Mock()
            gate.verify_execute_approvals = Mock(return_value=True)
            gate.state_version = Mock(return_value=('lineage', 1))
            receipt = operation / 'receipt.json'
            write(receipt, {'instance_id': None})
            manifest = {'action': 'teardown', 'state_lineage': 'lineage', 'state_serial': 1,
                        'revision_sha256': 'b' * 64, 'receipt_sha256': digest(receipt.read_bytes()),
                        'expires_at_ms': 9999999999999}
            exact = encoded(manifest)
            write(operation / 'prepared.json', exact)
            frame = {'operation_id': operation.name, 'revision_sha256': 'b' * 64, 'command': {'manifest': exact}}

            def dispatch(_frame, directory, _manifest, _env, host_gone):
                self.assertTrue(host_gone)
                self.assertEqual(read(directory / 'original-teardown.json'), exact)
                return True

            gate.finish_teardown = Mock(side_effect=dispatch)
            self.assertTrue(gate.execute(frame, operation))
            gate.hook.assert_not_called()
            write(operation / 'teardown-fence.json', {'destroy_started': False, 'fence_token': 'pending'})
            self.assertFalse(gate.teardown_destroy_can_resume(operation, frame, exact, manifest, host_gone=False))
            write(operation / 'teardown-fence.json', {'destroy_started': True, 'fence_token': 'started'})
            self.assertTrue(gate.teardown_destroy_can_resume(operation, frame, exact, manifest, host_gone=False))

    def test_completion_rejects_an_operation_or_revision_mismatch_before_aws(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch) / str(uuid.uuid4())
            operation.mkdir()
            gate = Gate.__new__(Gate)
            gate.environment, gate.runtime, gate.hook = Mock(), Mock(), Mock()
            receipt = operation / 'receipt.json'
            write(receipt, {'instance_id': None})
            frame = {'operation_id': operation.name, 'revision_sha256': 'a' * 64}
            for mismatch in ({'operation_id': str(uuid.uuid4())}, {'revision_sha256': 'b' * 64}):
                write(operation / 'original-teardown.json', encoded({**frame, **mismatch, 'receipt_sha256': digest(receipt.read_bytes())}))
                with self.assertRaisesRegex(ValueError, 'did not match the original approval'):
                    gate.complete_approved_teardown(frame, operation)
            gate.environment.assert_not_called()
            gate.runtime.assert_not_called()
            gate.hook.assert_not_called()

    def test_resume_rejects_a_changed_manifest(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation_id = str(uuid.uuid4())
            operation = Path(scratch) / operation_id
            operation.mkdir()
            gate = Gate.__new__(Gate)
            gate.config = {"passkeys": "/fake/trust", "host_helper": "/fixture/host-helper"}
            gate.current = {"phase": "recovery_required"}
            gate.hook = Mock()
            gate.emit = Mock()
            manifest = {"action": "teardown", "revision_sha256": "a" * 64, "expires_at_ms": 9999999999999}
            exact = encoded(manifest)
            frame = {"operation_id": operation_id, "revision_sha256": manifest["revision_sha256"],
                     "command": {"manifest": encoded({**manifest, "expires_at_ms": 1}), "assertion": {}}}
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact))
            write(operation / "teardown-fence.json", {"destroy_started": True, "fence_token": "token"})
            with patch("fleet_gate.run"), self.assertRaises(ValueError):
                gate.execute(frame, operation)

    def test_sync_replays_a_pending_destroy_start(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            fence = operation / "teardown-fence.json"
            write(fence, {"destroy_started_pending": True, "fence_token": "token"})
            gate = Gate.__new__(Gate)
            gate.config = {"host_helper": "/fixture/host-helper"}
            gate.hook = Mock(side_effect=lambda _action, path: write(path, {"destroy_started": True, "fence_token": "token"}))
            gate.sync_teardown_fence(operation)
            gate.hook.assert_called_once_with("teardown-fence-begin", fence)
            self.assertTrue(read(fence)["destroy_started"])

    def test_pending_destroy_start_requires_passkey_approval_before_replay(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation_id = str(uuid.uuid4())
            operation = Path(scratch) / operation_id
            operation.mkdir()
            manifest = {"action": "teardown", "revision_sha256": "a" * 64, "expires_at_ms": 9999999999999}
            exact = encoded(manifest)
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact))
            write(operation / "teardown-fence.json", {"destroy_started_pending": True, "fence_token": "token"})
            gate = Gate.__new__(Gate)
            gate.config = {"passkeys": "/fake/trust", "host_helper": "/fixture/host-helper"}
            gate.current = {"phase": "recovery_required"}
            gate.hook = Mock()
            gate.emit = Mock()
            frame = {"operation_id": operation_id, "revision_sha256": manifest["revision_sha256"],
                     "command": {"manifest": exact, "assertion": {}}}
            with patch("fleet_gate.run", side_effect=subprocess.CalledProcessError(1, [str(PILOT)])), \
                    self.assertRaises(subprocess.CalledProcessError):
                gate.execute(frame, operation)
            gate.hook.assert_not_called()
            self.assertTrue(read(operation / "teardown-fence.json")["destroy_started_pending"])

    def test_restart_resumes_teardown_after_runtime_destroy_start_without_local_ack(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation_id = str(uuid.uuid4())
            operation = Path(scratch) / operation_id
            operation.mkdir()
            gate = Gate.__new__(Gate)
            gate.verify_teardown_inventory = Mock()
            gate.config = {"passkeys": "/fake/trust", "host_helper": "/fixture/host-helper"}
            gate.current = {"phase": "recovery_required"}
            gate.hook = Mock(side_effect=lambda action, path: write(
                path, {"destroy_started": True, "fence_token": "token"}) if action == "teardown-fence-begin" else None)
            gate.emit = Mock()
            gate.runtime = Mock()
            gate.runtime_with_fence_renew = lambda _operation, *args, **kwargs: gate.runtime(*args, **kwargs)
            gate.environment = Mock(return_value={})
            gate.terraform = Mock(return_value='{"lineage":"fixture-state","serial":1}')
            gate.state_version = Mock(return_value=("fixture-state", 1))
            write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
            manifest = {"operation_id": operation_id, "action": "teardown", "revision_sha256": "a" * 64, "expires_at_ms": 9999999999999,
                        "plan_sha256": "b" * 64, "receipt_sha256": digest((operation / "receipt.json").read_bytes()),
                        "state_lineage": "fixture-state", "state_serial": 1, "region": "us-east-2", "delete_targets": []}
            exact = encoded(manifest)
            frame = {"operation_id": operation_id, "revision_sha256": manifest["revision_sha256"],
                     "command": {"manifest": exact, "assertion": {}}}
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact))
            write(operation / "teardown-fence.json", {"destroy_started_pending": True, "fence_token": "token"})
            with patch("fleet_gate.run") as run:
                self.assertTrue(gate.execute(frame, operation))
            run.assert_any_call(PILOT, "verify-fleet-approval", "--trust", gate.config["passkeys"],
                                data=encoded({"manifest": exact, "assertion": frame["command"]["assertion"]}), timeout=5)
            gate.hook.assert_any_call("teardown-fence-begin", operation / "teardown-fence.json")
            self.assertTrue(read(operation / "teardown-fence.json")["destroy_started"])
            self.assertEqual([call.args[1] for call in gate.runtime.call_args_list], ["destroy", "verify-empty"])

    def test_prepare_releases_fence_when_destroy_plan_fails(self):
        local = {
            "name": "fleet", "owner": "operator", "account_id": "123456789012", "region": "us-east-2",
            "instance_type": "c8i.4xlarge", "purchase": "spot", "host_count": 1,
            "availability_zones": ["us-east-2a"], "virtualization": "nested", "vpc_cidr": "10.50.0.0/16",
            "max_sandboxes": 4, "build_digest": "sha256:" + "a" * 64, "endpoint": {"mode": "private"},
        }
        revision = {
            "aws": {"aws_account_id": local["account_id"], "stack_arn": "stack-fixture"},
            "host": {"region": local["region"], "instance": local["instance_type"], "market": "spot", "type": "nested",
                     "count": 1, "zones": local["availability_zones"]},
            "network": {"mode": "new-vpc", "egress": "nat", "vpcCidr": local["vpc_cidr"]},
            "endpoint": {"mode": "private", "clientReachable": True}, "blockers": [], "awsChecksConfirmed": True,
            "mappings": [{"imageDigest": local["build_digest"], "profile": "agent@1", "peak": 1}],
            "estimates": {"selected": {"high": 100}},
        }
        revision_json = encoded(revision)
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            gate = Gate.__new__(Gate)
            gate.root = operation
            gate.config = {
                "passkeys": "/fake/trust", "host_helper": "/fixture/host-helper", "stack_arn": "stack-fixture",
                "host_id": "fixture-host", "profile_ref": "agent@1", "module_commit": "a" * 40,
                "deployment": local,
            }
            gate.pin_module = Mock()
            gate.environment = Mock(return_value={})

            def hook(action, path):
                if action == "drain-check":
                    write(path, {"instance_id": "i-0123456789abcdef0"})
                    write(operation / "teardown-fence.json", {"destroy_started": False, "fence_token": "token"})

            gate.hook = Mock(side_effect=hook)
            gate.runtime = Mock(side_effect=lambda _env, cmd, *_args: {
                "compile-manifest": encoded({"deployment": local}),
                "backend": "backend",
                "receipt": encoded({"instance_id": "i-0123456789abcdef0"}),
            }[cmd])
            gate.terraform = Mock(side_effect=["", RuntimeError("plan failed")])
            gate.state_version = Mock(return_value=("fixture-state", 1))
            frame = {
                "account_id": local["account_id"], "pilot_id": str(uuid.uuid4()),
                "operation_id": str(uuid.uuid4()), "revision_sha256": digest(revision_json),
                "command": {"revision": 1, "revision_json": revision_json, "action": "teardown"},
            }
            with patch("fleet_gate.run") as run, self.assertRaises(RuntimeError):
                gate.prepare(frame, operation)
            run.assert_any_call(gate.config["host_helper"], "teardown-fence-release", str(operation / "teardown-fence.json"),
                                timeout=120)
            gate.terraform = Mock(side_effect=["", RuntimeError("plan failed")])
            with patch("fleet_gate.run") as run_again, self.assertRaises(RuntimeError):
                gate.prepare(frame, operation)
            run_again.assert_any_call(gate.config["host_helper"], "teardown-fence-release", str(operation / "teardown-fence.json"),
                                      timeout=120)
            self.assertEqual(sum(1 for c in gate.hook.call_args_list if c.args[0] == "drain-check"), 2)

    def test_teardown_resumes_after_destroy_started_before_terraform(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation_id = str(uuid.uuid4())
            operation = Path(scratch) / operation_id
            operation.mkdir()
            gate = Gate.__new__(Gate)
            gate.verify_teardown_inventory = Mock()
            gate.config = {"passkeys": "/fake/trust", "host_helper": "/fixture/host-helper"}
            gate.current = {"phase": "recovery_required"}
            gate.hook = Mock()
            gate.emit = Mock()
            gate.runtime = Mock()
            gate.runtime_with_fence_renew = lambda _operation, *args, **kwargs: gate.runtime(*args, **kwargs)
            gate.environment = Mock(return_value={})
            gate.terraform = Mock(return_value='{"lineage":"fixture-state","serial":1}')
            gate.state_version = Mock(return_value=("fixture-state", 1))
            write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
            manifest = {"operation_id": operation_id, "action": "teardown", "revision_sha256": "a" * 64, "expires_at_ms": 9999999999999,
                        "plan_sha256": "b" * 64, "receipt_sha256": digest((operation / "receipt.json").read_bytes()),
                        "state_lineage": "fixture-state", "state_serial": 1, "region": "us-east-2", "delete_targets": []}
            exact = encoded(manifest)
            frame = {"operation_id": operation_id, "revision_sha256": manifest["revision_sha256"],
                     "command": {"manifest": exact, "assertion": {}}}
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact))
            write(operation / "teardown-fence.json", {"destroy_started": True, "fence_token": "token"})
            with patch("fleet_gate.run"):
                self.assertTrue(gate.execute(frame, operation))
            self.assertEqual([call.args[1] for call in gate.runtime.call_args_list], ["destroy", "verify-empty"])
            gate.hook.assert_called_once_with("teardown-complete", operation / "teardown-handoff.json")

    def test_residual_teardown_uses_original_receipt_and_revokes_after_host_is_gone(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation_id = str(uuid.uuid4())
            operation = Path(scratch) / operation_id
            operation.mkdir()
            receipt = operation / "receipt.json"
            instance = "i-0123456789abcdef0"
            write(receipt, {"instance_id": instance, "serial": 1, "ids": {"aws_instance": [instance]}})
            original_receipt = receipt.read_bytes()
            gate = Gate.__new__(Gate)
            gate.verify_teardown_inventory = Mock()
            gate.root = gate.private = Path(scratch)
            gate.config = {"passkeys": "/fake/trust", "stack_arn": "stack", "host_id": "fixture-host",
                           "deployment": {"region": "us-east-2"}, "account_id": "tenant", "pilot_id": str(uuid.uuid4())}
            gate.module_commit = "a" * 40
            gate.pin_module, gate.emit, gate.hook = Mock(), Mock(), Mock()
            env = {"AWS_PROFILE": "test"}
            gate.environment = Mock(return_value=env)
            gate.state_version = Mock(return_value=("fixture-state", 2))
            gate.terraform = Mock(return_value='{}')
            revision = encoded({"estimates": {"selected": {"high": 100}}})
            fixture = Path(__file__).resolve().parents[2] / "contracts/fleet-operation-requests.ndjson"
            frame = json.loads(fixture.read_text().splitlines()[1])
            frame.update({"operation_id": operation_id, "revision_sha256": digest(revision), "pilot_id": gate.config["pilot_id"]})
            frame["command"]["revision_json"] = revision
            gate.current = {**frame, "phase": "recovery_required"}
            prepare_path = Path(scratch) / f"{operation_id}.prepare.json"
            write(prepare_path, frame)
            residual = {"address": "aws_vpc.fleet", "id": "vpc-123"}
            summary = {"account_id": "123456789012", "region": "us-east-2", "deployment": "fleet",
                       "plan_sha256": "b" * 64, "deployment_sha256": "c" * 64, "data_origin": "https://fixture.example",
                       "delete_targets": [residual], "monthly_base_estimate_usd": {"spot": None}}
            original = encoded({"operation_id": operation_id, "revision_sha256": digest(revision), "action": "teardown",
                                "aws_account_id": summary["account_id"], "region": "us-east-2", "stack_arn": "stack",
                                "installation": "fleet", "host_id": "fixture-host", "module_commit": gate.module_commit,
                                "deployment_sha256": summary["deployment_sha256"], "state_lineage": "fixture-state",
                                "state_serial": 1, "receipt_sha256": digest(original_receipt), "host_instance_id": instance,
                                "delete_targets": [{"address": "aws_instance.host", "id": instance}, residual]})
            write(operation / "prepared.json", original)
            write(operation / "dispatch.json", digest(original))
            write(operation / "teardown-fence.json", {"destroy_started": True, "fence_token": "token"})
            destroyed = False

            def runtime(_env, action, *_args):
                nonlocal destroyed
                if action == "verify-empty" and not destroyed:
                    raise subprocess.CalledProcessError(1, ["verify-empty"], stderr="Terraform still tracks resources in this deployment.")
                if action == "destroy":
                    destroyed = True
                return {"compile-manifest": "{}", "backend": "backend",
                        "receipt": encoded({"instance_id": None, "serial": 2, "ids": {"aws_vpc": ["vpc-123"]}}),
                        "summary": encoded(summary), "destroy": "{}", "verify-empty": "{}"}[action]

            gate.runtime = Mock(side_effect=runtime)
            not_found = subprocess.CompletedProcess([], 255, "", "(InvalidInstanceID.NotFound)")
            with (
                patch("fleet_gate.deployment_for", return_value={"deployment": {"purchase": "spot"}}),
                patch("fleet_gate.subprocess.run", return_value=not_found) as describe,
                patch("fleet_gate.run") as verify,
            ):
                self.assertTrue(gate.step(read_request(prepare_path, gate.config)))
                exact = read(operation / "prepared.json")
                plan = json.loads(exact)
                self.assertEqual(plan["delete_targets"], [residual])
                with self.assertRaisesRegex(ValueError, "original approved teardown"):
                    gate.assert_residual_teardown(json.loads(original), {**plan, "delete_targets": [
                        {"address": residual["address"], "id": "vpc-other"}]})
                with self.assertRaisesRegex(ValueError, "original approved teardown"):
                    gate.assert_residual_teardown(json.loads(original), {**plan, "host_instance_id": "i-00000000000000000"})
                late = {"address": "recovery.aws_nat_gateway.host", "id": "nat-0123456789abcdef0"}  # AWS showed it only after the approval.
                gate.assert_residual_teardown(json.loads(original), {**plan, "delete_targets": [late, *plan["delete_targets"]]})
                with self.assertRaisesRegex(ValueError, "original approved teardown"):
                    gate.assert_residual_teardown(json.loads(original), {**plan, "delete_targets": [
                        late | {"address": "recovery.aws_instance.host"}, *plan["delete_targets"]]})
                self.assertEqual(receipt.read_bytes(), original_receipt)
                self.assertEqual(read(operation / "original-teardown.json"), original)
                gate.hook.assert_not_called()
                execute = {**frame, "command": {"kind": "execute", "manifest": exact, "assertion": {"approval": "residual"}}}
                execute_path = Path(scratch) / f"{operation_id}.execute.json"
                write(execute_path, execute)
                gate.current = {**frame, "phase": "prepared"}
                self.assertTrue(gate.step(read_request(execute_path, gate.config)))
                verify.assert_called_with(PILOT, "verify-fleet-approval", "--trust", gate.config["passkeys"],
                                          data=encoded({"manifest": exact, "assertion": execute["command"]["assertion"]}), timeout=5)
                self.assertEqual([probe.args[0][-3] for probe in describe.call_args_list], [instance, instance])
            gate.runtime.assert_has_calls([
                call(env, "destroy", operation / "plan.tfplan", "--sha256", plan["plan_sha256"],
                     "--receipt", operation / "plan-receipt.json", "--receipt-sha256", plan["receipt_sha256"]),
                call(env, "verify-empty", receipt),
            ])
            gate.hook.assert_called_once_with("teardown-complete", operation / "teardown-handoff.json")
            self.assertEqual(read(operation / "teardown-handoff.json"), {
                "instance_id": instance, "operation_id": operation_id, "manifest_sha256": digest(original),
            })
            self.assertEqual(receipt.read_bytes(), original_receipt)

    def test_a_new_request_that_has_to_wait_says_why(self):
        for phase, message in (("verified", "Remove it before launching another"), ("applying", "has not finished an earlier request")):
            with self.subTest(phase), tempfile.TemporaryDirectory() as scratch:
                gate = Gate.__new__(Gate)
                gate.private, gate.config = Path(scratch), {"aws_guard": {"limits": 1}, "early_stack": {"types": {}}}
                running = str(uuid.uuid4())
                (gate.private / running).mkdir()
                write(gate.private / running / "dispatch.json", "digest")
                gate.current = {"operation_id": running, "phase": phase}
                self.assertTrue(gate.step({"operation_id": str(uuid.uuid4()), "command": {
                    "kind": "prepare", "action": "apply", "revision": 2, "revision_json": "{}"}}))
                saved = read(gate.private / "aws-guard-denial.json")
                self.assertEqual((saved["code"], saved["operation_id"], gate.current["phase"]), ("busy", running, phase))
                self.assertIn(message, saved["message"])

    def test_removal_retry_is_ignored_only_with_proof_that_it_is_old(self):
        for saved, current, same, phase, ignored in (
                ("superseded.json", None, False, "prepared", True), ("dispatch.json", None, False, "verified", True),
                ("deployment.json", None, False, "verified", False), ("prepared.json", None, False, "verified", False),
                (None, 8, False, "prepared", True), (None, 6, False, "prepared", False),
                (None, None, False, "recovery_required", False), (None, None, True, "empty", True),
                (None, None, True, "recovery_required", False), (None, None, False, None, False)):
            with self.subTest(saved=saved, current=current, same=same, phase=phase), tempfile.TemporaryDirectory() as scratch:
                gate = Gate.__new__(Gate)
                gate.private = Path(scratch)
                removal, other = str(uuid.uuid4()), str(uuid.uuid4())
                (gate.private / other).mkdir()
                (gate.private / removal).mkdir()
                if saved:
                    write(gate.private / removal / saved, "{}")
                if current:
                    write(gate.private / other / "prepared.json", encoded({"revision": current}))
                gate.current = phase and {"operation_id": removal if same else other, "phase": phase}
                gate.complete_approved_teardown = Mock(return_value=True)
                self.assertTrue(gate.step({"operation_id": removal, "command": {
                    "kind": "prepare", "action": "teardown", "recovery": True, "revision": 7}}))
                self.assertEqual(gate.complete_approved_teardown.called, not ignored)

    def test_a_first_request_runs_again_after_a_crash_before_any_progress(self):
        for folder, saved, same, runs in ((False, None, False, True), (True, None, False, True), (True, None, True, False),
                                          (True, "superseded.json", False, False), (True, "deployment.json", False, False)):
            for action in ("apply", "teardown"):
                with self.subTest(folder=folder, saved=saved, same=same, action=action), tempfile.TemporaryDirectory() as scratch:
                    gate = Gate.__new__(Gate)
                    gate.private, gate.config = Path(scratch), {}
                    request, other = str(uuid.uuid4()), str(uuid.uuid4())
                    if folder:
                        (gate.private / request).mkdir()
                    if saved:
                        write(gate.private / request / saved, "{}")
                    gate.current = {"operation_id": request if same else other, "phase": "recovery_required"}
                    gate.emit, gate.prepare = Mock(), Mock()
                    self.assertTrue(gate.step({"operation_id": request, "command": {
                        "kind": "prepare", "action": action, "revision": 7, "revision_json": "{}"}}))
                    self.assertEqual(gate.prepare.called, runs)

    def test_a_newer_operation_marks_the_earlier_one_as_superseded(self):
        with tempfile.TemporaryDirectory() as scratch:
            base, first, second = Path(scratch), str(uuid.uuid4()), str(uuid.uuid4())
            for directory in ("inbox", f"private/{first}", f"private/{second}"):
                (base / directory).mkdir(parents=True)
            gate = Gate({"account_id": "tenant", "pilot_id": first, "module_commit": "a" * 40, "host_id": "host"}, base,
                        verify_paths=False)
            for operation in (first, first, second):
                gate.emit({"operation_id": operation, "revision_sha256": "b" * 64}, "recovery_required")
            self.assertEqual([gate.superseded(gate.private / operation) for operation in (first, second)], [True, False])

    def prepare_guarded(self, action, *, lineage="l", orphan=None, high=100, planned=()):
        """The manifest or the customer's message for one plan on a guarded stack."""
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox"):
                (base / directory).mkdir()
            config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40, "host_id": "host",
                      "stack_arn": "stack", "deployment": {"region": "us-east-1"}, "aws_guard": {"on": 1}, "aws_transport": {"on": 1}}
            gate = Gate(config, base, verify_paths=False)
            for name in ("pin_module", "hook", "init_backend", "clear_terraform_lock", "verify_relaunch", "sync_teardown_fence"):
                setattr(gate, name, Mock())
            gate.environment, gate.state_version = Mock(return_value={}), Mock(return_value=(lineage, 3 if lineage else 0))
            gate.interrupted_launch = Mock(return_value=("launch", {}, "approval"))
            gate.recovery_receipt = Mock(return_value={"instance_id": "i-0123456789abcdef0", "interrupted_launch": {
                "approval": "e" * 64,
                "instance_id": "i-0123456789abcdef0", "orphan": orphan, "drain_required": False, "attachments": {}}})
            gate.terraform = Mock(return_value=encoded({"resource_changes": list(planned)}))
            gate.runtime = Mock(return_value=encoded({
                "delete_targets": [], "monthly_base_estimate_usd": {"on_demand": 50}, "account_id": "123456789012",
                "region": "us-east-1", "deployment": "fixture", "plan_sha256": "b" * 64, "deployment_sha256": "c" * 64,
                "data_origin": "https://fixture.example"}))
            revision = encoded({"estimates": {"selected": {"high": high}}})
            with patch("fleet_gate.deployment_for", return_value={"deployment": {"purchase": "on-demand"}}):
                gate.step({"operation_id": str(uuid.uuid4()), "revision_sha256": digest(revision), "account_id": "tenant",
                           "pilot_id": config["pilot_id"], "command": {"kind": "prepare", "action": action, "revision": 1,
                                                                       "revision_json": revision}})
            if gate.current["phase"] == "prepared":
                return json.loads(gate.current["manifest"])
            return read(gate.private / "aws-guard-denial.json")

    def test_a_known_server_without_terraform_state_can_be_reviewed(self):
        found = self.prepare_guarded("teardown", lineage=None, orphan=True)
        self.assertEqual((found["state_lineage"], found["state_serial"], found["delete_targets"]),
                         (None, 0, [{"address": "recovery.aws_instance.host", "id": "i-0123456789abcdef0"}]))
        self.assertIn("did not find a reviewable removal plan", self.prepare_guarded("teardown", lineage=None)["message"])

    def test_an_approved_removal_whose_resources_are_all_gone_updates_the_state_and_checks_again(self):
        # Terraform's own last entry keeps the state from being empty too, although AWS has nothing for it.
        for kind, in_aws in (("aws_vpc", True), ("terraform_data", False), (None, False)):
            tracked, applied = kind is not None, int(kind is not None)
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as scratch:
                base = Path(scratch)
                operation = base / "private" / str(uuid.uuid4())
                operation.mkdir(parents=True)
                (base / "inbox").mkdir()
                write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
                config = {"deployment": {}, "module_commit": "a" * 40, "host_id": "host", "aws_transport": {"on": 1}}
                gate = Gate(config, base, verify_paths=False)
                for name in ("pin_module", "init_backend", "clear_terraform_lock", "sync_teardown_fence", "hook", "release_teardown_fence"):
                    setattr(gate, name, Mock())
                gate.environment, gate.state_version = Mock(return_value={}), Mock(return_value=("l", 3))
                gate.interrupted_launch = Mock(return_value=None)
                gate.controller_instance_gone = Mock(return_value=True)
                gate.managed_state = Mock(return_value=({"resources": [
                    {"mode": "data", "type": "aws_ami", "instances": [{}]}, {"mode": "managed", "type": "aws_eip", "instances": []},
                    *([{"mode": "managed", "type": kind, "instances": [{}]}] if kind else [])]}, in_aws))
                gate.complete_approved_teardown = Mock(return_value=True)
                gate.finish_detached_address = Mock(return_value=False)

                def runtime(_env, command, *_args):
                    # The real runtime looks for the owner's tags on AWS resources, and refuses a state without any.
                    if command == "receipt" and not in_aws:
                        raise subprocess.CalledProcessError(1, ["receipt"])
                    return encoded({"instance_id": "i-0123456789abcdef0", "delete_targets": []})

                gate.runtime = Mock(side_effect=runtime)
                gate.terraform = Mock(return_value="{}")
                revision = encoded({"estimates": {}})
                frame = {"operation_id": operation.name, "revision_sha256": digest(revision), "command": {
                    "kind": "prepare", "action": "teardown", "revision": 1, "revision_json": revision, "recovery": True}}
                original = {"action": "teardown", "operation_id": operation.name, "revision_sha256": frame["revision_sha256"]}
                gate.approved_teardown = Mock(return_value=original)
                with patch("fleet_gate.deployment_for", return_value={"deployment": {}}):
                    self.assertIs(gate.prepare_plan(frame, operation), tracked)
                applies = [call for call in gate.terraform.call_args_list if call.args[1] == "apply"]
                self.assertEqual([call.args[1:] for call in applies], [("apply", "-input=false", str(operation / "plan.tfplan"))] * applied)
                self.assertEqual(gate.complete_approved_teardown.call_count, applied)
                # Cut off with only the approved address left: the approval already covers it.
                gate.finish_detached_address.return_value = True
                gate.terraform.reset_mock()
                with patch("fleet_gate.deployment_for", return_value={"deployment": {}}):
                    self.assertIs(gate.prepare_plan(frame, operation), True)
                gate.terraform.assert_not_called()
                self.assertEqual(gate.finish_detached_address.call_args.args,
                                 ({"PPR_TF_LOCK_OWNER": operation.name}, operation / "receipt.json", original))
                original["revision_sha256"] = "0" * 64
                gate.finish_detached_address.reset_mock()
                with patch("fleet_gate.deployment_for", return_value={"deployment": {}}), self.assertRaisesRegex(ValueError, "original approval"):
                    gate.prepare_plan(frame, operation)
                gate.finish_detached_address.assert_not_called()

    def test_only_resources_in_aws_count_as_a_server_that_may_be_running(self):
        gate = Gate.__new__(Gate)
        for kind, counts in (("terraform_data", False), ("aws_vpc", True)):
            state = {"lineage": "l", "serial": 2, "resources": [{"mode": "managed", "type": kind, "instances": [{}]}]}
            gate.terraform = Mock(return_value=encoded(state))
            self.assertEqual(gate.managed_state({}), (state, counts))

    def test_a_launch_above_the_reviewed_price_says_so(self):
        self.assertEqual(self.prepare_guarded("apply")["action"], "apply")
        # The owner approves changes in AWS. Terraform's own entry is none.
        planned = [{"mode": "managed", "type": kind, "address": f"module.host.{kind}.new", "change": {"actions": ["create"]}}
                   for kind in ("terraform_data", "aws_vpc")]
        self.assertEqual(self.prepare_guarded("apply", planned=planned)["changes"],
                         [{"address": "module.host.aws_vpc.new", "action": "create"}])
        refused = self.prepare_guarded("apply", high=40)
        self.assertEqual(refused["code"], "estimate")
        self.assertIn("higher than the price you reviewed", refused["message"])

    def prepare_priced(self, *endpoints, storage=None, policies=0):
        """Run the whole prepare step for a plan with these endpoints, with the real price script in its own process."""
        host = {"instance_type": "c8i.4xlarge", "root_block_device": [{"volume_size": 24}],
                "ebs_block_device": [{"volume_size": 161, "iops": 3000, "throughput": 134}]}
        rows = [("aws_instance", host), ("aws_nat_gateway", {}), *(("aws_vpc_endpoint", endpoint) for endpoint in endpoints),
                *[("aws_iam_role_policy", {})] * policies]
        plan = {"variables": {"deployment": {"value": {
                    "contract_version": 1, "name": "fixture", "account_id": "123456789012", "region": "us-east-2",
                    "endpoint": {"mode": "private", "hostname": "fixture.example"}}}},
                "resource_changes": [{"mode": "managed", "type": kind, "address": f"module.host.{kind}.fixture[{index}]",
                                      "change": {"actions": ["create"], "before": None, "after": after}}
                                     for index, (kind, after) in enumerate(rows)]}
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for directory in ("private", "inbox", "bin", "module/root"):
                (base / directory).mkdir(parents=True)
            runtime = os.environ.get("PPR_TEST_RUNTIME_MODULE")  # deploy/terraform/aws of a real runtime checkout
            if runtime:
                for name in ("deployment.py", "provisioning_policy.py", "prices.json"):
                    shutil.copyfile(Path(runtime) / name, base / "module" / name)
            else:
                (base / "module/deployment.py").write_text(RUNTIME_PRICES)
            (base / "plan.json").write_text(encoded(plan))
            (base / "bin/terraform").write_text(f"#!/bin/sh\nexec cat '{base}/plan.json'\n")
            (base / "bin/terraform").chmod(0o755)
            config = {"account_id": "tenant", "pilot_id": str(uuid.uuid4()), "module_commit": "a" * 40, "host_id": "host",
                      "stack_arn": "stack", "deployment": {"region": "us-east-2"}, "aws_guard": {"on": 1}, "aws_transport": {"on": 1},
                      "python": sys.executable, **({"sandbox_backup": storage, "backup_cleanup": {}} if storage else {})}
            gate = Gate(config, base, verify_paths=False)
            gate.root = base / "module/root"
            for name in ("pin_module", "hook", "init_backend", "clear_terraform_lock", "verify_relaunch"):
                setattr(gate, name, Mock())
            gate.environment, gate.state_version = Mock(return_value={"AWS_PROFILE": "plan"}), Mock(return_value=(None, 0))

            def command(env, *args, **options):
                if args[:2] == ("terraform", "plan"):
                    Path(args[-1].removeprefix("-out=")).write_bytes(b"saved plan")
                    return ""
                return run(*map(str, args), cwd=gate.root, env={"PATH": f"{base}/bin:/usr/bin:/bin"}, **options)

            gate.run_terraform_command = command
            summary = gate.runtime
            gate.runtime = lambda env, *args: summary(env, *args) if args[0] == "summary" else "{}"
            revision = encoded({"estimates": {"selected": {"high": 694.12}}})
            with patch("fleet_gate.deployment_for", return_value={"deployment": {"purchase": "on-demand"}}), \
                    patch("sleep_storage.require_cleanup") as checked:
                gate.step({"operation_id": str(uuid.uuid4()), "revision_sha256": digest(revision), "account_id": "tenant",
                           "pilot_id": config["pilot_id"], "command": {"kind": "prepare", "action": "apply", "revision": 1,
                                                                       "revision_json": revision}})
            self.assertEqual(checked.call_count, int((storage or {}).get("sleep") == "on"))
            if gate.current["phase"] == "prepared":
                return json.loads(gate.current["manifest"])["estimated_monthly_cents"]
            return read(gate.private / "aws-guard-denial.json")["code"]

    @unittest.skipUnless(os.name == "posix", "runs the price script as the manager does")
    def test_a_plan_with_sandbox_backups_has_a_price_and_can_be_approved(self):
        s3 = {"vpc_endpoint_type": "Gateway", "service_name": "com.amazonaws.us-east-2.s3"}
        without = self.prepare_priced()
        self.assertIsInstance(without, int)
        self.assertGreater(without, 50_000)
        self.assertEqual(self.prepare_priced(s3), without)
        # Only the free S3 gateway of this region has a known price. Anything else stays unknown and is refused.
        for other in (s3 | {"vpc_endpoint_type": "Interface"}, s3 | {"service_name": "com.amazonaws.us-east-2.dynamodb"},
                      s3 | {"service_name": "com.amazonaws.us-west-2.s3"}, {"service_name": s3["service_name"]},
                      {"vpc_endpoint_type": "Gateway"}, {"vpc_endpoint_type": None, "service_name": None}):
            with self.subTest(other=other):
                self.assertEqual(self.prepare_priced(other), "estimate")
                self.assertEqual(self.prepare_priced(s3, other), "estimate")

    @unittest.skipUnless(os.name == "posix", "runs the price script as the manager does")
    def test_a_plan_with_sleeping_sandboxes_in_s3_has_a_price_and_can_be_approved(self):
        # Everything that the storage adds to the server's plan. A new kind of resource needs a price here first.
        module = Path(__file__).with_name("guided-backup.tf").read_text()
        self.assertEqual(re.findall(r'^resource "(\w+)"', module, re.M), ["aws_iam_role_policy", "aws_vpc_endpoint"])
        s3 = {"vpc_endpoint_type": "Gateway", "service_name": "com.amazonaws.us-east-2.s3"}
        without = self.prepare_priced()
        for storage in ({"backups": False, "sleep": "on"}, {"sleep": "on"}):
            with self.subTest(storage=storage):
                self.assertEqual(self.prepare_priced(s3, storage={"bucket": "sandbox-fixture", **storage}, policies=1), without)

    def test_recovery_retries_revocation_after_terraform_finished_without_preparing_an_empty_plan(self):
        with tempfile.TemporaryDirectory() as scratch:
            fixture = Path(__file__).resolve().parents[2] / "contracts/fleet-operation-requests.ndjson"
            wire = fixture.read_text().splitlines()[1]
            gate = Gate.__new__(Gate)
            gate.verify_teardown_inventory = Mock()
            gate.private = Path(scratch)
            frame = json.loads(wire)
            gate.config = {key: frame[key] for key in ("account_id", "pilot_id")}
            gate.current = {**frame, "phase": "recovery_required"}
            operation = gate.private / frame["operation_id"]
            operation.mkdir()
            instance = "i-0123456789abcdef0"
            receipt = operation / "receipt.json"
            write(receipt, {"instance_id": instance, "serial": 1})
            original = encoded({"operation_id": frame["operation_id"], "revision_sha256": frame["revision_sha256"],
                                "action": "teardown", "receipt_sha256": digest(receipt.read_bytes())})
            write(operation / "original-teardown.json", original)
            write(operation / "prepared.json", "an interrupted residual plan")
            path = gate.private / f'{frame["operation_id"]}.prepare.json'
            path.write_text(wire)
            gate.prepare, gate.emit, gate.runtime = Mock(), Mock(), Mock()
            gate.environment = Mock(return_value={})
            unavailable = subprocess.CalledProcessError(1, ["host-helper"])
            gate.hook = Mock(side_effect=[unavailable, unavailable, unavailable, None])

            with patch('fleet_gate.time.time', return_value=100) as clock, patch('builtins.print') as log:
                gate.process_inbox(path)
                self.assertTrue(path.exists())
                gate.process_inbox(path)
                self.assertEqual(gate.hook.call_count, 1)
                self.assertEqual(gate.runtime.call_count, 1)
                clock.return_value = 115
                gate.process_inbox(path)
                clock.return_value = 145
                gate.process_inbox(path)
                self.assertTrue(path.exists())
                diagnostic = {key: frame[key] for key in ('operation_id', 'revision_sha256')}
                gate.emit.assert_called_once_with(diagnostic, 'recovery_required', reason='host_revocation_unconfirmed')
                self.assertEqual([json.loads(event.args[0])['retry_seconds'] for event in log.call_args_list], [15, 30, 60])
                clock.return_value = 205
                gate.process_inbox(path)
            self.assertFalse(path.exists())
            gate.prepare.assert_not_called()
            self.assertEqual(gate.runtime.call_args_list, [call({}, "verify-empty", receipt)] * 4)
            self.assertEqual(gate.hook.call_args_list, [call("teardown-complete", operation / "teardown-handoff.json")] * 4)
            self.assertEqual([event.args[1] for event in gate.emit.call_args_list], ["recovery_required", "empty"])
            self.assertEqual(read(operation / "teardown-handoff.json"), {
                "instance_id": instance, "operation_id": operation.name, "manifest_sha256": digest(original),
            })

    def test_first_inconclusive_inventory_after_destroy_keeps_retry_progress(self):
        with tempfile.TemporaryDirectory() as scratch, patch("fleet_gate.time.time", return_value=100) as clock:
            gate = Gate.__new__(Gate)
            gate.private, gate.group, gate.config = Path(scratch), None, {}
            gate.progress = gate.private / "progress.json"
            operation = gate.private / str(uuid.uuid4())
            operation.mkdir()
            frame = {"operation_id": operation.name, "revision_sha256": "a" * 64}
            gate.current = {**frame, "phase": "destroying", "sequence": 1}
            receipt = operation / "receipt.json"
            write(receipt, {"instance_id": "i-0123456789abcdef0"})
            manifest = {**frame, "plan_sha256": "b" * 64, "receipt_sha256": digest(receipt.read_bytes()),
                        "expires_at_ms": 9999999999999, "delete_targets": []}
            write(operation / "original-teardown.json", encoded(manifest))
            gate.runtime_with_fence_renew, gate.runtime, gate.hook = Mock(), Mock(), Mock()
            still_visible = RemainingResources("left", ["arn:aws:iam::123456789012:instance-profile/fleet-runtime"])
            gate.verify_teardown_inventory = Mock(side_effect=[still_visible, []])

            self.assertTrue(gate.finish_teardown(frame, operation, manifest, {}, host_gone=True))
            self.assertEqual(read(gate.progress), {**frame, "phase": "recovery_required", "sequence": 2,
                                                  "reason": "verify_empty_inconclusive"})
            retry = operation / "verify-empty-retry.json"
            saved = read(retry)
            self.assertEqual((saved["attempts"], saved["after"], saved["code"]), (1, 115, "remaining"))
            gate.hook.assert_not_called()
            clock.return_value = 114
            self.assertFalse(gate.complete_approved_teardown(frame, operation, {}))
            self.assertEqual(gate.verify_teardown_inventory.call_count, 1)
            clock.return_value = 115
            self.assertTrue(gate.complete_approved_teardown(frame, operation, {}))
            self.assertEqual(read(gate.progress), {**frame, "phase": "empty", "sequence": 3})
            self.assertFalse(retry.exists())
            gate.runtime_with_fence_renew.assert_called_once()
            gate.hook.assert_called_once_with("teardown-complete", operation / "teardown-handoff.json")

    def test_a_kind_without_a_removal_check_is_named_and_never_counts_as_empty(self):
        refused = "No exact inventory check for resource kinds: "
        for stderr, finding in (
            (refused + "aws_vpc_endpoint.\n", "This manager version cannot check whether AWS deleted: VPC endpoint."),
            (refused + "aws_sqs_queue, aws_vpc_endpoint.\n",
             "This manager version cannot check whether AWS deleted: aws_sqs_queue, VPC endpoint."),
            # Nothing but resource kinds can reach the owner's page.
            (refused + "secret-value.\n", "The check that AWS deleted every resource in the plan did not finish."),
            ("secret\n" + refused + "aws_vpc_endpoint.\n", "The check that AWS deleted every resource in the plan did not finish."),
        ):
            with self.subTest(stderr=stderr), tempfile.TemporaryDirectory() as scratch, patch("fleet_gate.time.time", return_value=100):
                gate = Gate.__new__(Gate)
                gate.private, gate.group, gate.config = Path(scratch), None, {}
                gate.progress = gate.private / "progress.json"
                operation = gate.private / str(uuid.uuid4())
                operation.mkdir()
                frame = {"operation_id": operation.name, "revision_sha256": "a" * 64}
                gate.current = {**frame, "phase": "destroying", "sequence": 1}
                receipt = operation / "receipt.json"
                write(receipt, {"instance_id": None})
                write(operation / "original-teardown.json", encoded({**frame, "receipt_sha256": digest(receipt.read_bytes())}))
                gate.runtime = Mock(side_effect=subprocess.CalledProcessError(1, ["verify-empty"], stderr=stderr))
                gate.verify_teardown_inventory, gate.hook = Mock(), Mock()

                self.assertFalse(gate.complete_approved_teardown(frame, operation, {}))
                retry = read(operation / "verify-empty-retry.json")
                self.assertEqual((retry["code"], retry["detail"]), ("unverified", finding))
                self.assertEqual(read(gate.progress)["phase"], "recovery_required")
                gate.verify_teardown_inventory.assert_not_called()
                gate.hook.assert_not_called()

    def test_inconclusive_aws_verification_keeps_recovery_request_for_completion(self):
        with tempfile.TemporaryDirectory() as scratch:
            wire = (Path(__file__).resolve().parents[2] / "contracts/fleet-operation-requests.ndjson").read_text().splitlines()[1]
            frame = json.loads(wire)
            gate = Gate.__new__(Gate)
            gate.verify_teardown_inventory = Mock()
            gate.private = Path(scratch)
            gate.config = {key: frame[key] for key in ("account_id", "pilot_id")}
            gate.current = {**frame, "phase": "recovery_required", "sequence": 1}
            gate.progress, gate.group = gate.private / "progress.json", None
            operation = gate.private / frame["operation_id"]
            operation.mkdir()
            receipt = operation / "receipt.json"
            write(receipt, {"instance_id": "i-0123456789abcdef0"})
            write(operation / "original-teardown.json", encoded({
                "operation_id": operation.name, "revision_sha256": frame["revision_sha256"], "receipt_sha256": digest(receipt.read_bytes()),
            }))
            request = gate.private / f"{operation.name}.prepare.json"
            request.write_text(wire)
            gate.environment = Mock(return_value={})
            unavailable = subprocess.CalledProcessError(1, ["verify-empty"], stderr="AWS request timed out")
            gate.runtime = Mock(side_effect=[unavailable, unavailable, unavailable, "{}"])
            gate.prepare, gate.emit, gate.hook = Mock(), Mock(wraps=gate.emit), Mock()
            with patch('fleet_gate.time.time', return_value=100) as clock, patch('builtins.print') as log:
                gate.process_inbox(request)
                self.assertTrue(request.exists())
                gate.prepare.assert_not_called()
                diagnostic = {key: frame[key] for key in ('operation_id', 'revision_sha256')}
                gate.emit.assert_called_once_with(diagnostic, 'recovery_required', reason='verify_empty_inconclusive')
                gate.process_inbox(request)
                self.assertTrue(request.exists())
                self.assertEqual(gate.runtime.call_count, 1)
                clock.return_value = 115
                gate.process_inbox(request)
                clock.return_value = 145
                gate.process_inbox(request)
                self.assertTrue(request.exists())
                self.assertEqual(gate.runtime.call_count, 3)
                gate.emit.assert_called_once_with(diagnostic, 'recovery_required', reason='verify_empty_inconclusive')
                events = [json.loads(event.args[0]) for event in log.call_args_list]
                retries = [event for event in events if 'retry_seconds' in event]
                self.assertEqual([event['retry_seconds'] for event in retries], [15, 30, 60])
                self.assertTrue(all(event['failure'] == 'CalledProcessError' for event in retries))
                saved = read(operation / 'verify-empty-retry.json')
                self.assertEqual((saved['code'], saved['checked'], saved['after']), ('unverified', 145, 205))
                self.assertEqual(saved['detail'], 'The check that AWS deleted every resource in the plan did not finish.')
                clock.return_value = 205
                gate.process_inbox(request)
            self.assertFalse(request.exists())
            gate.emit.assert_called_with(frame, "empty", inventory_verified=True)
            self.assertFalse((operation / 'verify-empty-retry.json').exists())

    def test_known_leftover_is_reported_and_stays_pending(self):
        with tempfile.TemporaryDirectory() as scratch:
            wire = (Path(__file__).resolve().parents[2] / "contracts/fleet-operation-requests.ndjson").read_text().splitlines()[1]
            frame = json.loads(wire)
            gate = Gate.__new__(Gate)
            gate.private = Path(scratch)
            gate.config = {**{key: frame[key] for key in ("account_id", "pilot_id")}, "deployment": {"name": "fleet"}}
            gate.current = {**frame, "phase": "recovery_required", "sequence": 1}
            gate.progress, gate.group = gate.private / "progress.json", None
            operation = gate.private / frame["operation_id"]
            operation.mkdir()
            receipt, retry = operation / "receipt.json", operation / "verify-empty-retry.json"
            write(receipt, {"instance_id": "i-0123456789abcdef0"})
            write(operation / "original-teardown.json", encoded({
                "operation_id": operation.name, "revision_sha256": frame["revision_sha256"], "receipt_sha256": digest(receipt.read_bytes()),
            }))
            gate.inbox = gate.private / "inbox"
            gate.inbox.mkdir()
            request = gate.inbox / f"{operation.name}.prepare.json"
            request.write_text(wire)
            gateway, check = "nat-0123456789abcdef0", None
            left = subprocess.CalledProcessError(1, ["verify-empty"], stderr="Review these resources.", output=json.dumps(
                {"deployment": "fleet", "empty": False, "remaining": [gateway]}))
            tracked = subprocess.CalledProcessError(1, ["verify-empty"], stderr="Terraform still tracks resources in this deployment.")
            gate.environment, gate.verify_teardown_inventory = Mock(return_value={}), Mock()
            gate.runtime = Mock(side_effect=[left, left, left, tracked])
            gate.prepare, gate.emit, gate.hook = Mock(), Mock(wraps=gate.emit), Mock()
            with patch("fleet_gate.time.time", return_value=100) as clock, patch("builtins.print"):
                for moment in (100, 115, 145):
                    clock.return_value = moment
                    if moment == 145:
                        # The owner asks for a check. The older request still runs first and must answer it.
                        check = "11111111-1111-4111-8111-111111111111"
                        # An earlier request can have an ID that sorts last, and a newer one can be for another plan.
                        for number, (asked, revision) in enumerate(((("9" * 8 + "-9999-4999-8999-" + "9" * 12), frame["revision_sha256"]),
                                                                    (check, frame["revision_sha256"]),
                                                                    ("22222222-2222-4222-8222-222222222222", "f" * 64)), 1):
                            path = gate.inbox / f"{operation.name}.reconcile-{asked}.json"
                            path.write_text(encoded({**frame, "revision_sha256": revision,
                                                     "command": {"kind": "reconcile", "check_id": asked}}))
                            os.utime(path, (number, number))
                        # A check that already has a saved result, and a malformed one, can't take the credit either.
                        gate.results = gate.private / "results"
                        gate.results.mkdir()
                        saved_check = "33333333-3333-4333-8333-333333333333"
                        (gate.results / f"{saved_check}.json").write_text("{}")
                        for asked in (saved_check, 7):
                            (gate.inbox / f"{operation.name}.reconcile-{asked}.json").write_text(encoded(
                                {**frame, "command": {"kind": "reconcile", "check_id": asked}}))
                    gate.process_inbox(request)
                    self.assertTrue(request.exists(), "the check is still pending")
                    saved = read(retry)
                    self.assertEqual((saved["code"], saved["checked"], saved["check"]), ("remaining", moment, check))
                    self.assertNotIn("deleted every resource", saved["detail"])
                    self.assertIn(f"Still in AWS: NAT gateway {gateway}. Delete it.", saved["detail"])
                gate.prepare.assert_not_called()
                gate.emit.assert_called_once_with({key: frame[key] for key in ("operation_id", "revision_sha256")},
                                                  "recovery_required", reason="verify_empty_inconclusive")
                # Only resources that Terraform still tracks can be planned again.
                clock.return_value = 205
                gate.process_inbox(request)
            gate.prepare.assert_called_once()
            self.assertFalse(retry.exists())

    def test_teardown_finding_names_what_is_left_or_could_not_be_checked(self):
        left = RemainingResources("left", ["vpc-1", *[f"eni-{n}" for n in range(9)]])
        code, detail = teardown_finding(left, True)
        self.assertEqual(code, "remaining")
        self.assertEqual(detail, "AWS deleted every resource in the plan. Still in AWS: "
                         + ", ".join(f"network interface eni-{n}" for n in range(9)) + ", VPC vpc-1. Delete them in this order, and wait "
                         "for each to finish. Delete the VPC on the Your VPCs page of the Amazon VPC console, which also deletes its "
                         "subnets, route tables, security groups and internet gateway.")
        code, detail = teardown_finding(RemainingResources("unread", [], ["deployment tags"]), True)
        self.assertEqual(code, "unverified")
        self.assertIn("did not finish: deployment tags.", detail)
        self.assertNotIn("Still in AWS", detail)
        for error in (ValueError("secret detail"), OSError("socket")):
            code, detail = teardown_finding(error, True)
            self.assertEqual(code, "unverified")
            self.assertIn("The check for anything left behind did not finish.", detail)
            self.assertNotIn(str(error), detail)

    def test_what_is_left_is_a_short_list_in_the_order_that_works(self):
        ec2, iam, elb = "arn:aws:ec2:us-east-2:123456789012:", "arn:aws:iam::123456789012:", "arn:aws:elasticloadbalancing:us-east-2:1:"
        vpc = (" Delete the VPC on the Your VPCs page of the Amazon VPC console, which also deletes its subnets, route tables, "
               "security groups and internet gateway.")
        order = " Delete them in this order, and wait for each to finish."
        # The manager was cut off while AWS created the NAT gateway, and Terraform had saved nothing.
        interrupted = [f"{iam}instance-profile/ppr-1-runtime", f"{iam}role/ppr-1-runtime", "eipalloc-1", "eni-1", "igw-1", "nat-1",
                       "rtb-1", "rtb-2", "sg-1", "sgr-1", "sgr-2", "subnet-1", "subnet-2", "vpc-1",
                       "eni-1 (in vpc-1, which matches the stack runtime CIDR)", "vpc-1 (matches the stack runtime CIDR)"]
        self.assertEqual(still_in_aws(interrupted, {"eni-1": "AWS"}),
                         "Still in AWS: NAT gateway nat-1, VPC vpc-1, Elastic IP eipalloc-1, instance profile ppr-1-runtime, "
                         "role ppr-1-runtime." + order + vpc)
        for items, owners, text in (
                (["key-1"], {}, "key pair key-1. Delete it."),
                (["vpc-1", "subnet-1"], {}, "VPC vpc-1." + vpc),
                (["subnet-1", "sg-1"], {}, "subnet subnet-1, security group sg-1." + order),
                (["eni-1"], {"eni-1": "AWS"}, "network interface eni-1. Delete it."),
                (["eni-1", "eni-2", "vol-1", "vol-2", f"{ec2}instance/i-1", "i-1"], {"eni-1": "i-1", "vol-1": "i-1", "vol-2": "i-gone"},
                 "server i-1, network interface eni-2, volume vol-2." + order),
                ([f"{elb}targetgroup/data/22", f"{elb}listener/app/data/11/33", f"{elb}loadbalancer/app/data/11", "ppr-1-runtime",
                  "ppr-1-runtime inline", f"{iam}role/ppr-1-runtime", "Route 53 Z1 A box.test"], {},
                 "load balancer data, target group data, role ppr-1-runtime, Route 53 Z1 A box.test." + order)):
            with self.subTest(items=items):
                self.assertEqual(still_in_aws(items, owners), "Still in AWS: " + text)
        many = [*interrupted, *(f"vol-{n:017x}" for n in range(60))]
        unread = [f"a long name for one of the checks {n}" for n in range(9)]
        for deleted in (True, False):
            _, detail = teardown_finding(RemainingResources("left", many, unread, owners={"eni-1": "AWS"}), deleted)
            self.assertLessEqual(len(detail), 880)  # The report adds two times and advice.
            self.assertRegex(detail, r"AWS: NAT gateway nat-1, VPC vpc-1, Elastic IP eipalloc-1, volume .* and \d+ more\. Delete them")
            self.assertIn("did not finish: a long name", detail)

    def test_stale_pending_fence_reacquires_for_the_same_operation_and_preserves_started_fence(self):
        for already_started in (False, True):
            with self.subTest(already_started=already_started), tempfile.TemporaryDirectory() as scratch:
                operation = Path(scratch) / str(uuid.uuid4())
                operation.mkdir()
                host = Host.__new__(Host)
                host.account, host.region, host.name = "123456789012", "us-east-2", "fleet"
                instance = "i-0123456789abcdef0"
                write(operation / "receipt.json", {"instance_id": instance, "account_id": host.account,
                                                  "region": host.region, "name": host.name})
                fence = operation / "teardown-fence.json"
                write(fence, {"operation_id": operation.name, "fence_token": "old",
                              "destroy_started": False, "destroy_started_pending": True})
                host.cache = operation / "cache.json"
                write(host.cache, {"instance_id": instance, "host_key": "fixture"})
                host.instance = Mock()
                host.api = Mock(return_value={"verified": True})
                expired = HTTPError("http://fixture", 409, "Conflict", None,
                                    io.BytesIO(b'{"error":{"code":"teardown_draining"}}'))
                recovered = {"operation_id": operation.name, "fence_token": "fresh",
                             "destroy_started": already_started, "inventory": {"items": []}}
                started = {**recovered, "destroy_started": True}

                def remote(_instance, action, _key, request):
                    if action == "drain":
                        return {"verified": True, "fence": fleet_host_remote.teardown_fence_view(request["operation_id"])}
                    return fleet_host_remote.begin_teardown_fence(request)

                host.remote = Mock(side_effect=remote)
                responses = [expired, recovered] + ([] if already_started else [started])
                with patch("fleet_host_remote.runtime", side_effect=responses) as runtime:
                    host.teardown_fence("teardown-fence-begin", fence)
                self.assertEqual(read(fence), started)
                host.api.assert_called_once()
                self.assertEqual(runtime.call_args_list[1].args[3]["operation_id"], operation.name)
                self.assertEqual(runtime.call_count, 2 if already_started else 3)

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
            manifest = {"action": "apply"}
            exact = encoded(manifest)
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact + " "))
            with self.assertRaisesRegex(ValueError, "dispatch receipt"):
                gate.reconcile({}, operation)
            gate.runtime.assert_not_called()
            write(operation / "dispatch.json", digest(exact))
            write(operation / "deployment.tfvars.json", {"deployment": {"guest_egress": "runtime-profile"}})
            gate.reconcile({}, operation)
            gate.runtime.assert_called_once_with({}, "receipt", operation / "deployment.tfvars.json")
            gate.terraform.assert_called_once_with({}, "output", "-json", "handoff")
            self.assertEqual(read(operation / "handoff.json")["manifest_sha256"], digest(exact))
            gate.hook.assert_called_once_with("verify-enrollment", operation / "handoff.json")
            gate.emit.assert_has_calls([call({}, "verifying", reconcile_manifest=exact), call({}, "verified")])

    def test_backup_rechecks_the_saved_apply_after_an_internet_change(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            (base / "inbox").mkdir()
            operation_id, internet_id, check = (str(uuid.uuid4()) for _ in range(3))
            revision = "b" * 64
            config = {"module_commit": "a" * 40, "host_id": "fixture-host", "account_id": "fixture-account",
                      "pilot_id": str(uuid.uuid4()), "sandbox_backup": {"bucket": "fixture-backup"}}
            gate = Gate(config, base, verify_paths=False)
            operation = gate.private / operation_id
            operation.mkdir(parents=True)
            exact = encoded({"action": "apply", "operation_id": operation_id, "revision_sha256": revision})
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact))
            write(operation / "handoff.json", {"manifest_sha256": digest(exact)})
            gate.emit({"operation_id": operation_id, "revision_sha256": revision}, "verified", backup_check="passed")

            internet = gate.private / internet_id
            internet.mkdir()
            write(internet / "prepared.json", encoded({"format": "paperplanes.sandbox-internet.v1", "source_operation": operation_id,
                                                      "operation_id": internet_id, "revision_sha256": revision}))
            gate.emit({"operation_id": internet_id, "revision_sha256": revision}, "verified")
            gate = Gate(config, base, verify_paths=False)
            saved_internet = gate.current
            gate.hook = Mock(return_value={"backup_check": "failed", "backup_reason": "storage_unreachable"})
            gate.terraform = Mock(side_effect=AssertionError("backup check must never invoke Terraform"))
            request = {"operation_id": operation_id, "revision_sha256": revision,
                       "command": {"kind": "reconcile", "durable_result": True, "backup_recheck": True, "check_id": check}}
            self.assertTrue(gate.step(request))
            gate.hook.assert_called_once_with("backup-recheck", operation / "handoff.json")
            self.assertEqual(gate.current, saved_internet)
            path = gate.results / f"{check}.json"
            result = read(path)
            self.assertEqual(result, {"operation_id": operation_id, "revision_sha256": revision, "sequence": 2,
                                      "phase": "verified", "check_id": check, "reconcile_id": check,
                                      "manifest_sha256": digest(exact), "backup_check": "failed",
                                      "backup_reason": "storage_unreachable"})

            restarted = Gate(config, base, verify_paths=False)
            restarted.hook = Mock(side_effect=OSError("fixture read failure"))
            self.assertTrue(restarted.step(request))
            restarted.hook.assert_not_called()
            self.assertEqual(read(path), result)
            follow_up = str(uuid.uuid4())
            request["command"]["check_id"] = follow_up
            self.assertTrue(restarted.step(request))
            self.assertEqual(read(restarted.results / f"{follow_up}.json")["backup_check"], "not_checked")
            self.assertEqual(read(restarted.results / f"{follow_up}.json")["sequence"], 3)
            self.assertEqual(restarted.current, saved_internet)

            forged = str(uuid.uuid4())
            request["command"]["check_id"] = forged
            write(operation / "handoff.json", {"manifest_sha256": "f" * 64})
            restarted.hook.reset_mock()
            self.assertTrue(restarted.step(request))
            restarted.hook.assert_not_called()
            self.assertEqual(read(restarted.results / f"{forged}.json")["backup_check"], "not_checked")

    def test_dispatched_apply_ignores_recovery_prepare_and_reconciles_original_receipt(self):
        fixture = Path(__file__).resolve().parents[2] / "contracts" / "fleet-operation-requests.ndjson"
        requests = [json.loads(line) for line in fixture.read_text().splitlines()]
        prepare = next(frame for frame in requests if frame["command"] == {
            "kind": "prepare", "action": "apply", "revision": 1,
            "revision_json": '{"host":{"count":1}}', "recovery": True})
        reconcile = next(frame for frame in requests if frame["command"]["kind"] == "reconcile")
        reconcile = {**prepare, "command": reconcile["command"]}
        with tempfile.TemporaryDirectory() as scratch:
            gate = Gate.__new__(Gate)
            gate.private = gate.base = Path(scratch)
            gate.progress = gate.base / "progress.json"
            gate.group = None
            gate.config = {"host_id": "fixture-host"}
            gate.current = {"operation_id": prepare["operation_id"], "revision_sha256": prepare["revision_sha256"],
                            "sequence": 1, "phase": "quarantined"}
            operation = gate.private / prepare["operation_id"]
            operation.mkdir()
            exact = encoded({"action": "apply", "revision": 1})
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact))
            gate.pin_module = Mock(side_effect=AssertionError("recovery must not replan"))
            gate.hook = Mock()
            gate.capture_handoff = Mock(return_value=operation / "handoff.json")
            gate.environment = Mock(return_value={})
            with patch("fleet_gate.deployment_for"):
                self.assertTrue(gate.step(prepare))
            with patch("fleet_gate.deployment_for"):
                self.assertTrue(gate.step({**prepare, "command": {**prepare["command"], "action": "teardown"}}))
            gate.pin_module.assert_not_called()
            self.assertEqual(read(operation / "prepared.json"), exact)
            self.assertEqual(read(operation / "dispatch.json"), digest(exact))
            self.assertTrue(gate.step(reconcile))
            gate.hook.assert_called_once_with("verify-enrollment", operation / "handoff.json")
            self.assertEqual(read(gate.progress)["phase"], "verified")

    def test_sts_timeout_consumes_inbox_with_durable_failure_for_this_check(self):
        contracts = Path(__file__).resolve().parents[2] / "contracts"
        frame = next(json.loads(line) for line in (contracts / "fleet-operation-requests.ndjson").read_text().splitlines()
                     if json.loads(line)["command"].get("durable_result"))
        check = frame["command"]["check_id"]
        with tempfile.TemporaryDirectory() as scratch:
            gate = Gate.__new__(Gate)
            gate.private = gate.base = Path(scratch)
            gate.progress = gate.base / "progress.json"
            gate.results = gate.base / "reconcile-results"
            gate.results.mkdir()
            gate.group = None
            gate.config = {key: frame[key] for key in ("account_id", "pilot_id")}
            gate.current = {"operation_id": frame["operation_id"], "revision_sha256": frame["revision_sha256"],
                            "sequence": 3, "phase": "quarantined"}
            operation = gate.private / frame["operation_id"]
            operation.mkdir()
            exact = encoded({"action": "apply"})
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest(exact))
            gate.environment = Mock(side_effect=subprocess.TimeoutExpired(["aws", "sts"], 8))
            request = gate.base / f"{operation.name}.reconcile-{check}.json"
            write(request, frame)
            gate.process_inbox(request)
            self.assertFalse(request.exists())
            self.assertEqual(read(gate.results / f"{check}.json"), {
                "operation_id": frame["operation_id"], "revision_sha256": frame["revision_sha256"],
                "sequence": 4, "phase": "recovery_required", "check_id": check,
            })
            self.assertEqual(read(operation / "dispatch.json"), digest(exact))

    def test_no_dispatch_receipt_closes_the_gate_to_a_delayed_execute(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            gate = Gate.__new__(Gate)
            exact = encoded({"action": "apply"})
            write(operation / "prepared.json", exact)
            gate.emit = Mock()
            gate.verify_execute_approvals = Mock(side_effect=AssertionError("cancelled execute was accepted"))
            frame = {"command": {"check_id": str(uuid.uuid4())}}
            self.assertTrue(gate.reconcile(frame, operation))
            gate.emit.assert_called_once_with(frame, "execution_not_started", reconcile_manifest=exact)
            # The old execute may arrive after a new saved plan was written.
            write(operation / "prepared.json", exact + " ")
            self.assertTrue(gate.execute({"command": {"kind": "execute", "manifest": exact}}, operation))
            self.assertEqual(read(operation / "execute-cancelled.json"), digest(exact))

    def test_cloudtrail_wait_uses_retry_time_and_stops_on_terminal_outcome(self):
        host = Host.__new__(Host)
        response = {"recorded": False, "launch_evidence": {"status": "waiting_for_launch_evidence",
                    "reason": "throttled", "next_check_at": "2030-01-01T00:00:00+00:00"}}
        host.api = Mock(side_effect=[response, {"recorded": True}])
        with patch("fleet_host.time.sleep") as sleep:
            host.wait_for_launch_evidence({})
        sleep.assert_called_once_with(60)
        for status in ("access_denied", "ambiguous", "mismatch", "expired"):
            host.api = Mock(return_value={"recorded": False, "launch_evidence": {"status": status}})
            with self.assertRaisesRegex(ValueError, status):
                host.wait_for_launch_evidence({})
            host.api.assert_called_once()

    def test_apply_session_is_bound_to_the_approved_manifest(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            config = operation / "config"
            config.write_text("[profile apply]\ncredential_source=Ec2InstanceMetadata\n")
            exact = encoded({"action": "apply"})
            prefix = "arn:aws:sts::123456789012:assumed-role/apply"
            gate = Gate.__new__(Gate)
            gate.config = {"deployment": {"region": "us-east-2"}, "authority": {"apply": {"session_arn_prefix": prefix}}}
            env = {"AWS_CONFIG_FILE": str(config), "AWS_PROFILE": "apply"}
            with patch("fleet_gate.run", return_value=encoded({"Arn": f"{prefix}/{digest(exact)}"})):
                bound = gate.approved_apply_environment(env, operation, exact)
            self.assertIn(f"role_session_name = {digest(exact)}", Path(bound["AWS_CONFIG_FILE"]).read_text())
            self.assertNotIn("role_session_name", config.read_text())

    def test_restart_at_each_verify_step_calls_host_helper(self):
        for progress in (
            {},
            {'enrollment': True},
            {'enrollment': True, 'install': True},
            {'enrollment': True, 'install': True, 'activation': True},
        ):
            with self.subTest(progress=progress):
                with tempfile.TemporaryDirectory() as scratch:
                    operation_id = str(uuid.uuid4())
                    operation = Path(scratch) / operation_id
                    operation.mkdir()
                    handoff = operation / 'handoff.json'
                    write(handoff, {"operation_id": operation_id})
                    write(operation / 'verify-progress.json', progress)
                    gate = Gate.__new__(Gate)
                    gate.private = operation.parent
                    gate.config = {"host_helper": "/fixture/host-helper"}
                    gate.current = {"phase": "verifying", "operation_id": operation_id}
                    gate.hook = Mock()
                    gate.emit = Mock()
                    gate.resume_verifying()
                    gate.hook.assert_called_once_with("verify-enrollment", handoff)

    def test_restart_after_completed_apply_captures_missing_handoff(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation_id = str(uuid.uuid4())
            operation = Path(scratch) / operation_id
            operation.mkdir()
            prepared = operation / 'prepared.json'
            exact = encoded({"action": "apply"})
            write(prepared, exact)
            write(operation / 'apply-complete.json', digest(exact))
            gate = Gate.__new__(Gate)
            gate.private = operation.parent
            gate.current = {"phase": "applying", "operation_id": operation_id}
            gate.environment = Mock(return_value={"AWS_PROFILE": "fixture"})
            gate.capture_handoff = Mock()
            gate.emit = Mock()
            gate.resume_applying()
            gate.capture_handoff.assert_called_once_with({"AWS_PROFILE": "fixture"}, operation, operation / "deployment.tfvars.json")
            gate.emit.assert_called_once_with(gate.current, "verifying")

    def test_resume_verifying_retries_host_setup_after_restart(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation_id = str(uuid.uuid4())
            operation = Path(scratch) / operation_id
            operation.mkdir()
            handoff = operation / "handoff.json"
            write(handoff, {"operation_id": operation_id})
            gate = Gate.__new__(Gate)
            gate.private = operation.parent
            gate.config = {"host_helper": "/fixture/host-helper"}
            gate.current = {"phase": "verifying", "operation_id": operation_id}
            gate.hook = Mock()
            gate.emit = Mock()
            gate.resume_verifying()
            gate.hook.assert_called_once_with("verify-enrollment", handoff)
            gate.emit.assert_called_once_with(gate.current, "verified")

            gate.config["sandbox_backup"] = {"bucket": "fixture-backup"}
            gate.hook.return_value = {"backup_check": "failed", "backup_reason": "storage_unreachable"}
            gate.emit.reset_mock()
            gate.resume_verifying()
            gate.emit.assert_called_once_with(gate.current, "verified", backup_check="failed", backup_reason="storage_unreachable")

    def test_teardown_reconcile_uses_original_approved_manifest(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch)
            gate = Gate.__new__(Gate)
            gate.current = None
            gate.verify_teardown_inventory = Mock()
            gate.config = {"host_id": "fixture-host", "host_helper": "/fixture/host-helper", "deployment": {"region": "us-east-2"}}
            gate.hook = Mock()
            gate.emit = Mock()
            gate.runtime = Mock()
            gate.environment = Mock(return_value={})
            receipt = {"instance_id": "i-0123456789abcdef0"}
            write(operation / "receipt.json", receipt)
            receipt_sha256 = digest((operation / "receipt.json").read_bytes())
            frame = {"operation_id": operation.name, "revision_sha256": "a" * 64, "command": {"check_id": str(uuid.uuid4())}}
            manifest = {"action": "teardown", "receipt_sha256": receipt_sha256,
                        **{key: frame[key] for key in ("operation_id", "revision_sha256")}}
            prepared_path = operation / "prepared.json"
            exact = encoded(manifest)
            write(prepared_path, exact)
            write(operation / "original-teardown.json", exact)
            write(operation / "dispatch.json", digest(exact))
            gate.reconcile(frame, operation)
            gate.hook.assert_called_once_with("teardown-complete", operation / "teardown-handoff.json")
            handoff = read(operation / "teardown-handoff.json")
            self.assertEqual(handoff["manifest_sha256"], digest(exact))
            self.assertEqual(handoff["instance_id"], receipt["instance_id"])
            gate.emit.assert_called_once()
            self.assertEqual(gate.emit.call_args.args[1], "empty")

    def test_resume_verifying_without_handoff_enters_recovery(self):
        gate = Gate.__new__(Gate)
        gate.private = Path(tempfile.mkdtemp())
        gate.config = {"host_helper": "/fixture/host-helper"}
        gate.current = {"phase": "verifying", "operation_id": str(uuid.uuid4())}
        gate.hook = Mock()
        gate.emit = Mock()
        gate.resume_verifying()
        gate.hook.assert_not_called()
        gate.emit.assert_called_once_with(gate.current, "recovery_required")


if __name__ == "__main__":
    unittest.main()
