import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from aws_guard import GuardDenied
from fleet_gate import digest, terraform_apply_failure, write
from interrupted_launch import clear_lock, discover, enrollment_may_have_started, record_lock


ACCOUNT = "123456789012"
INSTANCE = "i-0123456789abcdef0"
OTHER = "i-1123456789abcdef0"
TAGS = {"PaperplanesDeployment": "demo", "Name": "demo", "ppr.owner": "owner"}
STATE = {"bucket": "fixture-state", "key": "installations/demo/terraform.tfstate"}
APPROVAL = "a" * 64
PLAN = "b" * 64
TOKEN = "this-launch"
LOCK_ID = "21c64df0-c6cc-430e-a926-fec2ea12603b"
FIRST_BOOT = "31c64df0-c6cc-430e-a926-fec2ea12603b"
SECOND_BOOT = "41c64df0-c6cc-430e-a926-fec2ea12603b"


class InterruptedLaunchTests(unittest.TestCase):
    def gate(self):
        gate = Mock()
        gate.config = {"deployment": {"name": "demo", "account_id": ACCOUNT, "state": STATE,
                                      "ami_id": "ami-0123456789abcdef0", "instance_type": "c8i.2xlarge",
                                      "availability_zones": ["us-east-2a", "us-east-2b"]},
                       "aws_guard": {"required_tags": TAGS}}
        return gate

    def inventory(self, gate, *instances):
        answer = {"Reservations": [{"OwnerId": ACCOUNT, "Instances": list(instances)}]}
        gate.aws.return_value = subprocess.CompletedProcess([], 0, json.dumps(answer), "")

    def candidate(self, tags=TAGS, identifier=INSTANCE, token=TOKEN):
        return {"InstanceId": identifier, "ClientToken": token, "ImageId": "ami-0123456789abcdef0",
                "InstanceType": "c8i.2xlarge", "State": {"Name": "running"},
                "Placement": {"AvailabilityZone": "us-east-2a"},
                "Tags": [{"Key": key, "Value": value} for key, value in tags.items()]}

    def test_recovers_exactly_one_host_without_ledger_instance_id(self):
        gate = self.gate()
        active = {"approval_sha256": APPROVAL, "plan_sha256": PLAN, "host_count": 1,
                  "client_token_sha256": digest(TOKEN)}
        gate.aws_transport.return_value.read_control.return_value = ({"active": active}, "etag")
        candidate = self.candidate(TAGS | {"aws:ec2launchtemplate:id": "lt-0123456789abcdef0",
                                           "aws:ec2launchtemplate:version": "1"})
        self.inventory(gate, candidate, self.candidate({}, identifier=OTHER, token="unrelated"))
        self.assertEqual(discover(gate, {}, APPROVAL, PLAN), (active, candidate))

    def test_matches_by_tag_and_token_independently_and_names_conflicts(self):
        gate = self.gate()
        gate.aws_transport.return_value.read_control.return_value = ({
            "active": {"approval_sha256": APPROVAL, "plan_sha256": PLAN, "host_count": 1,
                       "client_token_sha256": digest(TOKEN)}}, "etag")
        for inventory, detail in (
            ([self.candidate({})], INSTANCE),
            ([self.candidate(TAGS | {"unreviewed": "tag"})], INSTANCE),
            ([self.candidate(token="other-token")], INSTANCE),
            ([self.candidate(), self.candidate({}, identifier=OTHER)], f"{INSTANCE}, {OTHER}"),
        ):
            with self.subTest(detail=detail, inventory=inventory):
                self.inventory(gate, *inventory)
                with self.assertRaisesRegex(GuardDenied, detail):
                    discover(gate, {}, APPROVAL, PLAN)
        self.assertTrue(all(call.args[2] == "describe-instances" for call in gate.aws.call_args_list))

    def test_sanitizes_provider_failures_for_the_customer(self):
        for diagnostic, category in (
            ("VcpuLimitExceeded", "quota"),
            ("InsufficientInstanceCapacity", "capacity"),
            ("UnauthorizedOperation", "permissions"),
            ("context deadline exceeded", "request_timeout"),
            ("unrecognized failure with private content", "apply_failed"),
        ):
            with self.subTest(category=category):
                self.assertEqual(terraform_apply_failure(diagnostic), category)

    def test_drain_requires_durable_evidence_that_enrollment_could_have_started(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch) / "approved-operation"
            operation.mkdir()
            self.assertFalse(enrollment_may_have_started(operation))
            write(operation / "handoff.json", {})
            self.assertTrue(enrollment_may_have_started(operation))  # Legacy handoff.
            stage = operation / "enrollment-stage.json"
            write(stage, "not_requested")
            self.assertFalse(enrollment_may_have_started(operation))
            write(stage, "requested")
            self.assertTrue(enrollment_may_have_started(operation))
            write(stage, "not_requested")
            write(operation.parent / "host-enrollment.json", {"operation_id": "earlier", "instance_id": INSTANCE})
            self.assertTrue(enrollment_may_have_started(operation, INSTANCE))

    def test_unlock_requires_exact_request_from_older_boot_and_matching_etag(self):
        gate = self.gate()
        path = f"{STATE['bucket']}/{STATE['key']}"
        body = json.dumps({"Path": path, "ID": LOCK_ID, "Who": "root@manager",
                           "Created": "2026-12-29T00:00:01+00:00"}).encode()
        listing = f"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>{STATE['key']}.tflock</Key></Contents></ListBucketResult>".encode()
        response = (200, {"etag": '"1234567890abcdef"', "last-modified": "Tue, 29 Dec 2026 00:00:02 GMT"}, body)
        stamp = 1798502400
        transport = gate.aws_transport.return_value
        with tempfile.TemporaryDirectory() as work:
            operation = Path(work) / "operation"
            operation.mkdir()
            operations = [operation]
            for boot, start, result, expected in (
                (SECOND_BOOT, stamp + 3, None, False),  # Request has no provenance.
                (FIRST_BOOT, stamp + 3, 204, False),   # Old wall clock on the same boot.
                (SECOND_BOOT, stamp + 2, 204, False),  # S3 wrote the lock on or after this boot began.
                (SECOND_BOOT, stamp + 3, 412, False),  # Another writer changed the lock.
                (SECOND_BOOT, stamp + 3, 204, True),
            ):
                with self.subTest(boot=boot, start=start, result=result), patch("interrupted_launch.boot_identity", return_value=(boot, start)):
                    if result is not None:
                        with patch("interrupted_launch.boot_identity", return_value=(FIRST_BOOT, stamp)), patch(
                                "interrupted_launch.socket.gethostname", return_value="manager"):
                            record_lock(Path(work), operation.name, "apply", path, body)
                    transport.dispatch.reset_mock()
                    transport.dispatch.side_effect = [(200, {}, listing), response, (result, {}, b"")]
                    if expected:
                        clear_lock(gate, {}, operations)
                    else:
                        with self.assertRaisesRegex(GuardDenied, LOCK_ID):
                            clear_lock(gate, {}, operations)
                    if expected or result == 412:
                        call = transport.dispatch.call_args
                        self.assertEqual(call.args[1], "DELETE")
                        self.assertEqual(call.args[3]["if-match"], response[1]["etag"])
                    else:
                        self.assertEqual(transport.dispatch.call_count, 2)
