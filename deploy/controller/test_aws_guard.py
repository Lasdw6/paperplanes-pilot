import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from aws_guard import AuditExpired, AwsGuard, GuardDenied


class AwsGuardTests(unittest.TestCase):
    def setUp(self):
        self.deployment = {"region": "us-east-2", "instance_type": "c8i.4xlarge", "virtualization": "nested",
                           "host_count": 1, "vpc_cidr": "10.40.0.0/16", "ami_id": "ami-1234567890abcdef0", "name": "fixture"}
        self.limits = {"regions": ["us-east-2"], "instance_types": ["c8i.4xlarge"], "max_hosts": 1,
                       "vpc_cidr": "10.40.0.0/16", "ami_owners": ["099720109477"], "applies_per_hour": 1,
                       "required_tags": {"PaperplanesDeployment": "fixture"}, "log_group": "/paperplanes/fixture/audit"}
        tags = self.limits["required_tags"]

        def change(address, resource_type, after):
            return {"address": "module.host." + address, "mode": "managed", "type": resource_type,
                    "change": {"actions": ["create"], "after": {**after, "tags": tags}}}

        resources = [
            change("aws_vpc.host[0]", "aws_vpc", {"cidr_block": "10.40.0.0/16"}),
            change("aws_subnet.host[0]", "aws_subnet", {"cidr_block": "10.40.0.0/18", "map_public_ip_on_launch": False}),
            change("aws_security_group.host", "aws_security_group", {}),
            change("aws_instance.host", "aws_instance", {"ami": self.deployment["ami_id"],
                   "instance_type": "c8i.4xlarge", "associate_public_ip_address": False,
                   "cpu_options": [{"nested_virtualization": "enabled"}]}),
        ]
        module = {"resources": [
            {"address": "aws_subnet.host", "expressions": {"vpc_id": {"references": ["local.vpc_id"]}}},
            {"address": "aws_security_group.host", "expressions": {"vpc_id": {"references": ["local.vpc_id"]}}},
            {"address": "aws_instance.host", "expressions": {"subnet_id": {"references": ["local.host_subnet"]},
                "vpc_security_group_ids": {"references": ["aws_security_group.host.id"]}}},
        ]}
        self.plan = {"resource_changes": resources, "configuration": {"root_module": {"module_calls": {"host": {"module": module}}}}}

    def test_ami_owner_and_rate_limit_fail_closed(self):
        config = {"deployment": self.deployment, "aws_guard": self.limits}
        image = {"ImageId": self.deployment["ami_id"], "OwnerId": "000000000000", "State": "available"}
        with tempfile.TemporaryDirectory() as folder:
            guard = AwsGuard(config, Path(folder), "console-operation")
            with patch.object(guard, "audit") as audit, patch.object(guard, "ec2", side_effect=[
                {"Images": [image]}, {"Images": [image | {"OwnerId": "099720109477"}]}, {"Reservations": []},
                {"Images": [image | {"OwnerId": "099720109477"}]}, {"Reservations": []},
            ]):
                with self.assertRaises(GuardDenied) as denied:
                    guard.admit_apply({}, self.plan)
                self.assertEqual(denied.exception.code, "ami_owner")
                audit.assert_called_with("fleet.apply", "deny", error="ami_owner")
                guard.admit_apply({}, self.plan)
                with self.assertRaises(GuardDenied) as limited:
                    guard.admit_apply({}, self.plan)
                self.assertEqual(limited.exception.code, "rate_limit")

    def test_writes_only_the_sanitized_event_to_the_fixed_audit_stream(self):
        config = {"deployment": self.deployment, "aws_guard": self.limits}
        guard = AwsGuard(config, Path("."), "console-operation")
        event = guard.record("ec2:DescribeInstances", "allow", request_id="aws-request-id")
        with patch("aws_transport.instance_credentials", return_value=Mock()) as identity, \
                patch("aws_transport.http_aws", return_value=(200, {}, b"{}")) as request:
            guard.deliver([event])
            identity.assert_called_once_with()
            request.assert_called_once()
            service, region, credentials, method, target, headers, body = request.call_args.args
            self.assertEqual((service, region, method, target), ("logs", "us-east-2", "POST", "/"))
            self.assertIs(credentials, identity.return_value)
            self.assertEqual(headers["x-amz-target"], "Logs_20140328.PutLogEvents")
            payload = json.loads(body)
            self.assertEqual(payload["logGroupName"], self.limits["log_group"])
            self.assertEqual(payload["logStreamName"], "controller")
            self.assertEqual(json.loads(payload["logEvents"][0]["message"]), event)

            request.return_value = (200, {}, b'{"rejectedLogEventsInfo":{"tooNewLogEventStartIndex":0,"tooOldLogEventEndIndex":-1}}')
            with self.assertRaises(GuardDenied) as retryable:
                guard.deliver([event])
            self.assertNotIsInstance(retryable.exception, AuditExpired)
            request.return_value = (200, {}, b'{"rejectedLogEventsInfo":{"expiredLogEventEndIndex":0}}')
            with self.assertRaises(AuditExpired):
                guard.deliver([event])

    def test_baked_ami_pins_both_owner_and_contents(self):
        owner = "123456789012"
        digest = "a" * 64
        self.limits["ami_owners"].append(owner)
        self.deployment["runtime_image"] = {"owner_id": owner, "manifest_sha256": digest}
        config = {"deployment": self.deployment, "aws_guard": self.limits}
        image = {"ImageId": self.deployment["ami_id"], "OwnerId": owner, "State": "available",
                 "Description": "paperplanes-runtime-v1 sha256:" + digest}
        with tempfile.TemporaryDirectory() as folder:
            guard = AwsGuard(config, Path(folder), "console-operation")
            with patch.object(guard, "audit"), patch.object(guard, "ec2", side_effect=[
                {"Images": [image | {"OwnerId": "099720109477"}]},
                {"Images": [image | {"Description": "paperplanes-runtime-v1 sha256:" + "b" * 64}]},
                {"Images": [image | {"ImageId": "ami-00000000000000000"}]},
                {"Images": [image]}, {"Reservations": []},
            ]):
                for _ in range(3):
                    with self.assertRaises(GuardDenied) as denied:
                        guard.admit_apply({}, self.plan)
                    self.assertEqual(denied.exception.code, "ami_owner")
                self.assertEqual(guard.admit_apply({}, self.plan), 1)
