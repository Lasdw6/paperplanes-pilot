import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from aws_guard import AwsGuard, GuardDenied, provider_response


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

    def test_terraform_event_reports_only_known_metadata(self):
        result = provider_response({"@message": "HTTP Response Received", "rpc.service": "EC2", "rpc.method": "RunInstances",
            "http.response.header.x_amzn_requestid": "a12345678-0bcd-1234-abcd-abcdef013234",
            "tf_aws.resource_attribute.id": "i-1234567890abcdef0", "http.response.body": "sensitive-contents"})
        self.assertEqual(result, ("EC2:RunInstances", "a12345678-0bcd-1234-abcd-abcdef013234", ["i-1234567890abcdef0"], "response"))
