import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from aws_guard import GuardDenied
from aws_transport import GuardedTransport
from delete_provisioner import managed_dns_identity
from early_stack import CAPACITY, REGIONS, CandidateError, active, enrollment_bytes, plan_candidate, scoped, select
from fleet_diagnostics import account_types
from fleet_gate import deployment_for, write
from render_provisioner import ACCOUNT, regional_capacity, template
from test_provisioner import policy_fixture


REGION = "us-east-2"


def pins():
    types = {"c8i.2xlarge": "nested", "c8i.4xlarge": "nested"}
    return {
        "early_stack": True, "module_commit": "a" * 40,
        "deployment": {"instance_type": "c8i.2xlarge", "purchase": "on-demand", "runtime": {"commit": "b" * 40}},
        "runtime_amis": {region: "ami-123456789abcdef01" for region in REGIONS},
        "early_stack_regions": {region: {"controller_ami": "ami-123456789abcdef02",
                                        "instance_types": {kind: ["on-demand", "spot"] for kind in types}}
                                for region in REGIONS},
        "instance_types": types,
        "hardware_capacity": {
            "c8i.2xlarge": dict(zip(CAPACITY, (7, 89, 3000, 125), strict=True)),
            "c8i.4xlarge": dict(zip(CAPACITY, (16, 161, 3000, 139), strict=True)),
        },
    }


class EarlyStackTests(unittest.TestCase):
    def setUp(self):
        self.pins = pins()
        regional_capacity(self.pins, acceptance=True)
        self.config = {
            "early_stack": {"hostname": "runtime.example.test", "managed_zone_id": "ZSTACK123",
                            "types": self.pins["regional_capacity"][REGION]},
            "aws_guard": {"instance_types": list(self.pins["instance_types"])},
            "stack_arn": "fixture",
            "profile_ref": "agent",
            "deployment": {"region": REGION, "account_id": ACCOUNT, "host_count": 1, "vpc_cidr": "10.40.0.0/16",
                           "build_digest": "sha256:" + "a" * 64},
        }
        self.revision = {
            "aws": {"aws_account_id": ACCOUNT, "stack_arn": "fixture"},
            "host": {"instance": "c8i.2xlarge", "type": "nested", "market": "spot", "count": 1,
                     "zones": [REGION + "c", REGION + "d"], "region": REGION},
            "network": {"mode": "new-vpc", "vpcCidr": "10.40.0.0/16", "egress": "nat"},
            "endpoint": {"mode": "public", "domain": "runtime.example.test", "publicZoneId": None, "clientReachable": True},
            "blockers": [], "awsChecksConfirmed": True,
            "mappings": [{"profile": "agent", "imageDigest": "sha256:" + "a" * 64, "peak": 7}],
        }

    def test_shared_enrollment_fixture(self):
        fixture = json.loads((Path(__file__).parents[2] / "contracts/early-stack-enrollment.json").read_bytes())
        revision = fixture["approved_plan"]
        actual = enrollment_bytes(fixture["hosted_trust"], {
            "endpoint": {"hostname": revision["endpoint"]["domain"]}, "availability_zones": revision["host"]["zones"],
            "max_sandboxes": fixture["pinned_max_sandboxes"],
        })
        self.assertEqual(actual, fixture["enrollment_utf8"].encode("utf8"))
        self.assertEqual(hashlib.sha256(actual).hexdigest(), fixture["enrollment_sha256"])

    def test_only_an_approved_type_reaches_ec2(self):
        selected = deployment_for(self.revision, self.config)["deployment"]
        with tempfile.TemporaryDirectory() as directory:
            runner = GuardedTransport(scoped(self.config, selected), Path(directory), "apply", "controller", "a" * 64,
                                      launch_approval={"plan_sha256": "b" * 64, "host_count": 1, "expires_at_ms": 9_999_999_999_999})
            with self.assertRaises(GuardDenied) as caught:
                runner.authorize_launch({"InstanceType": "c8i.4xlarge"})
        self.assertEqual(caught.exception.code, "instance_type")

    def test_rejects_unqualified_and_inflated_selection(self):
        candidate = plan_candidate(self.revision["host"], self.revision["endpoint"])
        for changes, code in (({"instance_type": "c8i.xlarge"}, "instance_type_not_qualified"),
                              ({"max_sandboxes": 8}, "capacity_mismatch"), ({"sandbox_volume_gib": 1000}, "capacity_mismatch")):
            with self.subTest(changes=changes), self.assertRaises(CandidateError) as caught:
                select(self.config, candidate | changes)
            self.assertEqual(caught.exception.code, code)
        self.revision["mappings"][0]["peak"] = 8
        with self.assertRaisesRegex(ValueError, "locally pinned deployment"):
            deployment_for(self.revision, self.config)

    def test_rejects_type_change_after_approval(self):
        selected = deployment_for(self.revision, self.config)["deployment"]
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory)
            write(private / "approved-deployment.json", selected)
            approved = active(self.config, private)
            self.assertEqual(approved["aws_guard"]["instance_types"], ["c8i.2xlarge"])
            self.revision["host"]["instance"] = "c8i.4xlarge"
            with self.assertRaisesRegex(ValueError, "already bound"):
                deployment_for(self.revision, approved)

    def test_managed_zone_preexists_and_runtime_cannot_create_or_delete_it(self):
        selected = deployment_for(self.revision, self.config)["deployment"]
        self.assertEqual(selected["endpoint"]["public_zone_id"], "ZSTACK123")
        path = "/2013-04-01/hostedzone/ZSTACK123"
        with tempfile.TemporaryDirectory() as directory:
            unselected = self.config | {"deployment": self.config["deployment"] | {"endpoint": selected["endpoint"]}}
            runner = GuardedTransport(unselected, Path(directory), "host", "controller", "a" * 64)
            self.assertEqual(runner.dns_tags(), {"PprRuntimeHostname": "runtime.example.test", "PprRuntimeZone": "ZSTACK123"})
            self.assertIsNone(runner.authorize_early_dns("GetHostedZone", path, b""))
            runner = GuardedTransport(scoped(self.config, selected), Path(directory), "apply", "controller", "a" * 64)
            with self.assertRaises(GuardDenied):
                runner.authorize_early_dns("CreateHostedZone", "/2013-04-01/hostedzone", b"")
            runner.phase = "teardown"
            with self.assertRaises(GuardDenied):
                runner.authorize_early_dns("DeleteHostedZone", path, b"")

    def test_own_domain_uses_its_zone_and_stack_cleanup_keeps_managed_identity(self):
        byo = self.revision["endpoint"] | {"domain": "sandbox.customer.test", "publicZoneId": "ZCUSTOMER123"}
        selected = deployment_for(self.revision | {"endpoint": byo}, self.config)["deployment"]["endpoint"]
        self.assertEqual((selected["hostname"], selected["public_zone_id"]), ("sandbox.customer.test", "ZCUSTOMER123"))
        self.assertNotIn("managed_public_zone", selected)
        values = {"RuntimeHostname": "runtime.example.test", "SetupAttemptId": "attempt"}
        outputs = values | {"RuntimeSelectionMode": "plan", "ManagedRuntimeZoneId": "ZSTACK123"}
        tracked = {"ManagedRuntimeZone": ["AWS::Route53::HostedZone", "ZSTACK123"]}
        self.assertEqual(managed_dns_identity(values, outputs, tracked, "attempt"), values["RuntimeHostname"])
        with self.assertRaises(ValueError):
            managed_dns_identity(values, outputs | {"ManagedRuntimeZoneId": "ZOTHER"}, tracked, "attempt")

    def test_catalog_uses_real_account_offerings_and_two_eligible_azs(self):
        aws = Mock(side_effect=[
            {"AvailabilityZones": [{"ZoneName": REGION + z} for z in ("d", "c", "e")]},
            {"InstanceTypeOfferings": [
                {"InstanceType": "c8i.2xlarge", "Location": REGION + z} for z in ("e", "d", "c", "a")
            ] + [{"InstanceType": "c8i.4xlarge", "Location": REGION + "c"}]},
        ])
        catalog = account_types(Mock(aws=aws), self.config["early_stack"]["types"])
        self.assertEqual(list(catalog), ["c8i.2xlarge"])
        self.assertEqual(catalog["c8i.2xlarge"]["availability_zones"], [REGION + "c", REGION + "d"])

    def test_regional_template_and_legacy_template(self):
        rendered = template(policy_fixture, self.pins, "https://example.test/bundle", "a" * 64, 1)
        self.assertEqual(rendered["Parameters"]["ExpectedRegion"]["AllowedValues"], sorted(REGIONS))
        for key in ("RuntimeInstanceType", "RuntimeZones", "RuntimeEndpointMode", "PublicZoneId"):
            self.assertNotIn(key, rendered["Parameters"])
        self.assertIn("RuntimeVpcCidr", rendered["Parameters"])
        self.assertIn("RuntimeVpcCidr", rendered["Outputs"])
        zone = rendered["Resources"]["ManagedRuntimeZone"]
        self.assertEqual(zone["Type"], "AWS::Route53::HostedZone")
        self.assertNotIn("Condition", zone)
        self.assertEqual(rendered["Outputs"]["ManagedRuntimeZoneId"], {"Value": {"Ref": "ManagedRuntimeZone"}})
        policy_resources = [resource["Properties"]["PolicyDocument"] for resource in rendered["Resources"].values()
                            if resource["Type"] == "AWS::IAM::ManagedPolicy"]
        for action in ("route53:CreateHostedZone", "route53:DeleteHostedZone", "route53:ChangeTagsForResource"):
            self.assertNotIn(action, json.dumps(policy_resources))
        self.assertEqual(rendered["Outputs"]["RuntimeSelectionMode"]["Value"], "plan")
        for region in REGIONS:
            self.assertEqual(rendered["Mappings"]["RegionalInstanceTypes"][region]["Types"],
                             sorted(self.pins["instance_types"]))
            self.assertEqual(rendered["Mappings"]["RuntimeImages"][region]["ImageId"], self.pins["runtime_amis"][region])
        old = copy.deepcopy(self.pins)
        old.pop("early_stack")
        legacy = template(policy_fixture, old, "https://example.test/bundle", "a" * 64, 1)
        self.assertIn("RuntimeInstanceType", legacy["Parameters"])
        self.assertIn("ManagedRuntimeZone", legacy["Resources"])
        self.assertNotIn("RuntimeSelectionMode", legacy["Outputs"])

    def test_regional_metadata_alone_cannot_publish(self):
        with self.assertRaisesRegex(ValueError, "passing AWS setup"):
            regional_capacity(self.pins)


if __name__ == "__main__":
    unittest.main()
