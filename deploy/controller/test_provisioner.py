"""Offline checks for the rendered v2 controller and its diagnostics."""
import json
import unittest
from unittest.mock import patch

from fleet_diagnostics import candidate_for, checks, supported
from render_provisioner import REVISION, template


PINS = {"runtime_amis": {"us-east-1": "ami-123456789abcdef01", "us-east-2": "ami-123456789abcdef02"},
        "deployment": {"instance_type": "c8i.4xlarge", "purchase": "on-demand"}}


def policy_fixture(deployment):
    assert deployment["state"]["use_lockfile"] and "dynamodb_table" not in deployment["state"]
    assert deployment["endpoint"]["certificate_mode"] == "acm-dns"
    return {key: {"Version": "2012-10-17", "Statement": []}
            for key in ("provisioner", "public_endpoint", "runtime_boundary", "backend")}


class ProvisionerTests(unittest.TestCase):
    def test_rendered_stack_uses_a_pinned_bundle_and_scoped_customer_roles(self):
        document = template(policy_fixture, PINS, "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)
        result = document["Resources"]
        self.assertEqual(REVISION, document["Outputs"]["ControllerBootstrapRevision"]["Value"])
        self.assertEqual(result["StateBucket"]["Properties"]["VersioningConfiguration"], {"Status": "Enabled"})
        self.assertTrue(all(result["StateBucket"]["Properties"]["PublicAccessBlockConfiguration"].values()))
        transport, = result["StateBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        self.assertEqual(transport["Effect"], "Deny")
        self.assertEqual(transport["Condition"], {"Bool": {"aws:SecureTransport": "false"}})
        assume, = result["ControllerAssume"]["Properties"]["PolicyDocument"]["Statement"]
        self.assertEqual(assume["Action"], "sts:AssumeRole")
        self.assertEqual(set(arn["Fn::GetAtt"][0] for arn in assume["Resource"]), {"ApplyRole", "PlanRole", "HostRole"})
        launch = result["ControllerLaunch"]["Properties"]["LaunchTemplateData"]
        script, _ = launch["UserData"]["Fn::Base64"]["Fn::Sub"]
        self.assertIn("a" * 64, script)
        self.assertIn("--max-filesize 12345", script)
        self.assertLess(len(script) + 8192, 16 * 1024)
        self.assertNotIn("ssm:PutParameter", json.dumps(document))
        self.assertIn("ssm:GetParameter", json.dumps(result["PlanPolicy0"]))
        self.assertIn("TeardownApprovalParameter", document["Outputs"])

    def test_mismatched_preflight_candidate_has_no_aws_side_effects(self):
        config = {"deployment": {"instance_type": "c8i.4xlarge", "purchase": "on-demand",
                                 "availability_zones": ["us-east-2a", "us-east-2b"], "host_count": 1,
                                 "build_digest": "sha256:" + "a" * 64},
                  "starter_profile": {"profile_id": "agent", "label": "Agent", "resources": {}}}
        candidate = candidate_for(config["deployment"])
        self.assertEqual(supported(config)["instance_types"], [candidate["instance_type"]])
        self.assertEqual(supported(config)["purchase_options"], [candidate["purchase"]])
        with patch("fleet_diagnostics.Gate") as gate:
            output = checks(config, {}, dict(candidate, purchase="spot"))
        self.assertFalse(output["ready"])
        self.assertEqual(output["readiness"][0]["id"], "candidate")
        gate.assert_not_called()


if __name__ == "__main__":
    unittest.main()

