"""Offline checks for the rendered v2 controller and its diagnostics."""
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from fleet_diagnostics import candidate_for, checks, supported
from delete_provisioner import cleanup
from managed_dns import assert_parent_delegation_removed, check_delegation, zone_report
from provisioner_artifact import PILOT_VERSION, pin_from, verify
from render_provisioner import AMI, REGION, REVISION, template


PINS = {"runtime_amis": {"us-east-1": "ami-123456789abcdef01", "us-east-2": "ami-123456789abcdef02"},
        "deployment": {"instance_type": "c8i.4xlarge", "purchase": "on-demand"}}


def policy_fixture(deployment):
    assert deployment["state"]["use_lockfile"] and "dynamodb_table" not in deployment["state"]
    assert deployment["endpoint"]["certificate_mode"] == "acm-dns"
    policies = {key: {"Version": "2012-10-17", "Statement": []}
                for key in ("provisioner", "public_endpoint", "runtime_boundary", "backend")}
    policies["provisioner"]["Statement"] = [{
        "Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": [f"arn:aws:ec2:{REGION}::image/{AMI}"],
    }]
    return policies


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
        self.assertEqual(document["Parameters"]["RuntimeEndpointMode"]["Default"], "managed")
        zone = result["ManagedRuntimeZone"]
        self.assertEqual(zone["Condition"], "ManagedDns")
        self.assertEqual(zone["Properties"]["Name"], {"Ref": "RuntimeHostname"})
        self.assertIn("route53:GetHostedZone", json.dumps(result["StatusRole"]))
        self.assertNotIn("pip install", script)

    def test_pilot_release_is_verified_by_bytes_and_digest(self):
        payload = b"reviewed Pilot archive"
        artifact = {"version": f"v{PILOT_VERSION}", "bytes": len(payload), "sha256": sha256(payload).hexdigest()}
        pin = pin_from({"pilot_artifact": artifact})
        self.assertEqual(verify(io.BytesIO(payload), pin), payload)
        for wrong in (b"X" + payload[1:], payload[1:], payload + b"X"):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                verify(io.BytesIO(wrong), pin)

    def test_report_checks_zone_identity_and_readiness_compares_the_full_dns_set(self):
        hostname = f"p-{'1' * 32}.run.paperplanes.sh"
        zone = "ZCUSTOMER"
        servers = ["ns-1.awsdns-1.com", "ns-2.awsdns-2.net", "ns-3.awsdns-3.org", "ns-4.awsdns-4.co.uk"]
        host = Mock()
        host.deployment = {"endpoint": {"hostname": hostname, "public_zone_id": zone}}
        hosted_zone = {"Id": f"/hostedzone/{zone}", "Name": hostname + ".", "Config": {"PrivateZone": False}}
        host.aws.return_value = {"HostedZone": hosted_zone, "DelegationSet": {"NameServers": servers[::-1]}}
        report = zone_report(host)
        self.assertEqual(servers, report["name_servers"])
        header = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"

        def apex(cmd):
            return len(cmd) >= 2 and cmd[-2] == "paperplanes.sh."

        def resolver(*cmd, **kwargs):
            if apex(cmd):
                return header + "paperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            if any(arg.startswith("@") for arg in cmd):
                return header + "\n".join(f"{hostname}. 60 IN NS {server}." for server in servers) + "\n"
            return header

        self.assertIn("four", check_delegation(report, resolver))
        def partial(*cmd, **kwargs):
            if apex(cmd):
                return header + "paperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            if any(arg.startswith("@") for arg in cmd):
                return header + f"{hostname}. 60 IN NS {servers[0]}.\n"
            return header
        with self.assertRaisesRegex(ValueError, "exact nameservers"):
            check_delegation(report, partial)
        hosted_zone["Name"] = "other.run.paperplanes.sh"
        with self.assertRaisesRegex(ValueError, "did not match"):
            zone_report(host)

    def test_stack_delete_rechecks_console_and_authoritative_dns_after_backend_cleanup(self):
        account = "123456789012"
        attempt = "a" * 8 + "-aaaa-4aaa-aaaa-" + "a" * 12
        arn = f"arn:aws:cloudformation:us-east-2:{account}:stack/ppr-onboard-{attempt}/{attempt}"
        hostname = f"p-{'d' * 32}.run.paperplanes.sh"
        name = "ppr-" + "a" * 16
        outputs = {"ControllerBootstrapRevision": "pilot-controller-v2", "StateBucket": "fixture-bucket",
                   "Installation": name, "ControllerInstanceId": "i-0123456789abcdef0", "ManagedRuntimeZoneId": "ZFIXTURE"}
        params = {"RuntimeEndpointMode": "managed", "SetupAttemptId": attempt, "RuntimeHostname": hostname}
        stack = {"StackId": arn, "EnableTerminationProtection": True,
                 "Outputs": [{"OutputKey": key, "OutputValue": value} for key, value in outputs.items()],
                 "Parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in params.items()]}
        events = []
        inventories = iter([{"Versions": [{"Key": f"installations/{name}/terraform.tfstate", "VersionId": "1"}]}, {}])

        def aws(_profile, _region, service, action, *args):
            events.append(action)
            if action == "list-object-versions":
                return next(inventories)
            return {
                "get-caller-identity": {"Account": account}, "describe-stacks": {"Stacks": [stack]},
                "get-hosted-zone": {"DelegationSet": {"NameServers": ["ns.example"]}},
                "describe-instances": {"Reservations": [{"Instances": [{"State": {"Name": "running"}}]}]},
                "list-objects-v2": {}, "get-resources": {"ResourceTagMappingList": []}, "delete-objects": {},
                "list-stack-resources": {"StackResourceSummaries": [{"ResourceStatus": "DELETE_COMPLETE", "ResourceType": "AWS::EC2::Instance"}]},
                "stop-instances": {}, "wait": {}, "update-termination-protection": {}, "delete-stack": {},
            }[action]

        def console(*_args):
            events.append("console")
            return hostname, 10

        def authoritative(*_args):
            events.append("authoritative")

        with (
            tempfile.TemporaryDirectory() as scratch,
            patch("builtins.input", return_value=arn),
            patch("delete_provisioner.aws", side_effect=aws),
            patch("delete_provisioner.console_teardown", side_effect=console),
            patch("delete_provisioner.assert_parent_delegation_removed", side_effect=authoritative),
        ):
            cleanup("fixture", arn, Path(scratch) / "audit.json", "https://console.example", "fixture")
        self.assertEqual(events, [
            "get-caller-identity", "describe-stacks", "get-hosted-zone", "console", "authoritative",
            "list-objects-v2", "get-resources", "console", "authoritative", "describe-instances",
            "stop-instances", "wait", "list-objects-v2", "get-resources", "list-object-versions",
            "delete-objects", "list-object-versions", "update-termination-protection", "console",
            "authoritative", "delete-stack", "wait", "list-stack-resources", "get-resources",
        ])

    def test_managed_teardown_requires_public_delegation_removal(self):
        hostname = f"p-{'d' * 32}.run.paperplanes.sh"
        servers = ["ns-1.awsdns-1.com", "ns-2.awsdns-2.net", "ns-3.awsdns-3.org", "ns-4.awsdns-4.co.uk"]
        header = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"

        def apex(cmd):
            return len(cmd) >= 2 and cmd[-2] == "paperplanes.sh."

        def resolver(*cmd, **kwargs):
            if apex(cmd):
                return header + "paperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            if any(arg.startswith("@") for arg in cmd):
                return header + "\n".join(f"{hostname}. 60 IN NS {server}." for server in servers) + "\n"
            return header
        with self.assertRaisesRegex(ValueError, "Parent delegation still"):
            assert_parent_delegation_removed(hostname, servers, resolver, 0)

        def cleared(*cmd, **kwargs):
            if apex(cmd):
                return header + "paperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            if any(arg.startswith("@") for arg in cmd):
                return header
            return header
        assert_parent_delegation_removed(hostname, servers, cleared, 0)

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

