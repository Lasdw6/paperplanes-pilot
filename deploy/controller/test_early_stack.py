import copy
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from aws_guard import GuardDenied
from aws_transport import GuardedTransport
from delete_provisioner import managed_dns_identity
from early_stack import CAPACITY, REGIONS, CandidateError, active, enrollment_bytes, plan_candidate, scoped, select
from fleet_diagnostics import NETWORK_QUOTAS, account_types, checks, network_quota
from fleet_gate import FORMAT, Gate, deployment_for, digest, encoded, write
from render_provisioner import (
    ACCOUNT, archive_files, bundle, bundle_receipt, enabled_setup_regions, regional_capacity, require_regional_setup_receipts, template,
)
from test_provisioner import PINS, policy_fixture


REGION = "us-east-2"
MANAGEMENT_ZONES = {"us-east-2": "use2-az1", "us-east-1": "use1-az1", "us-west-2": "usw2-az1", "eu-west-1": "euw1-az1"}


def pins():
    types = {"c8i.2xlarge": "nested", "c8i.4xlarge": "nested"}
    return {
        "early_stack": True, "enabled_setup_regions": [REGION], "module_commit": "a" * 40,
        "deployment": {"instance_type": "c8i.2xlarge", "purchase": "on-demand", "runtime": {"commit": "b" * 40}},
        "pilot_artifact": {"version": "v0.1.0-test", "sha256": "c" * 64},
        "runtime_amis": {region: "ami-123456789abcdef01" for region in REGIONS},
        "early_stack_regions": {region: {"controller_ami": "ami-123456789abcdef02",
                                        "manager_zone_id": MANAGEMENT_ZONES[region],
                                        "instance_types": {kind: ["on-demand", "spot"] for kind in types}}
                                for region in REGIONS},
        "instance_types": types,
        "hardware_capacity": {
            "c8i.2xlarge": dict(zip(CAPACITY, (7, 89, 3000, 125), strict=True)),
            "c8i.4xlarge": dict(zip(CAPACITY, (16, 161, 3000, 139), strict=True)),
        },
    }


def resource_references(node):
    if isinstance(node, list):
        for child in node:
            yield from resource_references(child)
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "Ref":
                yield value
            elif key == "Fn::GetAtt":
                yield value[0] if isinstance(value, list) else value.split(".", 1)[0]
            elif key == "Fn::Sub":
                script, variables = value if isinstance(value, list) else (value, {})
                for placeholder in re.findall(r"\$\{([^}!][^}]*)\}", script):
                    if placeholder not in variables:
                        yield placeholder.split(".", 1)[0]
                yield from resource_references(variables)
            else:
                yield from resource_references(value)


class EarlyStackTests(unittest.TestCase):
    def setUp(self):
        self.pins = pins()
        regional_capacity(self.pins)
        self.config = {
            "early_stack": {"hostname": "runtime.example.test", "managed_zone_id": "ZSTACK123",
                            "types": self.pins["regional_capacity"][REGION]},
            "aws_guard": {"instance_types": list(self.pins["instance_types"])},
            "stack_arn": "fixture",
            "profile_ref": "agent",
            "starter_profile": {"profile_id": "agent", "label": "Agent", "resources": {}},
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

    def test_preflight_helper_stdout_is_one_json_document(self):
        config = self.config | {"aws_transport": True, "aws_home": "fixture",
                                "deployment": self.config["deployment"] | {"name": "ppr-12345678"},
                                "test_runtime_key_parameter": "/fixture/key"}
        self.revision["host"]["market"] = "on-demand"
        self.revision["endpoint"]["mode"] = "private"
        deployment = deployment_for(self.revision, config)
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            write(base / "config.json", config)
            write(base / "host.json", {"profile": "host", "session_arn_prefix": "fixture"})
            write(base / "deployment.json", deployment)
            helper = r"""
import json
from pathlib import Path
import sys
from unittest.mock import Mock, patch
import fleet_host

base = Path(sys.argv.pop(1))
config = json.loads((base / "config.json").read_text())
deployment = json.loads((base / "deployment.json").read_text())["deployment"]
zones = deployment["availability_zones"]
transport = Mock()
transport.identity.return_value = {"Account": config["deployment"]["account_id"], "Arn": "fixture/session"}
transport.dispatch.return_value = (200, {}, b'{"Quota":{"Value":64}}')
guard = Mock()
guard.transport.return_value = transport
responses = {
    "describe-availability-zones": {"AvailabilityZones": [{"ZoneName": zone} for zone in zones]},
    "describe-instance-type-offerings": {"InstanceTypeOfferings": [{"Location": zone} for zone in zones]},
    "describe-instance-types": {"InstanceTypes": [{
        "SupportedUsageClasses": ["on-demand"], "VCpuInfo": {"DefaultVCpus": 8}}]},
    "describe-instances": {"Reservations": []},
}
guard.host_call.side_effect = lambda env, service, operation, args: responses[operation]
with (patch.multiple(fleet_host, CONFIG=base / "config.json", HOST_CONFIG=base / "host.json", STATE=base,
                     protected=lambda path: Path(path).read_text(), AwsGuard=Mock(return_value=guard)),
      patch.object(fleet_host.Host, "trust")):
    fleet_host.main()
transport.dispatch.assert_called_once()
"""
            result = subprocess.run(
                [sys.executable, "-B", "-c", helper, str(base), "preflight", str(base / "deployment.json")],
                cwd=Path(__file__).resolve().parent, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {"verified": True})
            self.assertIn("servicequotas:GetServiceQuota", result.stderr)

    def test_new_plan_and_prior_approval_are_serialized_across_restart(self):
        config = self.config | {"host_id": "fixture", "module_commit": "a" * 40}
        first = "00000000-0000-0000-0000-000000000001"
        second = "00000000-0000-0000-0000-000000000002"

        def prepare_frame(operation, revision, size):
            document = encoded({"host": {"instance": size}})
            return {"operation_id": operation, "revision_sha256": digest(document),
                    "command": {"kind": "prepare", "action": "apply", "revision": revision, "revision_json": document}}

        original = prepare_frame(first, 1, "c8i.2xlarge")
        replacement = prepare_frame(second, 2, "c8i.4xlarge")

        for approval_first in (False, True):
            with self.subTest(approval_first=approval_first), tempfile.TemporaryDirectory() as scratch:
                base = Path(scratch)
                for name in ("private", "inbox"):
                    (base / name).mkdir()

                def start_gate():
                    gate = Gate(config, base, verify_paths=False)

                    def prepare(frame, operation):
                        manifest = encoded({"format": FORMAT, "action": "apply", "operation_id": frame["operation_id"],
                                            "expires_at_ms": int(time.time() * 1000) + 900_000})
                        write(operation / "prepared.json", manifest)
                        gate.emit(frame, "prepared", manifest)

                    def execute(frame, operation):
                        write(operation / "dispatch.json", digest(frame["command"]["manifest"]))
                        gate.emit(frame, "verified")
                        return True

                    gate.prepare_plan = Mock(side_effect=prepare)
                    gate.execute_plan = Mock(side_effect=execute)
                    return gate

                gate = start_gate()
                self.assertTrue(gate.step(original))
                original_manifest = gate.current["manifest"]
                approval = original | {"command": {"kind": "execute", "manifest": original_manifest}}

                winning, delayed = (approval, replacement) if approval_first else (replacement, approval)
                self.assertTrue(gate.step(winning))
                restarted = start_gate()
                self.assertTrue(restarted.step(delayed))
                restarted.prepare_plan.assert_not_called()
                restarted.execute_plan.assert_not_called()
                self.assertEqual(restarted.current["operation_id"], first if approval_first else second)
                self.assertEqual((base / "private" / first / "dispatch.json").exists(), approval_first)

    def test_prepared_apply_with_dispatch_cannot_be_replaced_after_restart(self):
        config = self.config | {"host_id": "fixture", "module_commit": "a" * 40}
        state = {"operation_id": "original", "phase": "prepared", "sequence": 1, "revision_sha256": "a" * 64,
                 "manifest": encoded({"format": FORMAT, "action": "apply"})}
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            (base / "inbox").mkdir()
            operation = base / "private" / "original"
            operation.mkdir(parents=True)
            write(operation / "dispatch.json", digest(state["manifest"]))
            write(base / "progress.json", state)
            restarted = Gate(config, base, verify_paths=False)
            self.assertTrue(restarted.step({"operation_id": "replacement", "revision_sha256": "b" * 64,
                                            "command": {"kind": "prepare", "action": "apply", "revision_json": "{}"}}))
            self.assertEqual(restarted.current, state)
            self.assertFalse((base / "private" / "replacement").exists())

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

    def test_own_domain_record_can_change_only_before_the_deployment_is_bound(self):
        endpoint = self.revision['endpoint'] | {'domain': 'sandbox.customer.test', 'publicZoneId': 'ZCUSTOMER123'}
        deployment = deployment_for(self.revision | {'endpoint': endpoint}, self.config)['deployment']
        old = {'id': None, 'existing_zone': 'ZOTHER', 'hostname': 'sandbox.earlier.test'}
        with tempfile.TemporaryDirectory() as directory:
            transport = GuardedTransport(scoped(self.config, deployment), Path(directory), 'apply', 'controller', 'session')
            with (patch.object(transport, 'read_control', return_value=(old, 'etag')),
                  patch.object(transport, 'write_control') as save):
                transport.record_customer_zone()
                save.assert_called_once_with('zone', {'id': None, 'existing_zone': 'ZCUSTOMER123',
                                                      'hostname': 'sandbox.customer.test'}, 'etag')
                save.reset_mock()
                transport.config['early_active'] = True
                with self.assertRaises(GuardDenied):
                    transport.record_customer_zone()
                save.assert_not_called()

    def test_managed_address_clears_an_unbound_own_domain_record(self):
        deployment = deployment_for(self.revision, self.config)["deployment"]
        old = {"id": None, "existing_zone": "ZOTHER", "hostname": "sandbox.earlier.test"}
        with tempfile.TemporaryDirectory() as directory:
            transport = GuardedTransport(scoped(self.config, deployment), Path(directory), "apply", "controller", "session")
            with (patch.object(transport, "read_control", return_value=(old, "etag")),
                  patch.object(transport, "write_control") as save):
                transport.record_customer_zone()
                save.assert_called_once_with("zone", {"id": None}, "etag")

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

    def test_plan_preflight_has_only_console_rows_and_checks_again_after_capabilities(self):
        config = self.config | {"test_runtime_key_parameter": "/isolated/key"}
        candidate = plan_candidate(self.revision["host"], {"mode": "private", "domain": self.config["early_stack"]["hostname"]})
        candidate["availability_zones"] = [REGION + "a"]
        advisory = [network_quota(resource, label, REGION, None, None, None, config["deployment"])
                    for resource, label, _, _ in NETWORK_QUOTAS]
        with (patch('fleet_diagnostics.early_cache', {}), patch('fleet_diagnostics.Gate') as gate,
              patch('fleet_diagnostics.Host') as host, patch('fleet_diagnostics.state_backend', return_value=None),
              patch('fleet_diagnostics.terraform', return_value=None) as terraform,
              patch('fleet_diagnostics.approval_gate', return_value=None),
              patch('fleet_diagnostics.trust', return_value=None), patch('fleet_diagnostics.vcpu_quota', return_value=None),
              patch('fleet_diagnostics.regional_quotas', return_value=None) as generic_quota,
              patch('fleet_diagnostics.network_checks', return_value=advisory)):
            gate.return_value.current = None
            gate.return_value.check_iam.return_value = host.return_value.check_offerings.return_value = None
            host.return_value.aws.side_effect = [{"AvailabilityZones": []}, {"InstanceTypeOfferings": []}]
            checks(config, {})
            report = checks(config, {}, candidate)
        self.assertTrue(report['ready'])
        self.assertEqual(terraform.call_count, 2)
        generic_quota.assert_called_once()
        fixture = json.loads((Path(__file__).parents[2] / "contracts/early-stack-preflight.json").read_bytes())
        expected = [row["id"].replace("c8i.4xlarge", candidate["instance_type"]) for row in fixture["readiness"]]
        self.assertEqual([row["id"] for row in report["readiness"]], expected)

    def test_failed_offerings_retry_distinguishes_an_empty_success(self):
        with (patch('fleet_diagnostics.early_cache', {}), patch('fleet_diagnostics.Gate') as gate,
              patch('fleet_diagnostics.Host') as host, patch('fleet_diagnostics.state_backend', return_value=None),
              patch('fleet_diagnostics.terraform', return_value=None), patch('fleet_diagnostics.approval_gate', return_value=None),
              patch('fleet_diagnostics.trust', return_value=None), patch('fleet_diagnostics.regional_quotas', return_value=None)):
            gate.return_value.current = gate.return_value.check_iam.return_value = None
            host.return_value.aws.side_effect = [TimeoutError(), {"AvailabilityZones": []}, {"InstanceTypeOfferings": []}]
            failed, empty = checks(self.config, {}), checks(self.config, {})
        for expected, report in ((False, failed), (True, empty)):
            offerings = next(row for row in report['readiness'] if row['id'] == 'instance_type_offerings')
            self.assertEqual(offerings['ok'], expected)
            self.assertEqual(offerings['remediation'], "" if expected else "Retry the AWS server size check.")
            self.assertEqual(report['supported']['instance_types'], [])
            self.assertEqual(report['supported']['size_in_plan']['types'], {})
            self.assertEqual(report['supported']['size_in_plan']['region'], REGION)

    def test_regional_template_and_legacy_template(self):
        rendered = template(policy_fixture, self.pins, "https://example.test/bundle", "a" * 64, 1)
        self.assertEqual(rendered["Parameters"]["ExpectedRegion"]["AllowedValues"], [REGION])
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
            self.assertEqual(rendered['Mappings']['ControllerImages'][region]['ZoneId'], MANAGEMENT_ZONES[region])
            self.assertEqual(rendered["Mappings"]["RegionalInstanceTypes"][region]["Types"],
                             sorted(self.pins["instance_types"]))
            self.assertEqual(rendered["Mappings"]["RuntimeImages"][region]["ImageId"], self.pins["runtime_amis"][region])
        old = copy.deepcopy(self.pins)
        old.pop("early_stack")
        legacy = template(policy_fixture, old, "https://example.test/bundle", "a" * 64, 1)
        self.assertIn("RuntimeInstanceType", legacy["Parameters"])
        self.assertIn("ManagedRuntimeZone", legacy["Resources"])
        self.assertNotIn("RuntimeSelectionMode", legacy["Outputs"])
        self.assertNotIn('AvailabilityZoneId', legacy['Resources']['ManagementSubnet']['Properties'])

    def test_runtime_boundary_deletes_before_manager_dependencies_in_all_templates(self):
        private_endpoint = {"hostname": "runtime.example.test", "key_parameter": "/paperplanes/test/key", "tag": "ppr-test"}

        def policies(deployment):
            return policy_fixture(deployment | {"endpoint": {"certificate_mode": "acm-dns"}})

        for base in (PINS, self.pins):
            for private in ({}, {"test_private_endpoint": private_endpoint}):
                for backups in ({}, {"sandbox_backups": True},
                                {"sandbox_backups": True, "backup_cleanup_binary_sha256": "b" * 64}):
                    with self.subTest(early=base.get("early_stack", False), private=bool(private), backups=backups):
                        rendered = template(policies, base | private | backups, "https://example.test/bundle", "a" * 64, 1)
                        resources = rendered["Resources"]
                        graph = {}
                        for name, resource in resources.items():
                            explicit = resource.get("DependsOn", [])
                            if isinstance(explicit, str):
                                explicit = [explicit]
                            self.assertLessEqual(set(explicit), resources.keys())
                            graph[name] = set(explicit) | (set(resource_references(resource["Properties"])) & resources.keys())

                        def prerequisites(name, path=()):
                            self.assertNotIn(name, path, " -> ".join((*path, name)))
                            return graph[name].union(*(prerequisites(parent, (*path, name)) for parent in graph[name]))

                        for name in graph:
                            prerequisites(name)
                        # The retained backup bucket policy has no live deletion to block.
                        self.assertEqual(prerequisites("RuntimeBoundary"),
                                         resources.keys() - {"RuntimeBoundary", "SandboxBackupBucketPolicy"})
                        self.assertNotIn("ControllerProfile", prerequisites("Controller"))
                        script, substitutions = resources["ControllerLaunch"]["Properties"]["LaunchTemplateData"][
                            "UserData"]["Fn::Base64"]["Fn::Sub"]
                        self.assertIn('"runtime_boundary": "${RuntimeBoundaryArn}"', script)
                        self.assertEqual(substitutions["RuntimeBoundaryArn"], {"Fn::Sub": [
                            "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/${BoundaryName}",
                            {"BoundaryName": resources["RuntimeBoundary"]["Properties"]["ManagedPolicyName"]},
                        ]})

    @staticmethod
    def receipt_archive(files):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as archive:
            for name, body in sorted(files.items()):
                entry = tarfile.TarInfo(name)
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
        return data.getvalue()

    def fixture_bundle(self, manager=b"def manager(): return True\n", extra=None, private=False):
        module = {"deploy/terraform/aws/endpoint.tf": b"private" if private else b"public",
                  "deploy/terraform/aws/compute.tf": b"engine"}
        release = {"aws_transport": {"host": ["ssm:GetParameter" if private else "route53:GetHostedZone"]},
                   "some_pin": "same"}
        files = {"fleet_gate.py": manager, "fleet_host.py": b"host",
                 "runtime-module.tar": self.receipt_archive(module)}
        if private:
            files["gateway-ca.pem"] = b"private test CA"
            files["runtime-certificate.pem"] = b"private endpoint certificate"
            release["test_private_endpoint"] = {"hostname": "runtime.ppr-accept-abcdef01.test"}
        files["release.json"] = json.dumps(release).encode()
        return self.receipt_archive(files | (extra or {}))

    def passing_receipt(self, region, endpoint, payload):
        return {
            'region': region, 'runtime_ami': self.pins['runtime_amis'][region],
            'controller_ami': self.pins['early_stack_regions'][region]['controller_ami'],
            'runtime_commit': 'b' * 40, 'module_commit': 'a' * 40, 'template_mode': 'plan',
            'test_endpoint': endpoint, 'pilot_version': 'v0.1.0-test', 'pilot_sha256': 'c' * 64,
            'instance_type': 'c8i.2xlarge', 'manager_enrolled': True, 'passkey_approved': True,
            'sandbox_verified': True, 'cleanup_verified': True, **bundle_receipt(payload),
            **({'managed_dns_verified': True, 'public_tls_verified': True, 'parent_ns_cleanup_verified': True}
               if endpoint == 'public-managed' else {}),
        }

    @staticmethod
    def production_receipt(payload):
        return bundle_receipt(payload, {"host": ["ssm:GetParameter"]})

    def test_regional_metadata_alone_cannot_publish(self):
        with self.assertRaisesRegex(ValueError, "passing private AWS setup"):
            require_regional_setup_receipts(self.pins, bundle_receipt(self.fixture_bundle()))

    def test_ohio_qualification_keeps_the_other_regions_pinned(self):
        prod = self.fixture_bundle()
        private = self.fixture_bundle(private=True)
        self.pins['regional_setup_acceptance'] = [self.passing_receipt(REGION, 'private', private)]
        with self.assertRaisesRegex(ValueError, 'public-managed AWS setup'):
            require_regional_setup_receipts(self.pins, self.production_receipt(prod))
        public = self.passing_receipt(REGION, 'public-managed', prod)
        self.pins['regional_setup_acceptance'].append({**public, 'parent_ns_cleanup_verified': False})
        with self.assertRaisesRegex(ValueError, 'public-managed AWS setup'):
            require_regional_setup_receipts(self.pins, self.production_receipt(prod))
        self.pins['regional_setup_acceptance'][-1] = public
        checked = require_regional_setup_receipts(self.pins, self.production_receipt(prod))
        self.assertEqual(checked[0]['allowed_bundle_differences'], [
            'gateway-ca.pem', 'release.json (private endpoint and its exact transport actions)', 'runtime-certificate.pem',
            'runtime-module.tar:deploy/terraform/aws/endpoint.tf',
        ])
        self.assertEqual(checked[1]['allowed_bundle_differences'], [])
        rendered = template(policy_fixture, self.pins, "https://example.test/bundle", "a" * 64, 1)
        self.assertEqual(rendered["Parameters"]["ExpectedRegion"]["AllowedValues"], [REGION])
        self.assertEqual(set(rendered["Mappings"]["RegionalInstanceTypes"]), set(REGIONS))
        self.assertEqual(rendered["Rules"]["EnabledSetupRegion"]["Assertions"][0]["Assert"],
                         {"Fn::Contains": [[REGION], {"Ref": "AWS::Region"}]})
        self.pins['enabled_setup_regions'].append('us-west-2')
        with self.assertRaisesRegex(ValueError, 'us-west-2 requires a passing private'):
            require_regional_setup_receipts(self.pins, self.production_receipt(prod))
        self.pins['regional_setup_acceptance'].append(self.passing_receipt('us-west-2', 'private', private))
        self.assertEqual(len(require_regional_setup_receipts(self.pins, self.production_receipt(prod))), 3)

    def test_empty_unknown_and_duplicate_enabled_regions_fail(self):
        for invalid in ([], ['us-west-1'], [REGION, REGION], 'us-east-2', [None]):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'enabled_setup_regions'):
                enabled_setup_regions({**self.pins, 'enabled_setup_regions': invalid})

    def test_receipts_and_enabled_regions_do_not_change_bundle_bytes(self):
        with tempfile.TemporaryDirectory() as work, patch('render_provisioner.vendor_python', return_value={}):
            directory = Path(work)
            plugin = directory/'plugin'
            plugin.write_bytes(b"plugin")
            runtime = self.receipt_archive({"deploy/terraform/aws/endpoint.tf": b"runtime"})
            baseline = bundle(directory/'before.tar.gz', runtime, self.pins, b"pilot", plugin)
            added = {**self.pins, 'enabled_setup_regions': [REGION, 'us-west-2'],
                     'regional_setup_acceptance': [{'receipt': 'fixture'}]}
            self.assertEqual(bundle(directory/'after.tar.gz', runtime, added, b"pilot", plugin), baseline)

    def test_publication_refuses_unapproved_file_differences(self):
        prod = self.fixture_bundle()
        missing = archive_files(self.fixture_bundle(private=True))
        missing.pop('fleet_host.py')
        forged_release = archive_files(self.fixture_bundle(private=True))
        pins = json.loads(forged_release['release.json'])
        pins['aws_transport']['host'].append('ec2:RunInstances')
        forged_release['release.json'] = json.dumps(pins).encode()
        cases = {
            'missing file': (self.receipt_archive(missing), 'fleet_host.py'),
            'unexpected transport': (self.receipt_archive(forged_release), 'release.json'),
            'old manager': (self.fixture_bundle(manager=b"def old_manager(): return False\n", private=True), 'fleet_gate.py'),
            'changed byte': (self.fixture_bundle(manager=b"def manager(): return true\n", private=True), 'fleet_gate.py'),
            'extra file': (self.fixture_bundle(extra={'unexpected.py': b'old'}, private=True), 'unexpected.py'),
        }
        for label, (test_payload, rejected) in cases.items():
            with self.subTest(label=label):
                self.pins['regional_setup_acceptance'] = [
                    self.passing_receipt(REGION, 'private', test_payload),
                    self.passing_receipt(REGION, 'public-managed', prod),
                ]
                with self.assertRaisesRegex(ValueError, rejected):
                    require_regional_setup_receipts(self.pins, self.production_receipt(prod))


if __name__ == "__main__":
    unittest.main()
