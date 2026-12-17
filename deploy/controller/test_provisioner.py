"""Offline checks for the rendered v2 controller and its diagnostics."""
from hashlib import sha256
import io
import json
from pathlib import Path
from random import Random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from fleet_diagnostics import candidate_for, checks, state_backend, supported
from delete_provisioner import cleanup
from managed_dns import assert_parent_delegation_removed, check_delegation, zone_report
from provisioner_artifact import PILOT_VERSION, pin_from, verify
import provisioner_bootstrap
from render_provisioner import ACCOUNT, AMI, BUCKET, NAME, REGION, REVISION, template


PINS = {"runtime_amis": {"us-east-1": "ami-123456789abcdef01", "us-east-2": "ami-123456789abcdef02"},
        "deployment": {"instance_type": "c8i.4xlarge", "purchase": "on-demand"}}


def policy_fixture(deployment):
    assert deployment["state"]["use_lockfile"] and "dynamodb_table" not in deployment["state"]
    assert deployment["endpoint"]["certificate_mode"] == "acm-dns"
    policies = {key: {"Version": "2012-10-17", "Statement": []}
                for key in ("provisioner", "public_endpoint", "runtime_boundary", "backend")}
    policies["provisioner"]["Statement"] = [{
        "Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": [f"arn:aws:ec2:{REGION}::image/{AMI}"],
    }, {"Effect": "Allow", "Action": ["ec2:TerminateInstances", "ec2:ModifyInstanceAttribute"],
        "Resource": f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/*",
        "Condition": {"StringEquals": {"aws:ResourceTag/PaperplanesDeployment": NAME}}}]
    state = f"arn:aws:s3:::{BUCKET}/{deployment['state']['key']}"
    policies["backend"]["Statement"] = [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": state},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": state + ".tflock"},
    ]
    return policies


class CleanupAws:
    account = "123456789012"
    region = "us-east-2"
    attempt = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa"
    arn = f"arn:aws:cloudformation:{region}:{account}:stack/ppr-onboard-{attempt}/{attempt}"
    name = "ppr-" + attempt.replace("-", "")[:16]
    bucket = "fixture-state"
    controller, host = "i-0123456789abcdef0", "i-0123456789abcdef1"
    vpc = "vpc-0123456789abcdef2"
    cert = f"arn:aws:acm:{region}:{account}:certificate/01234567-89ab-4cde-8fab-0123456789ab"
    state_key = f"installations/{name}/terraform.tfstate"
    launch_key = f"installations/{name}/controller-launch.json"
    cert_key = f"installations/{name}/controller-certificate.json"

    def __init__(self, mode="byo"):
        self.hostname = f"p-{'d' * 32}.run.paperplanes.sh" if mode == "managed" else "runtime.example"
        self.outputs = {"ControllerBootstrapRevision": "pilot-controller-v2", "StateBucket": self.bucket,
                        "Installation": self.name, "ControllerInstanceId": self.controller}
        self.parameters = {"RuntimeEndpointMode": mode, "RuntimeHostname": self.hostname, "SetupAttemptId": self.attempt}
        self.resources = {"Controller": ("AWS::EC2::Instance", self.controller),
                          "StateBucket": ("AWS::S3::Bucket", self.bucket),
                          "ControllerAuditLog": ("AWS::Logs::LogGroup", "/paperplanes/fixture/audit")}
        if mode == "managed":
            self.outputs["ManagedRuntimeZoneId"] = "ZFIXTURE"
            self.resources["ManagedRuntimeZone"] = ("AWS::Route53::HostedZone", "ZFIXTURE")
        elif mode == "byo":
            self.parameters["PublicZoneId"] = "ZFIXTURE"
        self.status = "CREATE_COMPLETE"
        self.snapshots = {self.state_key: {"1": ""}, self.launch_key: {"1": {"active": None}},
                          self.cert_key: {"1": {"arn": None}}}
        self.marker = False
        self.bucket_exists = True
        self.live = set()
        self.named = set()
        self.tagged = set()
        self.records = []
        self.events = []
        self.checked = set()
        self.outage = None
        self.clearance = True
        self.after = {}

    def record_runtime(self):
        self.snapshots[self.state_key] = {
            "1": {"version": 4, "resources": [
                {"mode": "managed", "type": "aws_vpc", "instances": [{"attributes": {"id": self.vpc}}]},
                {"mode": "data", "type": "aws_vpc", "instances": [{"attributes": {"id": "vpc-shared"}}]},
            ]},
            "2": {"version": 4, "resources": []},
        }
        self.snapshots[self.launch_key]["2"] = {"active": {"instance_id": self.host}}
        self.snapshots[self.cert_key].update({"2": {"arn": self.cert}, "3": {"arn": None}})

    @staticmethod
    def missing(code, operation):
        return subprocess.CalledProcessError(254, ["aws"], stderr=f"({code}) when calling the {operation} operation: fixture")

    def console_clearance(self, _origin, _key, attempt, name):
        self.events.append(("console", "teardown", attempt, name))
        if not self.clearance:
            raise ValueError("Console withheld DNS clearance")
        return self.hostname, 10

    def authoritative(self, hostname, _dig, deadline):
        self.events.append(("dns", "clearance", hostname, deadline))

    def __call__(self, _profile, _region, service, action, *args):
        self.events.append((service, action, *args))
        if action == "describe-stacks":
            return {"Stacks": [{"StackId": self.arn, "StackStatus": self.status, "EnableTerminationProtection": True,
                                "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in self.outputs.items()],
                                "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in self.parameters.items()]}]}
        if action == "list-stack-resources":
            return {"StackResourceSummaries": [
                {"LogicalResourceId": key, "ResourceType": kind, "PhysicalResourceId": physical,
                 "ResourceStatus": "DELETE_SKIPPED" if key == "ControllerAuditLog" and self.status == "DELETE_COMPLETE" else self.status}
                for key, (kind, physical) in self.resources.items()]}
        if action == "list-object-versions":
            if not self.bucket_exists:
                raise self.missing("NoSuchBucket", "ListObjectVersions")
            return {"Versions": [
                {"Key": key, "VersionId": version, "IsLatest": version == max(rows) and not (self.marker and key == self.state_key)}
                for key, rows in self.snapshots.items() for version in rows],
                "DeleteMarkers": [{"Key": self.state_key, "VersionId": "marker", "IsLatest": True}] if self.marker else []}
        if action == "get-object":
            key, version = args[args.index("--key") + 1], args[args.index("--version-id") + 1]
            value = self.snapshots[key][version]
            Path(args[-1]).write_text(json.dumps(value) if isinstance(value, dict) else value)
            return {}
        if action == "delete-object":
            self.marker = "--version-id" not in args
            if self.marker:
                return {"DeleteMarker": True, "VersionId": "marker"}
            return {}
        if action == "delete-objects":
            if action in self.after:
                self.after[action]()
            for item in json.loads(args[-1])["Objects"]:
                self.snapshots[item["Key"]].pop(item["VersionId"])
            return {}
        if action == "describe-instances":
            if args[0] == "--instance-ids":
                instance_ids = [args[1]]
                self.checked.add(args[1])
            else:
                instance_ids = [self.host] if self.host in self.named else []
            return {"Reservations": [{"Instances": [
                {"InstanceId": instance, "State": {"Name": "running" if instance in self.live
                    or instance == self.controller and self.status != "DELETE_COMPLETE" else "terminated"}}
                for instance in instance_ids]}]}
        if action in {"describe-vpcs", "describe-subnets", "describe-security-groups"}:
            collection, id_key = {"describe-vpcs": ("Vpcs", "VpcId"), "describe-subnets": ("Subnets", "SubnetId"),
                                  "describe-security-groups": ("SecurityGroups", "GroupId")}[action]
            if action == "describe-vpcs" and args[1] == f"Name=vpc-id,Values={self.vpc}":
                self.checked.add(self.vpc)
                return {collection: [{id_key: self.vpc}] if self.vpc in self.live else []}
            return {collection: []}
        if action == "describe-certificate":
            self.checked.add(args[1])
            if args[1] not in self.live:
                raise self.missing("ResourceNotFoundException", "DescribeCertificate")
            return {"Certificate": {"CertificateArn": args[1]}}
        if action == "list-certificates":
            return {"CertificateSummaryList": [{"CertificateArn": self.cert, "DomainName": self.hostname}]
                    if self.cert in self.live else []}
        if action in {"get-role", "get-instance-profile"}:
            operation, field, kind = ("GetRole", "Role", "role") if action == "get-role" else (
                "GetInstanceProfile", "InstanceProfile", "instance-profile")
            if kind in self.live:
                return {field: {"Arn": f"arn:aws:iam::{self.account}:{kind}/{args[1]}"}}
            raise self.missing("AccessDenied" if self.outage == kind else "NoSuchEntity", operation)
        if action == "list-resource-record-sets":
            if self.outage in {"route53", "zone-missing"}:
                raise self.missing("AccessDenied" if self.outage == "route53" else "NoSuchHostedZone", "ListResourceRecordSets")
            return {"ResourceRecordSets": self.records}
        if action == "get-hosted-zone":
            raise self.missing("NoSuchHostedZone", "GetHostedZone")
        if action == "delete-stack":
            self.status = "DELETE_COMPLETE"
        if action in self.after:
            self.after[action]()
        return {"get-caller-identity": {"Account": self.account}, "get-resources": {
                    "ResourceTagMappingList": [{"ResourceARN": arn} for arn in sorted(self.tagged)]},
                "stop-instances": {}, "wait": {}, "update-termination-protection": {}, "delete-stack": {}}[action]

    def actions(self):
        return [event[1] for event in self.events]


class ProvisionerTests(unittest.TestCase):
    def test_state_readiness_checks_the_fixed_backend_through_the_broker(self):
        host = Mock()
        host.gate = {"aws_transport": True}
        host.config = {"profile": "host"}
        host.deployment = {"account_id": "123456789012", "state": {"bucket": "fixed-state", "key": "fleet/terraform.tfstate",
                                                               "use_lockfile": True}}
        sec_fields = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        public = "<PublicAccessBlockConfiguration>" + "".join(f"<{key}>true</{key}>" for key in sec_fields) + "</PublicAccessBlockConfiguration>"
        policy = {"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                  "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                  "Resource": ["arn:aws:s3:::fixed-state", "arn:aws:s3:::fixed-state/*"]}]}
        broker = host.audit_guard.transport.return_value
        broker.dispatch.side_effect = [(200, {}, body) for body in (
            b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>',
            b"<ServerSideEncryptionConfiguration><Rule/></ServerSideEncryptionConfiguration>",
            public.encode(), json.dumps(policy).encode(), b"",
        )]
        self.assertIn("Versioned encrypted state", state_backend(host))
        host.aws.assert_not_called()
        self.assertEqual([call.args[:3] for call in broker.dispatch.call_args_list], [
            ("s3", "GET", "/fixed-state?versioning"), ("s3", "GET", "/fixed-state?encryption"),
            ("s3", "GET", "/fixed-state?publicAccessBlock"), ("s3", "GET", "/fixed-state?policy"),
            ("s3", "HEAD", "/fixed-state/fleet/terraform.tfstate"),
        ])
        broker.dispatch.side_effect = [(403, {}, b"")]
        with self.assertRaisesRegex(ValueError, "state backend"):
            state_backend(host)

    def test_installed_controller_imports_run_without_the_unpacked_bundle(self):
        bundle = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            library = root / "lib"
            units = root / "units"
            units.mkdir()

            def copy(path, data, _mode):
                path.write_bytes(data)

            with patch.multiple(provisioner_bootstrap, LIB=library, UNITS=units, atomic_write=copy), \
                    patch.object(provisioner_bootstrap.os, "chown"):
                provisioner_bootstrap.install_controller_files(bundle)

            subprocess.run([sys.executable, "-I", "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                            "import fleet_diagnostics, aws_transport, ssm_transport", str(library)],
                           cwd=root, check=True, timeout=10)

    def test_rendered_stack_uses_a_pinned_bundle_and_scoped_customer_roles(self):
        document = template(policy_fixture, PINS, "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)
        result = document["Resources"]
        self.assertEqual(REVISION, document["Outputs"]["ControllerBootstrapRevision"]["Value"])
        self.assertEqual(result["StateBucket"]["Properties"]["VersioningConfiguration"], {"Status": "Enabled"})
        self.assertTrue(all(result["StateBucket"]["Properties"]["PublicAccessBlockConfiguration"].values()))
        transport, = result["StateBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        self.assertEqual(transport["Effect"], "Deny")
        self.assertEqual(transport["Condition"], {"Bool": {"aws:SecureTransport": "false"}})
        assume, audit, *records = result["ControllerAssume"]["Properties"]["PolicyDocument"]["Statement"]
        self.assertEqual(assume["Action"], "sts:AssumeRole")
        self.assertEqual(set(arn["Fn::GetAtt"][0] for arn in assume["Resource"]),
                         {"ApplyRole", "PlanRole", "BootstrapRole", "TeardownRole", "HostRole"})
        self.assertEqual([row["Action"] for row in records], ["s3:GetObject", "s3:PutObject", "s3:PutObject"])
        self.assertEqual(audit["Action"], "logs:PutLogEvents")
        self.assertTrue(audit["Resource"]["Fn::Sub"].endswith(":log-stream:controller"))
        self.assertEqual(result["ControllerAuditLog"]["Properties"]["RetentionInDays"], {"Ref": "AuditRetentionDays"})
        for logical in ("ControllerAuditLog", "ControllerAuditStream"):
            self.assertEqual(result[logical]["DeletionPolicy"], "Retain")
            self.assertEqual(result[logical]["UpdateReplacePolicy"], "Retain")
        def statements(role):
            return [item for logical, policy in result.items() if logical.startswith(role + "Policy")
                    for item in policy["Properties"]["PolicyDocument"]["Statement"]]
        def permits(role, action):
            return [item for item in statements(role) if action in item["Action"]]
        lock_write, = permits("Plan", "s3:PutObject")
        self.assertIn("terraform.tfstate.tflock", json.dumps(lock_write["Resource"]))
        seed, = permits("Bootstrap", "s3:PutObject")
        self.assertEqual(seed["Condition"], {"StringEquals": {"s3:if-none-match": "*"}})
        self.assertIn("terraform.tfstate", json.dumps(seed["Resource"]))
        self.assertNotIn(".tflock", json.dumps(seed["Resource"]))
        self.assertEqual(permits("Teardown", "ec2:RunInstances"), [])
        self.assertEqual(permits("Teardown", "ec2:ModifyInstanceAttribute"), [])
        self.assertEqual(permits("Apply", "ec2:ModifyInstanceAttribute"), [])
        self.assertEqual(permits("Apply", "ec2:TerminateInstances"), [])
        terminate, = permits("Teardown", "ec2:TerminateInstances")
        self.assertIn("aws:ResourceTag/PaperplanesDeployment", terminate["Condition"]["StringEquals"])
        self.assertNotIn("AWS-RunShellScript", json.dumps(statements("Host")))
        ssm_document = result["RuntimeHostDocument"]["Properties"]["Content"]
        self.assertEqual(ssm_document["parameters"]["Operation"]["allowedValues"], ["Bootstrap", "HostKey"])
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
        self.assertEqual(result["StatusRole"]["Type"], "AWS::IAM::Role")
        status_policy = result["StatusRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertIn({"Effect": "Allow", "Action": "route53:GetHostedZone",
                       "Resource": {"Fn::Sub": "arn:${AWS::Partition}:route53:::hostedzone/*"}}, status_policy)
        self.assertNotIn("pip install", script)

    def test_private_acceptance_template_has_no_dns_or_acm_permissions(self):
        private = {"hostname": "runtime.ppr-accept-12345678.test",
                   "key_parameter": "/paperplanes/acceptance/ppr-accept-12345678/tls-key",
                   "tag": "ppr-accept-12345678"}

        def private_policies(deployment):
            self.assertEqual(deployment["endpoint"]["certificate_mode"], "customer-tls")
            policies = {key: {"Version": "2012-10-17", "Statement": []}
                        for key in ("provisioner", "public_endpoint", "runtime_boundary", "backend")}
            policies["provisioner"]["Statement"].extend([
                {"Effect": "Allow", "Action": "route53:CreateHostedZone", "Resource": "*"},
                {"Effect": "Allow", "Action": "ec2:Describe*", "Resource": "*"},
            ])
            return policies

        document = template(private_policies, PINS | {"test_private_endpoint": private},
                            "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)
        rendered = json.dumps(document)
        self.assertNotIn("route53:", rendered)
        self.assertNotIn("acm:", rendered)
        self.assertNotIn("AWS::Route53::HostedZone", rendered)
        self.assertIn(private["key_parameter"], rendered)
        self.assertEqual(document["Parameters"]["RuntimeHostname"]["AllowedValues"], [private["hostname"]])
        self.assertEqual(document["Parameters"]["RuntimeInstanceType"]["AllowedValues"], ["c8i.2xlarge"])
        host_statements = [statement for name, resource in document["Resources"].items() if name.startswith("HostPolicy")
                           for statement in resource["Properties"]["PolicyDocument"]["Statement"]]
        ec2_reads, = [statement for statement in host_statements if "ec2:DescribeInstanceTypes" in statement["Action"]]
        self.assertIn("ec2:DescribeInstanceTypeOfferings", ec2_reads["Action"])
        self.assertIn("ec2:DescribeInstances", ec2_reads["Action"])
        self.assertEqual(ec2_reads["Condition"]["StringEquals"]["aws:RequestedRegion"], {"Fn::Sub": "${AWS::Region}"})
        close_session, = [statement for statement in host_statements if "ssm:TerminateSession" in statement["Action"]]
        self.assertEqual(close_session["Action"], ["ssm:TerminateSession", "ssmmessages:OpenDataChannel"])
        self.assertEqual(close_session["Resource"], {"Fn::Sub": "arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:session/*"})
        self.assertEqual(close_session["Condition"], {
            "StringEquals": {"ssm:resourceTag/aws:ssmmessages:session-id": "${aws:userid}"},
        })
        for role in ("Plan", "Apply"):
            statements = [statement for name, resource in document["Resources"].items() if name.startswith(role + "Policy")
                          for statement in resource["Properties"]["PolicyDocument"]["Statement"]]
            actions = {action for row in statements for action in (row["Action"] if isinstance(row["Action"], list) else [row["Action"]])}
            self.assertTrue({"ec2:DescribeAddressesAttribute", "ec2:DescribeNetworkAcls"}.issubset(actions))
            self.assertNotIn("ec2:Describe*", actions)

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

    def run_cleanup(self, fixture, output, *, abandoned=True, authorization=None):
        if authorization is None:
            authorization = {"abandoned": True, "abandonment_approved": True, "stack_arn": fixture.arn}
        with (
            patch("builtins.input", return_value=fixture.arn),
            patch("delete_provisioner.aws", side_effect=fixture),
            patch("delete_provisioner.console_teardown_status", return_value=authorization),
            patch("delete_provisioner.console_teardown", side_effect=fixture.console_clearance),
            patch("delete_provisioner.assert_parent_delegation_removed", side_effect=fixture.authoritative),
        ):
            cleanup("fixture", fixture.arn, output, "https://console.example", "fixture", abandoned_fleet=abandoned)

    def test_stack_delete_rechecks_console_and_authoritative_dns_after_backend_cleanup(self):
        fixture = CleanupAws("managed")
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            fixture.snapshots[fixture.state_key]["2"] = {"version": 4, "resources": [
                {"mode": "managed", "type": "aws_vpc", "instances": [{"attributes": {"id": fixture.vpc}}]},
            ]}
            with self.assertRaisesRegex(ValueError, "Terraform still records"):
                self.run_cleanup(fixture, output, abandoned=False)
            self.assertNotIn("stop-instances", fixture.actions())
            fixture.snapshots[fixture.state_key].pop("2")
            fixture.tagged.add("arn:aws:ec2:us-east-2:123456789012:vpc/vpc-live")
            with self.assertRaisesRegex(ValueError, "still carries the installation tag"):
                self.run_cleanup(fixture, output)
            fixture.tagged.clear()
            fixture.events.clear()
            self.run_cleanup(fixture, output, abandoned=False)
            self.assertEqual(json.loads(output.read_text())["retained_audit_resources"], ["/paperplanes/fixture/audit"])
        actions = fixture.actions()
        self.assertIn("clearance", actions[:actions.index("stop-instances")])
        self.assertIn("clearance", actions[actions.index("delete-objects"):actions.index("delete-stack")])
        self.assertIn("clearance", actions[actions.index("delete-stack") + 1:])
        self.assertEqual(actions.count("get-resources"), 3)

    def test_abandoned_byo_checks_console_and_reports_exact_iam_and_route53_resources(self):
        fixture = CleanupAws()
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            approval = {"abandoned": True, "abandonment_approved": True, "stack_arn": fixture.arn}
            for field, wrong in [("abandoned", False), ("abandonment_approved", False), ("stack_arn", "wrong")]:
                with self.assertRaisesRegex(ValueError, "Approve fleet abandonment"):
                    self.run_cleanup(fixture, output, authorization=approval | {field: wrong})
            fixture.live.update({"role", "instance-profile"})
            fixture.records = [{"Name": fixture.hostname + ".", "Type": "A"},
                               {"Name": f'_{"b" * 32}.{fixture.hostname}.', "Type": "CNAME"}]
            with self.assertRaises(ValueError) as failed:
                self.run_cleanup(fixture, output)
            for resource in ("iam::123456789012:role/", "iam::123456789012:instance-profile/",
                             f"Route 53 ZFIXTURE A {fixture.hostname}", "Route 53 ZFIXTURE CNAME"):
                self.assertIn(resource, str(failed.exception))
            fixture.live.clear()
            fixture.records = [{"Name": "unrelated.example.", "Type": "A"}]
            for fixture.outage in ("role", "route53"):
                with self.assertRaises(subprocess.CalledProcessError):
                    self.run_cleanup(fixture, output)
            self.assertNotIn("stop-instances", fixture.actions())
            fixture.outage = None
            fixture.after["stop-instances"] = lambda: fixture.records.append({"Name": fixture.hostname + ".", "Type": "A"})
            with self.assertRaisesRegex(ValueError, f"Route 53 ZFIXTURE A {fixture.hostname}"):
                self.run_cleanup(fixture, output)
            del fixture.after["stop-instances"]
            fixture.records.pop()
            fixture.after["delete-stack"] = lambda: fixture.live.add("instance-profile")
            with self.assertRaisesRegex(ValueError, "iam::123456789012:instance-profile/"):
                self.run_cleanup(fixture, output)
            self.assertFalse(output.exists())

    def test_abandoned_cleanup_checks_recorded_ids_before_and_after_purging_s3(self):
        fixture = CleanupAws()
        fixture.record_runtime()
        fixture.live = {fixture.host, fixture.cert, fixture.vpc}
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            journal = output.with_suffix(".json.pending")
            with self.assertRaises(ValueError) as refused:
                self.run_cleanup(fixture, output)
            for resource in fixture.live:
                self.assertIn(resource, str(refused.exception))
            self.assertEqual(fixture.checked, fixture.live)
            self.assertNotIn("stop-instances", fixture.actions())
            self.assertFalse(journal.exists())
            fixture.live.clear()

            def assert_checkpoint():
                self.assertTrue(fixture.marker)
                self.assertEqual({row[1] for row in json.loads(journal.read_text())["runtime_identities"]},
                                 {fixture.host, fixture.cert, fixture.vpc})

            fixture.after["delete-objects"] = assert_checkpoint
            fixture.after["delete-stack"] = lambda: fixture.live.add(fixture.host)
            with self.assertRaisesRegex(ValueError, fixture.host):
                self.run_cleanup(fixture, output)
            self.assertFalse(output.exists())
            fixture.live.clear()
            with self.assertRaisesRegex(ValueError, "Cannot certify zero"):
                self.run_cleanup(fixture, output)
            self.assertFalse(output.exists())

    def test_abandoned_cleanup_resume_needs_complete_live_history(self):
        rng = Random(527)
        scenarios = [(point, evidence, visibility, has_bucket)
                     for point in ("before-marker", "partly-purged", "purged")
                     for evidence in ("missing", "empty")
                     for visibility in ("named", "untagged")
                     for has_bucket in (True, False) if has_bucket or point == "purged"]
        rng.shuffle(scenarios)
        for point, evidence, visibility, has_bucket in scenarios:
            with (self.subTest(point=point, evidence=evidence, visibility=visibility, has_bucket=has_bucket),
                  tempfile.TemporaryDirectory() as scratch):
                fixture = CleanupAws()
                fixture.record_runtime()
                output = Path(scratch) / "audit.json"
                journal = output.with_suffix(".json.pending")
                if point == "before-marker":
                    # Interrupt after the checkpoint, before even the first deletion.
                    with patch("delete_provisioner.empty_backend", side_effect=OSError("interrupted")):
                        with self.assertRaisesRegex(OSError, "interrupted"):
                            self.run_cleanup(fixture, output)
                elif point == "partly-purged":
                    def partial_purge():
                        fixture.snapshots[fixture.launch_key].pop("2")
                        raise OSError("interrupted")

                    fixture.after["delete-objects"] = partial_purge
                    with self.assertRaisesRegex(OSError, "interrupted"):
                        self.run_cleanup(fixture, output)
                    del fixture.after["delete-objects"]
                else:
                    fixture.after["delete-stack"] = lambda: fixture.live.add(fixture.host)
                    with self.assertRaisesRegex(ValueError, fixture.host):
                        self.run_cleanup(fixture, output)
                saved = json.loads(journal.read_text())
                if evidence == "missing":
                    saved.pop("runtime_identities")
                    if point != "before-marker":
                        saved.pop("backend_fingerprint")
                else:
                    saved["runtime_identities"] = []
                journal.write_text(json.dumps(saved))
                fixture.bucket_exists = has_bucket
                fixture.live.add(fixture.host)
                if visibility == "named":
                    fixture.named.add(fixture.host)
                fixture.events.clear()
                with self.assertRaises(ValueError) as failed:
                    self.run_cleanup(fixture, output)
                self.assertNotIn("delete-stack", fixture.actions())
                self.assertFalse(output.exists())
                if point == "before-marker":
                    self.assertIn(fixture.host, str(failed.exception))
                    fixture.live.clear()
                    self.run_cleanup(fixture, output)
                    audit = json.loads(output.read_text())
                    self.assertEqual(audit["remaining_resources"], 0)
                    self.assertIn(["aws_instance", fixture.host], audit["verified_runtime_identities"])
                else:
                    self.assertIn("Cannot certify zero", str(failed.exception))
                    self.assertTrue(any(event[:3] == ("ec2", "describe-instances", "--filters") for event in fixture.events))
                    self.assertIn("list-certificates", fixture.actions())
                    self.assertIn("get-resources", fixture.actions())
                    self.assertIn("list-stack-resources", fixture.actions())
                    self.assertEqual(fixture.host in str(failed.exception), visibility == "named")
                    if point == "partly-purged":
                        with self.assertRaisesRegex(ValueError, "current Terraform state"):
                            self.run_cleanup(fixture, output.with_name("different-output.json"))

    def test_resumed_managed_cleanup_derives_dns_even_if_the_journal_has_none(self):
        fixture = CleanupAws("managed")
        fixture.status = "DELETE_FAILED"
        fixture.bucket_exists = False
        fixture.clearance = False
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            journal = output.with_suffix(".json.pending")
            journal.write_text(json.dumps({"stack_arn": fixture.arn, "region": fixture.region,
                                           "account_id": fixture.account, "abandoned_fleet": True, "dns": None}))
            with self.assertRaisesRegex(ValueError, "Console withheld DNS clearance"):
                self.run_cleanup(fixture, output)
            self.assertNotIn("list-object-versions", fixture.actions())
            self.assertNotIn("delete-stack", fixture.actions())
            self.assertIn(("console", "teardown", fixture.attempt, fixture.name), fixture.events)
            fixture.clearance = True
            with self.assertRaisesRegex(ValueError, "Cannot certify zero"):
                self.run_cleanup(fixture, output)
            self.assertIn(("dns", "clearance", fixture.hostname, 10), fixture.events)
            self.assertNotIn("delete-stack", fixture.actions())
            self.assertFalse(output.exists())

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
            assert_parent_delegation_removed(hostname, resolver, 0)

        def cleared(*cmd, **kwargs):
            if apex(cmd):
                return header + "paperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            if any(arg.startswith("@") for arg in cmd):
                return header
            return header
        assert_parent_delegation_removed(hostname, cleared, 0)

        def redelegated(*cmd, **kwargs):
            if any(arg.startswith("@") for arg in cmd):
                return header + f"{hostname}. 60 IN NS replacement.example.net.\n"
            return cleared(*cmd, **kwargs)

        with self.assertRaisesRegex(ValueError, "Parent delegation still"):
            assert_parent_delegation_removed(hostname, redelegated, 0)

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

