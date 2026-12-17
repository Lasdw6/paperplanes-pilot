"""Offline checks for the rendered v2 controller and its diagnostics."""
from hashlib import sha256
import io
import json
from pathlib import Path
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

    def test_stack_delete_rechecks_console_and_authoritative_dns_after_backend_cleanup(self):
        account = "123456789012"
        attempt = "a" * 8 + "-aaaa-4aaa-aaaa-" + "a" * 12
        arn = f"arn:aws:cloudformation:us-east-2:{account}:stack/ppr-onboard-{attempt}/{attempt}"
        hostname = f"p-{'d' * 32}.run.paperplanes.sh"
        name = "ppr-" + "a" * 16
        outputs = {"ControllerBootstrapRevision": "pilot-controller-v2", "StateBucket": "fixture-bucket",
                   "Installation": name, "ControllerInstanceId": "i-0123456789abcdef0", "ManagedRuntimeZoneId": "ZFIXTURE"}
        params = {"RuntimeEndpointMode": "managed", "SetupAttemptId": attempt, "RuntimeHostname": hostname}
        stack = {"StackId": arn, "StackStatus": "CREATE_COMPLETE", "EnableTerminationProtection": True,
                 "Outputs": [{"OutputKey": key, "OutputValue": value} for key, value in outputs.items()],
                 "Parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in params.items()]}
        events = []
        tagged = []
        stale_state = False
        inventories = iter([{"Versions": [{"Key": f"installations/{name}/terraform.tfstate", "VersionId": "1"}]}, {}])
        resources = [
            ("Controller", "AWS::EC2::Instance", outputs["ControllerInstanceId"]),
            ("StateBucket", "AWS::S3::Bucket", outputs["StateBucket"]),
            ("ManagedRuntimeZone", "AWS::Route53::HostedZone", "ZFIXTURE"),
            ("ControllerAuditLog", "AWS::Logs::LogGroup", "/paperplanes/fixture/audit"),
        ]

        def aws(_profile, _region, service, action, *args):
            events.append(action)
            if action in {'get-role', 'get-instance-profile'}:
                operation = 'GetRole' if action == 'get-role' else 'GetInstanceProfile'
                raise subprocess.CalledProcessError(254, ['aws'], stderr=f'(NoSuchEntity) when calling the {operation} operation: gone')
            if action == "list-object-versions":
                return next(inventories)
            if action == "list-stack-resources":
                status = "DELETE_COMPLETE" if "delete-stack" in events else "CREATE_COMPLETE"
                return {"StackResourceSummaries": [
                    {"LogicalResourceId": logical, "ResourceType": kind, "PhysicalResourceId": physical,
                     "ResourceStatus": "DELETE_SKIPPED" if logical == "ControllerAuditLog" and status == "DELETE_COMPLETE" else status}
                    for logical, kind, physical in resources]}
            if action == "get-object":
                Path(args[-1]).write_text('{"resources":[{"type":"aws_vpc","id":"vpc-old"}]}')
                return {}
            return {
                "get-caller-identity": {"Account": account}, "describe-stacks": {"Stacks": [stack]},
                "get-hosted-zone": {"DelegationSet": {"NameServers": ["ns.example"]},
                                    "HostedZone": {"Name": hostname + ".", "Id": "ZFIXTURE", "Config": {"PrivateZone": False}}},
                "describe-instances": {"Reservations": [{"Instances": [{"InstanceId": outputs["ControllerInstanceId"],
                                                                         "State": {"Name": "running"}}]}]},
                "list-objects-v2": {"Contents": [{"Key": f"installations/{name}/terraform.tfstate"}] if stale_state else []},
                "get-resources": {"ResourceTagMappingList": tagged}, "delete-objects": {},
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
            output = Path(scratch) / "audit.json"
            cleanup("fixture", arn, output, "https://console.example", "fixture")
            self.assertEqual(json.loads(output.read_text())["retained_audit_resources"], ["/paperplanes/fixture/audit"])
        self.assertEqual(events, [
            "get-caller-identity", "describe-stacks", "list-stack-resources", "get-hosted-zone", "console", "authoritative",
            "list-objects-v2", "get-resources", "console", "authoritative", "describe-instances",
            "stop-instances", "wait", "list-objects-v2", "get-resources", "list-object-versions",
            "delete-objects", "list-object-versions", "update-termination-protection", "console",
            "authoritative", "delete-stack", "wait", "list-stack-resources", "get-resources",
        ])

        with (tempfile.TemporaryDirectory() as scratch, patch("builtins.input", return_value=arn),
              patch("delete_provisioner.aws", side_effect=aws), patch("delete_provisioner.console_teardown", side_effect=console),
              patch("delete_provisioner.console_teardown_status", return_value={
                  "abandoned": True, "abandonment_approved": True, "stack_arn": arn}),
              patch("delete_provisioner.assert_parent_delegation_removed", side_effect=authoritative)):
            output = Path(scratch) / "abandoned.json"
            stale_state = True
            events.clear()
            with self.assertRaisesRegex(ValueError, 'Terraform still records'):
                cleanup("fixture", arn, output, "https://console.example", "fixture")
            self.assertNotIn('stop-instances', events)
            tagged.append({'ResourceARN': 'arn:aws:ec2:us-east-2:123456789012:vpc/vpc-live'})
            events.clear()
            inventories = iter([{}])
            with self.assertRaisesRegex(ValueError, 'still carry the installation tag'):
                cleanup("fixture", arn, output, "https://console.example", "fixture", abandoned_fleet=True)
            self.assertNotIn('stop-instances', events)
            tagged.clear()
            events.clear()
            inventories = iter([{}, {}, {}])
            cleanup("fixture", arn, output, "https://console.example", "fixture", abandoned_fleet=True)
            self.assertNotIn('get-object', events)
            self.assertEqual(events.count('get-resources'), 3)
            self.assertTrue(json.loads(output.read_text())['abandoned_fleet'])

    def test_abandoned_byo_checks_console_and_reports_exact_iam_and_route53_resources(self):
        account = '123456789012'
        attempt = 'aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa'
        arn = f'arn:aws:cloudformation:us-east-2:{account}:stack/ppr-onboard-{attempt}/{attempt}'
        name = 'ppr-' + attempt.replace('-', '')[:16]
        runtime = name + '-runtime'
        instance = 'i-0123456789abcdef0'
        hostname = 'runtime.example'
        zone = 'ZPRIVATE1'
        bucket = 'fixture-bucket'
        outputs = {'ControllerBootstrapRevision': 'pilot-controller-v2', 'StateBucket': bucket,
                   'Installation': name, 'ControllerInstanceId': instance}
        params = {'RuntimeEndpointMode': 'byo', 'RuntimeHostname': hostname, 'PrivateZoneId': zone}
        stack = {'StackId': arn, 'StackStatus': 'CREATE_COMPLETE',
                 'Outputs': [{'OutputKey': key, 'OutputValue': value} for key, value in outputs.items()],
                 'Parameters': [{'ParameterKey': key, 'ParameterValue': value} for key, value in params.items()]}
        authorization = {'stack_arn': arn, 'abandoned': True, 'abandonment_approved': True}
        changes = []
        live = set()
        outage = None
        late = None

        def aws(_profile, _region, service, action, *args):
            if action in {'get-role', 'get-instance-profile'}:
                field, kind = ('Role', 'role') if action == 'get-role' else ('InstanceProfile', 'instance-profile')
                self.assertEqual(args, ('--' + kind + '-name', runtime))
                if kind in live:
                    return {field: {'Arn': f'arn:aws:iam::{account}:{kind}/{runtime}'}}
                operation = 'GetRole' if kind == 'role' else 'GetInstanceProfile'
                code = 'AccessDenied' if outage == kind else 'NoSuchEntity'
                raise subprocess.CalledProcessError(254, ['aws'], stderr=f'({code}) when calling the {operation} operation: fixture')
            if action == 'list-resource-record-sets':
                self.assertEqual(args, ('--hosted-zone-id', zone))
                if outage in {'route53', 'zone-missing'}:
                    code = 'AccessDenied' if outage == 'route53' else 'NoSuchHostedZone'
                    raise subprocess.CalledProcessError(254, ['aws'],
                        stderr=f'({code}) when calling the ListResourceRecordSets operation: fixture')
                records = [{'Name': 'unrelated.example.', 'Type': 'A'}]
                if 'record' in live:
                    records.append({'Name': hostname + '.', 'Type': 'A'})
                if 'validation' in live:
                    records.append({'Name': f'_{"b" * 32}.{hostname}.', 'Type': 'CNAME'})
                return {'ResourceRecordSets': records}
            if action == 'list-stack-resources':
                phase = 'DELETE_COMPLETE' if 'delete-stack' in changes else 'CREATE_COMPLETE'
                return {'StackResourceSummaries': [{'LogicalResourceId': key, 'ResourceType': kind,
                    'PhysicalResourceId': physical, 'ResourceStatus': phase} for key, kind, physical in (
                        ('Controller', 'AWS::EC2::Instance', instance), ('StateBucket', 'AWS::S3::Bucket', bucket))]}
            if action in {'stop-instances', 'delete-stack'}:
                changes.append(action)
                if late and action == late[0]:
                    live.add(late[1])
            return {'get-caller-identity': {'Account': account}, 'describe-stacks': {'Stacks': [stack]},
                    'get-resources': {'ResourceTagMappingList': []}, 'list-object-versions': {},
                    'describe-instances': {'Reservations': [{'Instances': [{'InstanceId': instance, 'State': {'Name': 'running'}}]}]},
                    'wait': {}, 'stop-instances': {}, 'delete-stack': {}}[action]

        with (tempfile.TemporaryDirectory() as scratch, patch('builtins.input', return_value=arn),
              patch('delete_provisioner.aws', side_effect=aws),
              patch('delete_provisioner.console_teardown_status', side_effect=lambda *_: authorization) as status):
            output = Path(scratch) / 'audit.json'

            def run():
                cleanup('fixture', arn, output, 'https://console.example', 'fixture', abandoned_fleet=True)

            for field, wrong in [('abandoned', False), ('abandonment_approved', False), ('stack_arn', 'wrong')]:
                old = authorization[field]
                authorization[field] = wrong
                with self.assertRaisesRegex(ValueError, 'Approve fleet abandonment'):
                    run()
                authorization[field] = old
            status.assert_called_with('https://console.example', 'fixture', attempt, name)
            for resource, expected in [('role', 'iam::123456789012:role/'),
                                       ('instance-profile', 'iam::123456789012:instance-profile/'),
                                       ('record', f'Route 53 {zone} A {hostname}'), ('validation', f'Route 53 {zone} CNAME')]:
                with self.subTest(resource=resource):
                    live.add(resource)
                    with self.assertRaisesRegex(ValueError, expected):
                        run()
                    live.clear()
            for outage in ('role', 'route53'):
                with self.assertRaises(subprocess.CalledProcessError):
                    run()
            self.assertEqual(changes, [])
            outage = None
            late = ('stop-instances', 'record')
            with self.assertRaisesRegex(ValueError, f'Route 53 {zone} A {hostname}'):
                run()
            self.assertEqual(changes, ['stop-instances'])
            live.clear()
            changes.clear()
            late = ('delete-stack', 'instance-profile')
            with self.assertRaisesRegex(ValueError, 'iam::123456789012:instance-profile/'):
                run()
            self.assertEqual(changes, ['stop-instances', 'delete-stack'])
            self.assertFalse(output.exists())
            with patch.dict(authorization, {'abandoned': False}), self.assertRaisesRegex(ValueError, 'Approve fleet abandonment'):
                run()
            live.clear()
            changes.clear()
            late = None
            outage = 'zone-missing'
            run()
            self.assertEqual(changes, ['stop-instances', 'delete-stack'])
            self.assertTrue(output.exists())

    def test_abandoned_cleanup_checks_the_recorded_ids_and_keeps_them_after_purging_s3(self):
        account = "123456789012"
        region = "us-east-2"
        attempt = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa"
        arn = f"arn:aws:cloudformation:{region}:{account}:stack/ppr-onboard-{attempt}/{attempt}"
        name = "ppr-" + "a" * 16
        bucket = "fixture-state"
        controller, host = "i-0123456789abcdef0", "i-0123456789abcdef1"
        cert = f"arn:aws:acm:{region}:{account}:certificate/01234567-89ab-4cde-8fab-0123456789ab"
        vpc = "vpc-0123456789abcdef2"
        prefix = f"installations/{name}/"
        snapshots = {
            (prefix + "terraform.tfstate", "1"): {"version": 4, "resources": [
                {"mode": "managed", "type": "aws_vpc", "instances": [{"attributes": {"id": vpc}}]},
                {"mode": "data", "type": "aws_vpc", "instances": [{"attributes": {"id": "vpc-shared"}}]},
            ]},
            (prefix + "terraform.tfstate", "2"): {"version": 4, "resources": []},
            (prefix + "controller-launch.json", "1"): {"active": {"instance_id": host}},
            (prefix + "controller-certificate.json", "1"): {"arn": cert},
            (prefix + "controller-certificate.json", "2"): {"arn": None},
        }
        outputs = {"ControllerBootstrapRevision": "pilot-controller-v2", "StateBucket": bucket,
                   "Installation": name, "ControllerInstanceId": controller}
        params = {"RuntimeEndpointMode": "byo", "RuntimeHostname": "runtime.example", "PublicZoneId": "ZFIXTURE"}
        stack = {"StackId": arn, "StackStatus": "CREATE_COMPLETE",
                 "Outputs": [{"OutputKey": key, "OutputValue": value} for key, value in outputs.items()],
                 "Parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in params.items()]}
        authorization = {"stack_arn": arn, "abandoned": True, "abandonment_approved": True}
        live = {host, cert, vpc}
        checked = set()
        changes = []

        def gone(code, operation):
            return subprocess.CalledProcessError(254, ["aws"], stderr=f"({code}) when calling the {operation} operation: gone")

        def aws(_profile, _region, service, action, *args):
            if action == "list-object-versions":
                return {"Versions": [{"Key": key, "VersionId": version} for key, version in snapshots]}
            if action == "get-object":
                self.assertIn("--expected-bucket-owner", args)
                resource = args[args.index("--key") + 1], args[args.index("--version-id") + 1]
                Path(args[-1]).write_text(json.dumps(snapshots[resource]))
                return {}
            if action == "get-role":
                raise gone("NoSuchEntity", "GetRole")
            if action == "get-instance-profile":
                raise gone("NoSuchEntity", "GetInstanceProfile")
            if action == "describe-vpcs":
                self.assertEqual(args, ("--filters", f"Name=vpc-id,Values={vpc}"))
                checked.add(vpc)
                return {"Vpcs": [{"VpcId": vpc}] if vpc in live else []}
            if action == "describe-instances":
                self.assertEqual(args[0], "--instance-ids")
                if args[1] == host:
                    checked.add(host)
                    return {"Reservations": [{"Instances": [{"InstanceId": host,
                            "State": {"Name": "running" if host in live else "terminated"}}]}]}
                self.assertEqual(args[1], controller)
                return {"Reservations": [{"Instances": [{"InstanceId": controller, "State": {"Name": "stopped"}}]}]}
            if action == "describe-certificate":
                self.assertEqual(args, ("--certificate-arn", cert))
                checked.add(cert)
                if cert not in live:
                    raise gone("ResourceNotFoundException", "DescribeCertificate")
                return {"Certificate": {"CertificateArn": cert}}
            if action == "list-stack-resources":
                return {"StackResourceSummaries": [
                    {"LogicalResourceId": key, "ResourceType": kind, "PhysicalResourceId": physical,
                     "ResourceStatus": stack["StackStatus"]} for key, kind, physical in (
                         ("Controller", "AWS::EC2::Instance", controller), ("StateBucket", "AWS::S3::Bucket", bucket))]}
            if action == "delete-objects":
                changes.append(action)
                self.assertEqual({row[1] for row in json.loads(journal.read_text())["runtime_identities"]}, {host, cert, vpc})
                snapshots.clear()
                return {}
            if action == "delete-stack":
                changes.append(action)
                stack["StackStatus"] = "DELETE_COMPLETE"
                live.add(host)  # The final report still checks the journal after the backend is gone.
                return {}
            return {"get-caller-identity": {"Account": account}, "describe-stacks": {"Stacks": [stack]},
                    "get-resources": {"ResourceTagMappingList": []}, "list-resource-record-sets": {"ResourceRecordSets": []},
                    "wait": {}}[action]

        with (tempfile.TemporaryDirectory() as scratch, patch("builtins.input", return_value=arn) as prompt,
              patch("delete_provisioner.aws", side_effect=aws),
              patch("delete_provisioner.console_teardown_status", return_value=authorization)):
            output = Path(scratch) / "audit.json"
            journal = output.with_name(output.name + ".pending")

            def run():
                cleanup("fixture", arn, output, "https://console.example", "fixture", abandoned_fleet=True)

            with self.assertRaises(ValueError) as refused:
                run()
            for resource in live:
                self.assertIn(resource, str(refused.exception))
            self.assertEqual(checked, live)
            self.assertFalse(changes)
            prompt.assert_not_called()
            live.clear()
            with self.assertRaisesRegex(ValueError, host):
                run()
            self.assertEqual(changes, ["delete-objects", "delete-stack"])
            self.assertFalse(output.exists())
            live.clear()
            run()
            audit = json.loads(output.read_text())
            self.assertEqual({row[1] for row in audit["verified_runtime_identities"]}, {host, cert, vpc})
            self.assertEqual(audit["remaining_resources"], 0)

    def test_resumes_partial_stack_deletion_with_missing_zone_instance_and_bucket(self):
        account = "123456789012"
        attempt = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa"
        arn = f"arn:aws:cloudformation:us-east-2:{account}:stack/ppr-onboard-{attempt}/{attempt}"
        hostname = f"p-{'d' * 32}.run.paperplanes.sh"
        name, bucket, instance = "ppr-" + "a" * 16, "fixture-bucket", "i-0123456789abcdef0"
        outputs = {"ControllerBootstrapRevision": "pilot-controller-v2", "StateBucket": bucket,
                   "Installation": name, "ControllerInstanceId": instance, "ManagedRuntimeZoneId": "ZFIXTURE"}
        params = {"RuntimeEndpointMode": "managed", "SetupAttemptId": attempt, "RuntimeHostname": hostname}
        stack = {"StackId": arn, "StackStatus": "CREATE_COMPLETE",
                 "Outputs": [{"OutputKey": key, "OutputValue": value} for key, value in outputs.items()],
                 "Parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in params.items()]}
        resources = {"Controller": ("AWS::EC2::Instance", instance), "StateBucket": ("AWS::S3::Bucket", bucket),
                     "ManagedRuntimeZone": ("AWS::Route53::HostedZone", "ZFIXTURE")}
        events = []
        deletes = 0
        outage = True

        def missing(code, operation):
            return subprocess.CalledProcessError(254, ["aws"], stderr=f"An error occurred ({code}) when calling the {operation} operation: fixture")

        def aws(_profile, _region, service, action, *args):
            nonlocal deletes
            events.append((service, action))
            if action == "list-stack-resources":
                return {"StackResourceSummaries": [
                    {"LogicalResourceId": logical, "ResourceType": kind, "PhysicalResourceId": physical,
                     "ResourceStatus": stack["StackStatus"]}
                    for logical, (kind, physical) in resources.items()]}
            if action == "delete-stack":
                self.assertEqual(json.loads(journal.read_text())["dns"]["deadline"], 10)
                deletes += 1
                if deletes == 1:
                    stack["StackStatus"] = "DELETE_FAILED"
                else:
                    stack["StackStatus"] = "DELETE_COMPLETE"
                return {}
            if action == "wait" and service == "cloudformation" and deletes == 1:
                raise subprocess.CalledProcessError(255, ["aws", "wait"])
            if deletes:
                if action == "get-hosted-zone":
                    raise missing("AccessDenied" if outage else "NoSuchHostedZone", "GetHostedZone")
                if action == "describe-instances":
                    raise missing("InvalidInstanceID.NotFound", "DescribeInstances")
                if action == "list-objects-v2":
                    raise missing("NoSuchBucket", "ListObjectsV2")
            return {
                "get-caller-identity": {"Account": account}, "describe-stacks": {"Stacks": [stack]},
                "get-hosted-zone": {"DelegationSet": {"NameServers": ["ns.example"]},
                                    "HostedZone": {"Name": hostname + ".", "Id": "ZFIXTURE", "Config": {"PrivateZone": False}}},
                "describe-instances": {"Reservations": [{"Instances": [{"InstanceId": instance, "State": {"Name": "stopped"}}]}]},
                "list-objects-v2": {}, "list-object-versions": {}, "get-resources": {"ResourceTagMappingList": []}, "wait": {},
            }[action]

        with (
            tempfile.TemporaryDirectory() as scratch,
            patch("builtins.input", return_value=arn),
            patch("delete_provisioner.aws", side_effect=aws),
            patch("delete_provisioner.console_teardown", return_value=(hostname, 10)),
            patch("delete_provisioner.assert_parent_delegation_removed") as authoritative,
        ):
            output = Path(scratch) / "audit.json"
            journal = output.with_name(output.name + ".pending")
            with self.assertRaises(subprocess.CalledProcessError):
                cleanup("fixture", arn, output, "https://console.example", "fixture")
            self.assertTrue(journal.is_file())
            self.assertFalse(output.exists())
            with self.assertRaisesRegex(subprocess.CalledProcessError, "254"):
                cleanup("fixture", arn, output, "https://console.example", "fixture")
            self.assertEqual(deletes, 1)
            outage = False
            events.clear()
            cleanup("fixture", arn, output, "https://console.example", "fixture")
            self.assertEqual(deletes, 2)
            self.assertFalse(journal.exists())
            self.assertEqual(json.loads(output.read_text())["remaining_resources"], 0)
            self.assertNotIn(("ec2", "stop-instances"), events)
            self.assertNotIn(("s3api", "delete-objects"), events)
            self.assertEqual(authoritative.call_args.args[:2], (hostname, ["ns.example"]))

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

