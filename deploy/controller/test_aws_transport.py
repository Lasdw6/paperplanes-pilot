import hashlib
from contextlib import nullcontext
from copy import deepcopy
from http.client import HTTPConnection
import json
import os
from pathlib import Path
from random import Random
import socket
import subprocess
import sys
import tempfile
from threading import Barrier, Event, Lock, Thread
import time
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlencode
from uuid import UUID
from xml.etree import ElementTree

from aws_guard import AuditExpired, AwsGuard
from aws_transport import DeadlineConnection, GuardDenied, GuardedTransport, deadline_addresses, http_exchange, metadata_request, request_deadline
from fleet_gate import Gate, includes_bare_metal, read, write
from fleet_host import Host, VcpuQuotaExceeded
from fleet_launch import CAPACITY, FORMAT, NODE_PROGRESS_PHASES, FleetLaunch, launch_scope, ordered_nodes
from provisioner_bootstrap import pin_runtime_fleet


class GuardedTransportTests(unittest.TestCase):
    def test_fleet_node_progress_contract_matches_controller_phases(self):
        fixture = Path(__file__).resolve().parents[2] / "contracts" / "fleet-node-phases.json"
        self.assertEqual(read(fixture), list(NODE_PROGRESS_PHASES))

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.private = Path(scratch.name)
        self.upstream = Mock(return_value=(200, {"x-amzn-requestid": "test-request-0001"}, b"{}"))
        deployment = {"account_id": "123456789012", "region": "us-east-2", "instance_type": "c8i.2xlarge",
                      "virtualization": "nested", "host_count": 1, "vpc_cidr": "10.40.0.0/16",
                      "ami_id": "ami-1234567890abcdef0", "purchase": "on-demand",
                      "state": {"bucket": "test-customer-state", "key": "installations/test/terraform.tfstate"}}
        limits = {"regions": ["us-east-2"], "instance_types": ["c8i.2xlarge"], "max_hosts": 1,
                  "vpc_cidr": deployment["vpc_cidr"], "required_tags": {"PaperplanesDeployment": "test"},
                  "log_group": "/paperplanes/test/audit"}
        config = {"deployment": deployment, "aws_guard": limits,
                  "aws_transport": {"apply": ["ec2:DescribeInstances", "ec2:CreateVpc", "s3:GetObject", "ssm:StartSession"]}}
        self.transport = GuardedTransport(config, self.private, "apply", "test-console-id", "fixture", upstream=self.upstream)
        self.transport.role_credentials = Mock(return_value={"SessionToken": "temporary-test-value"})
        self.transport.guard.audit = Mock()
        self.transport.guard.deliver = Mock()

    def test_deadline_bounds_credential_and_audit_lock_contention(self):
        guard = self.transport.guard
        with guard.track("s3:GetObject", mutation=False) as event:
            with self.transport.lock, guard.audit_lock():
                token = request_deadline.set(time.monotonic() + 0.05)
                try:
                    with self.assertRaises(TimeoutError):
                        GuardedTransport.role_credentials(self.transport)
                finally:
                    request_deadline.reset(token)
                token = request_deadline.set(time.monotonic() + 0.05)
                try:
                    with self.assertRaises(TimeoutError):
                        guard.begin_tracked({**event, "event_id": "unstarted"}, False)
                    guard.finish(event, "test-request-0002", "response")
                    result = self.private / "aws-audit-outbox" / f"{event['event_id']}-result.json"
                    self.assertEqual(read(result)["result"], "response")
                    guard.deliver.assert_not_called()
                finally:
                    request_deadline.reset(token)
            guard.flush()
            self.assertFalse(result.exists())
            guard.deliver.assert_called_once()

    def test_credential_response_cannot_trickle_past_deadline(self):
        stop = Event()
        client, server = socket.socketpair()
        with client, server:
            def trickle():
                try:
                    server.recv(4096)
                    server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n")
                    while not stop.wait(0.02):
                        server.sendall(b"x")
                except OSError:
                    pass

            connection = HTTPConnection("fixture")
            connection.connect = lambda: setattr(connection, "sock", client)
            worker = Thread(target=trickle)
            worker.start()
            start = time.monotonic()
            token = request_deadline.set(start + 0.2)
            try:
                with patch("aws_transport.DeadlineConnection", return_value=connection), self.assertRaises(OSError):
                    metadata_request("http://fixture/token", 1024)
                self.assertLess(time.monotonic() - start, 0.7)
            finally:
                request_deadline.reset(token)
                stop.set()
                worker.join(timeout=1)

    def test_deadline_stops_stalled_name_resolution(self):
        actual_run = subprocess.run

        def stall(_command, **options):
            return actual_run([sys.executable, "-I", "-c", "import time; time.sleep(3)"], **options)

        start = time.monotonic()
        token = request_deadline.set(start + 0.15)
        try:
            with patch("aws_transport.subprocess.run", side_effect=stall), self.assertRaisesRegex(TimeoutError, "name resolution"):
                deadline_addresses("aws.test", 443)
            self.assertLess(time.monotonic() - start, 0.8)
        finally:
            request_deadline.reset(token)

    def test_connection_and_tls_use_budget_remaining_after_resolution(self):
        clock = [0.0]
        peer = Mock()
        context = Mock()
        context.wrap_socket.return_value = peer

        def resolve(_host, _port):
            clock[0] = 3
            return [(socket.AF_INET, ("192.0.2.1", 443))]

        def connect(_address):
            clock[0] = 6

        peer.connect.side_effect = connect
        token = request_deadline.set(8)
        try:
            with patch("aws_guard.time.monotonic", side_effect=lambda: clock[0]), \
                    patch("aws_transport.deadline_addresses", side_effect=resolve), \
                    patch("aws_transport.socket.socket", return_value=peer), \
                    patch("aws_transport.ssl.create_default_context", return_value=context):
                connection = DeadlineConnection("aws.test", 443, tls=True)
                connection.connect()
                self.assertIs(connection.sock, peer)
                self.assertEqual([call.args[0] for call in peer.settimeout.call_args_list], [5, 2])
                context.wrap_socket.assert_called_once_with(peer, server_hostname="aws.test")
                connection.close()
        finally:
            request_deadline.reset(token)

    def test_denied_query_and_s3_operations_never_reach_aws(self):
        for service, method, target, body in (
            ("ec2", "POST", "/", b"Action=TerminateInstances&InstanceId.1=i-1234567890abcdef0"),
            ("ec2", "POST", "/", b"Action=CreateVpc&CidrBlock=10.0.0.0%2F8"),
            ("s3", "GET", "/another-bucket/installations/test/terraform.tfstate", b""),
            ("ssm", "POST", "/", json.dumps({"Target": "i-1234567890abcdef0", "DocumentName": "AWS-StartPortForwardingSession"}).encode()),
        ):
            with self.subTest(service=service, body=body):
                self.transport.guard.audit.reset_mock()
                with self.assertRaises(GuardDenied):
                    self.transport.dispatch(service, method, target, {"x-amz-target": "AmazonSSM.StartSession"}, body)
                self.transport.guard.audit.assert_called_once()
                self.assertEqual(self.transport.guard.audit.call_args.args[1], "deny")
        self.upstream.assert_not_called()
        self.transport.role_credentials.assert_not_called()

    def test_bounded_transport_rejects_short_fixed_length_responses_but_allows_head(self):
        for method, reported, payload in (("GET", 612, b""), ("GET", 6, b"part"), ("HEAD", 612, b""), ("GET", 0, b"")):
            with self.subTest(method=method, reported=reported, received=len(payload)):
                client, server = socket.socketpair()
                with client, server:
                    connection = HTTPConnection("fixture")
                    connection.connect = lambda: setattr(connection, "sock", client)

                    def reply():
                        server.recv(4096)
                        server.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {reported}\r\nConnection: close\r\n\r\n".encode() + payload)
                        server.shutdown(socket.SHUT_WR)

                    worker = Thread(target=reply)
                    worker.start()
                    try:
                        if method == "GET" and reported != len(payload):
                            with self.assertRaisesRegex(OSError, "declared length"):
                                http_exchange(connection, method, "/", {}, None, 1024)
                        else:
                            self.assertEqual(http_exchange(connection, method, "/", {}, None, 1024)[2], payload)
                    finally:
                        worker.join(timeout=2)
                        self.assertFalse(worker.is_alive())

    def test_host_can_list_only_the_installations_lock_key(self):
        transport = self.transport
        transport.phase = "host"
        transport.config["aws_transport"]["host"] = ["s3:ListBucket"]
        bucket = "/test-customer-state/?list-type=2&prefix="
        state = "installations%2Ftest%2Fterraform.tfstate"
        transport.dispatch("s3", "GET", bucket + state + ".tflock", {}, b"")
        self.upstream.assert_called_once()
        for prefix in (state, state + ".workspaces%2F"):
            with self.assertRaisesRegex(GuardDenied, "listing must be scoped"):
                transport.dispatch("s3", "GET", bucket + prefix, {}, b"")
        self.upstream.assert_called_once()

    def test_each_permitted_request_emits_one_audit_record(self):
        for service, method, target, body, operation, ids in (
            ("ec2", "POST", "/", b"Action=DescribeInstances", "ec2:DescribeInstances", []),
            ("s3", "GET", "/test-customer-state/installations/test/terraform.tfstate", b"", "s3:GetObject",
             ["arn:aws:s3:::test-customer-state/installations/test/terraform.tfstate"]),
        ):
            with self.subTest(operation=operation):
                self.transport.guard.deliver.reset_mock()
                self.upstream.reset_mock()
                self.transport.dispatch(service, method, target, {}, body)
                self.upstream.assert_called_once()
                self.transport.guard.deliver.assert_called_once()
                event, = self.transport.guard.deliver.call_args.args[0]
                self.assertEqual((event["op"], event["guard_decision"], event["request_id"], event["result"]),
                    (operation, "allow", "test-request-0001", "response"))
                self.assertEqual(event["resource_ids"], ids)
                self.assertFalse(list((self.private / "aws-audit-outbox").glob("*.json")))

    def test_teardown_inventory_reads_are_scoped_and_audited(self):
        transport = self.transport
        stack = "arn:aws:cloudformation:us-east-2:123456789012:stack/ppr-onboard-test/id"
        transport.config["stack_arn"] = stack
        transport.deployment["name"] = "test"
        transport.phase = "teardown"
        permissions = ["s3:ListBucketVersions", "s3:GetObjectVersion", "s3:DeleteObject",
                       "cloudformation:DescribeStacks", "cloudformation:ListStackResources"]
        transport.config["aws_transport"]["teardown"] = permissions
        transport.config["aws_transport"]["apply"] += permissions
        headers = {"x-amz-expected-bucket-owner": "123456789012"}
        bucket = "/test-customer-state"
        prefix = bucket + "/installations/test/"
        stack_query = urlencode({"Action": "ListStackResources", "StackName": stack}).encode()
        cases = [
            ("s3", "GET", bucket + "?versions&prefix=installations%2Ftest%2F", headers, b"", "s3:ListBucketVersions"),
            ("s3", "GET", prefix + "controller-launch.json?versionId=old", headers, b"", "s3:GetObjectVersion"),
            ("s3", "GET", prefix + "controller-certificate.json?versionId=old", headers, b"", "s3:GetObjectVersion"),
            ("s3", "GET", prefix + "terraform.tfstate?versionId=old", headers, b"", "s3:GetObjectVersion"),
            ("cloudformation", "POST", "/", {}, stack_query, "cloudformation:ListStackResources"),
        ]
        for service, method, target, context, body, op in cases:
            with self.subTest(op=op, target=target):
                self.upstream.reset_mock()
                transport.guard.deliver.reset_mock()
                transport.dispatch(service, method, target, context, body)
                self.upstream.assert_called_once()
                transport.guard.deliver.assert_called_once()
                event, = transport.guard.deliver.call_args.args[0]
                self.assertEqual(event["op"], op)
                self.assertEqual(event["guard_decision"], "allow")

        self.upstream.reset_mock()
        for service, method, target, context, body in (
            ("s3", "GET", bucket + "?versions", headers, b""),
            ("s3", "GET", bucket + "?versions&prefix=installations%2Fother%2F", headers, b""),
            ("s3", "GET", bucket + "?versions&prefix=installations%2Ftest%2F&delimiter=%2F", headers, b""),
            ("s3", "GET", prefix + "controller-launch.json?versionId=old", {}, b""),
            ("s3", "GET", prefix + "other.json?versionId=old", headers, b""),
            ("s3", "DELETE", prefix + "terraform.tfstate.tflock?versionId=old", headers, b""),
            ("cloudformation", "POST", "/", {}, stack_query + b"other"),
        ):
            with self.subTest(service=service, target=target):
                with self.assertRaises(GuardDenied):
                    transport.dispatch(service, method, target, context, body)
        transport.phase = "apply"
        with self.assertRaises(GuardDenied):
            transport.dispatch("s3", "GET", prefix + "controller-launch.json?versionId=old", headers, b"")
        self.upstream.assert_not_called()

    def test_session_termination_audits_only_the_session_started_by_the_proxy(self):
        transport = self.transport
        transport.config["aws_transport"]["host"] = ["ssm:TerminateSession"]
        transport.phase = "host"
        transport.ssm_session = "ppr-ssh-owned-session"
        headers = {"x-amz-target": "AmazonSSM.TerminateSession"}
        with self.assertRaises(GuardDenied):
            transport.dispatch("ssm", "POST", "/", headers, b'{"SessionId":"ppr-ssh-another-session"}')
        self.upstream.assert_not_called()
        transport.dispatch("ssm", "POST", "/", headers, b'{"SessionId":"ppr-ssh-owned-session"}')
        self.upstream.assert_called_once()
        self.assertEqual(transport.guard.deliver.call_count, 2)
        event, = transport.guard.deliver.call_args.args[0]
        self.assertEqual(event["op"], "ssm:TerminateSession")
        self.assertEqual(event["resource_ids"], [transport.ssm_session])

    def test_private_runtime_key_is_scoped_to_decrypted_read_by_host_role(self):
        transport = self.transport
        name = "/paperplanes/acceptance/ppr-accept-12345678/tls-key"
        transport.config["test_runtime_key_parameter"] = name
        transport.config["teardown_parameter"] = "/paperplanes/test/teardown"
        transport.config["aws_transport"]["host"] = ["ssm:GetParameter"]
        transport.config["aws_transport"]["apply"].append("ssm:GetParameter")
        headers = {"x-amz-target": "AmazonSSM.GetParameter"}
        for phase, requested, decrypt in (("apply", name, True), ("host", name, False), ("host", name + "x", True)):
            transport.phase = phase
            with self.assertRaises(GuardDenied):
                transport.dispatch("ssm", "POST", "/", headers,
                                   json.dumps({"Name": requested, "WithDecryption": decrypt}).encode())
        self.upstream.assert_not_called()
        transport.phase = "host"
        transport.dispatch("ssm", "POST", "/", headers, json.dumps({"Name": name, "WithDecryption": True}).encode())
        self.upstream.assert_called_once()
        event, = transport.guard.deliver.call_args.args[0]
        self.assertEqual(event["op"], "ssm:GetParameter")
        self.assertEqual(event["resource_ids"], ["ssm-parameter-sha256:" + hashlib.sha256(name.encode()).hexdigest()])
        self.assertNotIn(name, json.dumps(event))

    def test_ec2_audit_records_returned_resource_ids_without_arbitrary_xml_fields(self):
        self.upstream.return_value = (200, {"x-amzn-requestid": "test-request-0001"},
                                      b"<response><vpcId>vpc-1234567890abcdef0</vpcId><value>i-1234567890abcdef0</value></response>")
        self.transport.dispatch("ec2", "POST", "/", {}, b"Action=CreateVpc&CidrBlock=10.40.0.0%2F16")
        self.upstream.assert_called_once()
        self.assertEqual(self.transport.guard.deliver.call_count, 2)
        event, = self.transport.guard.deliver.call_args.args[0]
        self.assertEqual(event["resource_ids"], ["vpc-1234567890abcdef0"])

    def test_aws_error_records_safe_code_and_omits_message(self):
        self.upstream.return_value = (412, {"x-amzn-requestid": "test-request-0001"},
                                      b"<Response><Errors><Error><Code>DryRunOperation</Code>"
                                      b"<Message>private details</Message></Error></Errors></Response>")
        self.transport.dispatch("ec2", "POST", "/", {}, b"Action=CreateVpc&CidrBlock=10.40.0.0%2F16&DryRun=true")
        self.transport.guard.deliver.assert_called_once()
        event, = self.transport.guard.deliver.call_args.args[0]
        self.assertEqual(event["error_code"], "DryRunOperation")
        self.assertNotIn("private details", json.dumps(event))

    def test_dry_run_cannot_exempt_an_acm_delete_or_another_ec2_action(self):
        transport = self.transport
        transport.phase = "teardown"
        transport.config["aws_transport"]["teardown"] = ["acm:DeleteCertificate", "ec2:TerminateInstances"]
        certificate = "arn:aws:acm:us-east-2:123456789012:certificate/01234567-89ab-4cde-8fab-0123456789ab"
        transport.deployment["endpoint"] = {"mode": "public", "hostname": "runtime.example.com"}
        transport.read_control = Mock(return_value=({"arn": certificate}, '"etag"'))
        with self.assertRaisesRegex(GuardDenied, "EC2 permission probe"):
            transport.dispatch("acm", "POST", "/", {"x-amz-target": "CertificateManager.DeleteCertificate"},
                               json.dumps({"CertificateArn": certificate, "DryRun": "true"}).encode())
        with self.assertRaisesRegex(GuardDenied, "EC2 permission probe"):
            transport.dispatch("ec2", "POST", "/", {}, b"Action=TerminateInstances&DryRun=true")
        with self.assertRaisesRegex(GuardDenied, "Invalid AWS Query"):
            transport.dispatch("ec2", "GET", "/?Action=CreateVpc&DryRun=true", {}, b"Action=TerminateInstances")
        self.upstream.assert_not_called()
        transport.read_control.assert_not_called()
        self.assertEqual([call.args[:2] for call in transport.guard.audit.call_args_list],
                         [("acm:DeleteCertificate", "deny"), ("ec2:TerminateInstances", "deny"), ("ec2:Unrecognized", "deny")])

    def test_scoped_identity_is_read_through_the_guard(self):
        arn = "arn:aws:sts::123456789012:assumed-role/test/ppr-controller"
        reply = (f'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                 f'<GetCallerIdentityResult><Account>123456789012</Account><Arn>{arn}</Arn>'
                 '</GetCallerIdentityResult></GetCallerIdentityResponse>').encode()
        self.upstream.return_value = (200, {"x-amzn-requestid": "test-request-0001"}, reply)
        self.assertEqual(self.transport.identity(), {"Account": "123456789012", "Arn": arn})
        self.upstream.assert_called_once()
        event, = self.transport.guard.deliver.call_args.args[0]
        self.assertEqual(event["op"], "sts:GetCallerIdentity")

    def test_regional_quota_inventory_does_not_log_unrelated_instance_ids(self):
        self.upstream.return_value = (200, {"x-amzn-requestid": "test-request-0001"},
                                      b"<response><instanceId>i-1234567890abcdef0</instanceId></response>")
        self.transport.dispatch("ec2", "POST", "/", {}, b"Action=DescribeInstances&Filter.1.Name=instance-state-name")
        event, = self.transport.guard.deliver.call_args.args[0]
        self.assertEqual(event["resource_ids"], [])

    def test_run_instances_accepts_only_the_tag_template_for_the_installation(self):
        transport = self.transport
        transport.deployment.update(name="test", contract_version=1)
        transport.config["aws_transport"]["apply"].extend(("ec2:RunInstances", "ec2:DescribeLaunchTemplates",
                                                          "ec2:DescribeLaunchTemplateVersions"))
        transport.validate_launch_network = Mock()
        transport.session = "b" * 64
        transport.launch_approval = {"plan_sha256": "a" * 64, "expires_at_ms": 9_999_999_999_999, "host_count": 1}
        template = "lt-0123456789abcdef0"
        arn_tags = "<tagSet><item><key>PaperplanesDeployment</key><value>test</value></item></tagSet>"
        descriptor = (f"<DescribeLaunchTemplatesResponse><launchTemplates><item><launchTemplateId>{template}</launchTemplateId>"
                      f"<launchTemplateName>test-network</launchTemplateName>{arn_tags}</item></launchTemplates></DescribeLaunchTemplatesResponse>")
        version = (f"<DescribeLaunchTemplateVersionsResponse><launchTemplateVersionSet><item><launchTemplateId>{template}</launchTemplateId>"
                   f"<versionNumber>1</versionNumber><launchTemplateData><userData/><tagSpecificationSet><item>"
                   f"<resourceType>network-interface</resourceType>{arn_tags}</item></tagSpecificationSet>"
                   "</launchTemplateData></item></launchTemplateVersionSet></DescribeLaunchTemplateVersionsResponse>")
        parameters = {"Action": "RunInstances", "InstanceType": "c8i.2xlarge", "ImageId": transport.deployment["ami_id"],
                      "MinCount": 1, "MaxCount": 1, "CpuOptions.NestedVirtualization": "enabled",
                      "LaunchTemplate.LaunchTemplateId": template, "LaunchTemplate.Version": "1",
                      "NetworkInterface.1.SubnetId": "subnet-0123456789abcdef0",
                      "NetworkInterface.1.SecurityGroupId.1": "sg-0123456789abcdef0",
                      "NetworkInterface.1.AssociatePublicIpAddress": "false", "ClientToken": "approved-launch",
                      "TagSpecification.1.ResourceType": "instance", "TagSpecification.1.Tag.1.Key": "PaperplanesDeployment",
                      "TagSpecification.1.Tag.1.Value": "test"}

        def call_ec2(**changes):
            return transport.dispatch("ec2", "POST", "/", {}, urlencode(parameters | changes).encode())

        with self.assertRaisesRegex(GuardDenied, "numeric version"):
            call_ec2(**{"LaunchTemplate.Version": "$Latest"})
        self.upstream.assert_not_called()
        self.upstream.side_effect = [(200, {}, xml.encode()) for xml in (descriptor,
            version.replace("<userData/>", "<userData>unexpected</userData>"))]
        with self.assertRaisesRegex(GuardDenied, "only resource tags"):
            call_ec2()
        self.assertEqual([parse_qs(call.args[6].decode())["Action"][0] for call in self.upstream.call_args_list],
                         ["DescribeLaunchTemplates", "DescribeLaunchTemplateVersions"])

        stored = {"active": None, "approvals": {}}

        def mock_write(_name, value, _etag):
            stored.update(deepcopy(value))

        transport.read_control = Mock(side_effect=lambda _name: (deepcopy(stored), '"etag"'))
        transport.write_control = Mock(side_effect=mock_write)
        launch = ("<RunInstancesResponse><instancesSet><item><instanceId>i-0123456789abcdef0</instanceId>"
                  "</item></instancesSet></RunInstancesResponse>")
        inventory = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"
        self.upstream.side_effect = [(200, {}, xml.encode()) for xml in (descriptor, version, inventory, launch)]
        status, _, _ = call_ec2()
        self.assertEqual(status, 200)
        self.assertEqual(parse_qs(self.upstream.call_args.args[6].decode())["Action"], ["RunInstances"])
        self.assertEqual(stored["active"]["instance_id"], "i-0123456789abcdef0")
        # A new process and a new client token cannot reuse the consumed approval, even after teardown.
        transport.release_launch("i-0123456789abcdef0")
        replacement = GuardedTransport(transport.config, self.private, "apply", "test-console-id", transport.session,
                                       launch_approval=transport.launch_approval, upstream=self.upstream)
        replacement.role_credentials = transport.role_credentials
        replacement.read_control = transport.read_control
        replacement.write_control = transport.write_control
        replacement.validate_launch_network = Mock()
        replacement.guard.deliver = Mock()
        self.upstream.reset_mock()
        self.upstream.side_effect = [(200, {}, xml.encode()) for xml in (descriptor, version, inventory)]
        with self.assertRaisesRegex(GuardDenied, "already has a launch reservation"):
            replacement.dispatch("ec2", "POST", "/", {}, urlencode(parameters | {"ClientToken": "different"}).encode())
        self.assertNotIn("RunInstances", [parse_qs(call.args[6].decode())["Action"][0] for call in self.upstream.call_args_list])

    def test_dispatch_checks_live_tagged_inventory_and_approval(self):
        transport = self.transport
        transport.config["aws_transport"]["apply"].append("ec2:RunInstances")
        transport.deployment.update(name="test")
        params = {"Action": "RunInstances", "InstanceType": "c8i.2xlarge", "ImageId": transport.deployment["ami_id"],
                  "MinCount": 1, "MaxCount": 1, "CpuOptions.NestedVirtualization": "enabled",
                  "SubnetId": "subnet-0123456789abcdef0", "SecurityGroupId.1": "sg-0123456789abcdef0",
                  "ClientToken": "probe", "TagSpecification.1.ResourceType": "instance",
                  "TagSpecification.1.Tag.1.Key": "PaperplanesDeployment", "TagSpecification.1.Tag.1.Value": "test"}
        with self.assertRaisesRegex(GuardDenied, "owner-approved"):
            transport.dispatch("ec2", "POST", "/", {}, urlencode(params).encode())
        self.upstream.assert_not_called()
        transport.session = "b" * 64
        transport.launch_approval = {"plan_sha256": "a" * 64, "expires_at_ms": 9_999_999_999_999, "host_count": 1}
        transport.validate_launch_network = Mock()
        self.upstream.return_value = (200, {}, b"<DescribeInstancesResponse><reservationSet><item><instancesSet>"
                                      b"<item/></instancesSet></item></reservationSet></DescribeInstancesResponse>")
        with self.assertRaisesRegex(GuardDenied, "live tagged AWS inventory"):
            transport.dispatch("ec2", "POST", "/", {}, urlencode(params).encode())
        self.upstream.assert_called_once()
        filters = parse_qs(self.upstream.call_args.args[6].decode())
        self.assertEqual(filters["Action"], ["DescribeInstances"])
        self.assertEqual(filters["Filter.1.Value.1"], ["test"])

    def launch_request(self):
        transport = self.transport
        transport.config["aws_transport"]["apply"].append("ec2:RunInstances")
        transport.deployment.update(name="test")
        transport.session = "b" * 64
        transport.launch_approval = {"plan_sha256": "a" * 64, "expires_at_ms": 9_999_999_999_999, "host_count": 1}
        transport.validate_launch_network = Mock()
        return {"Action": "RunInstances", "InstanceType": "c8i.2xlarge", "ImageId": transport.deployment["ami_id"],
                "MinCount": 1, "MaxCount": 1, "CpuOptions.NestedVirtualization": "enabled",
                "SubnetId": "subnet-0123456789abcdef0", "SecurityGroupId.1": "sg-0123456789abcdef0",
                "ClientToken": "probe", "TagSpecification.1.ResourceType": "instance",
                "TagSpecification.1.Tag.1.Key": "PaperplanesDeployment", "TagSpecification.1.Tag.1.Value": "test"}

    def mixed_launch(self):
        request = {key: str(value) for key, value in self.launch_request().items()}
        transport = self.transport
        transport.guard.caller = "78ba38c3-f130-44ba-bdfc-1caa7edfba42"
        capacity = {"max_sandboxes": 7, "sandbox_volume_gib": 89,
                    "sandbox_volume_iops": 3000, "sandbox_volume_throughput": 125}
        transport.deployment.update(capacity, contract_version=2, host_count=2,
            fleet_identity="dd7670e4-beb1-4d82-bd3f-00336a151111", availability_zones=["us-east-2a", "us-east-2b"],
            endpoint={"hostname": "runtime.example.test"}, additional_nodes={
                "n02": {"instance_type": "c7i.metal-24xl", "virtualization": "metal", "max_sandboxes": 96,
                        "sandbox_volume_gib": 801, "sandbox_volume_iops": 9600, "sandbox_volume_throughput": 800}})
        transport.guard.limits.update(max_hosts=2, instance_types=["c8i.2xlarge", "c7i.metal-24xl"])
        primary, metal = ordered_nodes(transport.deployment)
        self.assertNotEqual(primary["host_id"], metal["host_id"])
        transport.launch_approval.update(format=FORMAT, operation_id=transport.guard.caller, manifest_sha256=transport.session,
            nodes=[primary, metal], allowed_launches={"n02": hashlib.sha256(b"fixture-bootstrap").hexdigest()})
        for field in ("SubnetId", "SecurityGroupId.1", "CpuOptions.NestedVirtualization"):
            del request[field]
        request.update({
            "Version": "2016-11-15", "InstanceType": metal["instance_type"], "UserData": "fixture-bootstrap",
            "Monitoring.Enabled": "false",
            "Placement.AvailabilityZone": metal["zone"], "EbsOptimized": "true", "IamInstanceProfile.Name": "test-runtime",
            "KeyName": "test-operator", "NetworkInterface.1.DeviceIndex": "0",
            "NetworkInterface.1.SubnetId": "subnet-0123456789abcdef0", "NetworkInterface.1.SecurityGroupId.1": "sg-0123456789abcdef0",
            "NetworkInterface.1.AssociatePublicIpAddress": "false", "MetadataOptions.HttpEndpoint": "enabled",
            "MetadataOptions.HttpTokens": "required", "MetadataOptions.HttpPutResponseHopLimit": "1",
            "MetadataOptions.HttpProtocolIpv6": "disabled", "MetadataOptions.InstanceMetadataTags": "disabled",
            "TagSpecification.1.Tag.2.Key": "PaperplanesNode", "TagSpecification.1.Tag.2.Value": "n02",
            "TagSpecification.1.Tag.3.Key": "PaperplanesHost", "TagSpecification.1.Tag.3.Value": metal["host_id"],
        })
        request.update({key.replace("TagSpecification.1.", "TagSpecification.2."): value
                        for key, value in request.items() if key.startswith("TagSpecification.1.Tag.")})
        request["TagSpecification.2.ResourceType"] = "volume"
        for index, device, volume in ((1, "/dev/sda1", 24), (2, "/dev/sdf", metal["sandbox_volume_gib"])):
            prefix = f"BlockDeviceMapping.{index}."
            request.update({prefix + "DeviceName": device, prefix + "Ebs.VolumeSize": str(volume),
                            prefix + "Ebs.VolumeType": "gp3", prefix + "Ebs.Encrypted": "true",
                            prefix + "Ebs.DeleteOnTermination": "true"})
        request.update({"BlockDeviceMapping.2.Ebs.Iops": "9600", "BlockDeviceMapping.2.Ebs.Throughput": "800"})
        return metal, request

    def test_fleet_launch_rejects_changed_node_template_and_disks(self):
        _, request = self.mixed_launch()
        for field, value in (("InstanceType", "c8i.2xlarge"), ("Placement.AvailabilityZone", "us-east-2b"),
                             ("Monitoring.Enabled", "true"),
                             ("TagSpecification.1.Tag.2.Value", "n03"), ("TagSpecification.1.Tag.3.Value", self.transport.guard.caller),
                             ("UserData", "different"), ("BlockDeviceMapping.2.Ebs.Iops", "3000"),
                             ("LaunchTemplate.LaunchTemplateId", "lt-0123456789abcdef0")):
            with self.subTest(field=field), self.assertRaises(GuardDenied):
                self.transport.dispatch("ec2", "POST", "/", {}, urlencode(request | {field: value}).encode())
        self.upstream.assert_not_called()

    def test_fleet_launch_scope_uses_the_exact_saved_bootstrap_for_each_node(self):
        self.mixed_launch()
        deployment = self.transport.deployment
        manifest = self.transport.launch_approval
        rows = [{"address": node["address"], "mode": "managed", "type": "aws_instance",
                 "change": {"actions": ["create"], "after": {"user_data_base64": node["node_id"] + "-bootstrap"}}}
                for node in manifest["nodes"]]
        scope = launch_scope(deployment, manifest, self.transport.session, {"resource_changes": rows})
        self.assertEqual(scope["allowed_launches"], {
            node["node_id"]: hashlib.sha256((node["node_id"] + "-bootstrap").encode()).hexdigest()
            for node in manifest["nodes"]})
        with self.assertRaisesRegex(GuardDenied, "omitted"):
            launch_scope(deployment, manifest, self.transport.session, {"resource_changes": rows[:1]})
        with self.assertRaisesRegex(GuardDenied, "exactly once"):
            launch_scope(deployment, manifest, self.transport.session, {"resource_changes": [*rows, rows[0]]})
        with self.assertRaisesRegex(GuardDenied, "pinned fleet"):
            launch_scope(deployment, {**manifest, "nodes": list(reversed(manifest["nodes"]))},
                         self.transport.session, {"resource_changes": rows})

    def test_fleet_certificate_requires_exactly_the_approved_hostnames(self):
        node, _ = self.mixed_launch()
        transport = self.transport
        transport.deployment["endpoint"]["mode"] = "public"
        transport.consume_mutation = Mock()
        request = {"DomainName": "runtime.example.test", "SubjectAlternativeNames": [node["hostname"]],
                   "ValidationMethod": "DNS", "Tags": [{"Key": "PaperplanesDeployment", "Value": "test"}]}
        for alternatives in ([], [node["hostname"], "unreviewed.example.test"], [node["hostname"]] * 2):
            with self.assertRaisesRegex(GuardDenied, "reviewed runtime hostname"):
                transport.authorize_certificate("RequestCertificate", {**request, "SubjectAlternativeNames": alternatives})
        transport.consume_mutation.assert_not_called()
        self.assertTrue(all(callable(callback) for callback in transport.authorize_certificate("RequestCertificate", request)))
        transport.consume_mutation.assert_called_once()

    def test_bootstrap_pins_the_ordered_fleet_from_a_scaled_bundle(self):
        self.mixed_launch()
        source = self.transport.deployment
        nodes = ordered_nodes(source)
        deployment = {key: value for key, value in source.items() if key not in ("additional_nodes", "fleet_identity")}
        deployment.update(contract_version=1, host_count=1, purchase="on-demand", pin_agent_capacity=True)
        deployment["endpoint"]["managed_public_zone"] = True
        config = {"attempt": source["fleet_identity"], "endpoint_mode": "managed", "instance_type": nodes[0]["instance_type"],
                  "fleet_types": ",".join(node["instance_type"] for node in nodes),
                  "fleet_hostnames": ",".join(node["hostname"] for node in nodes),
                  "fleet_validation_names": ",".join("_*." + node["hostname"] for node in nodes)}
        pins = {"fleet_max_nodes": 3, "instance_types": {node["instance_type"]: node["virtualization"] for node in nodes},
                "aws_transport": {"version": 1}, "hardware_capacity": {node["instance_type"]:
                    {field: node[field] for field in CAPACITY} for node in nodes}}
        fleet, allowed = pin_runtime_fleet(deployment, config, pins)
        self.assertEqual(ordered_nodes(fleet), nodes)
        self.assertEqual(allowed, ["c7i.metal-24xl", "c8i.2xlarge"])
        with self.assertRaisesRegex(ValueError, "hostnames"):
            pin_runtime_fleet(deployment, {**config, "fleet_hostnames": config["fleet_hostnames"].split(",")[0]}, pins)
        with self.assertRaisesRegex(ValueError, "unsupported fleet type"):
            pin_runtime_fleet(deployment, {**config, "fleet_types": "c8i.2xlarge,c8i.16xlarge"}, pins)
        with self.assertRaisesRegex(ValueError, "does not support a fleet"):
            pin_runtime_fleet(deployment, config, {})

    def test_enroll_pins_each_node_and_activates_only_after_its_canary(self):
        node, _ = self.mixed_launch()
        deployment = self.transport.deployment
        deployment.update(purchase="on-demand", build_digest="sha256:" + "a" * 64)
        deployment["endpoint"]["mode"] = "public"
        instance = "i-0123456789abcdef0"
        events = []
        host = Host.__new__(Host)
        host.deployment = deployment
        host.gate = {"host_id": "base-host", "account_id": "test", "pilot_id": "test-manager"}
        host.account, host.region, host.name = deployment["account_id"], deployment["region"], deployment["name"]
        host.instance = Mock(return_value={"ImageId": node["ami_id"], "InstanceType": node["instance_type"],
            "Placement": {"AvailabilityZone": node["zone"]}, "Tags": [
                {"Key": "PaperplanesNode", "Value": node["node_id"]}, {"Key": "PaperplanesHost", "Value": node["host_id"]},
            ]})
        host.trust = Mock(return_value=(json.dumps({"host_id": "base-host", "max_sandboxes": 7,
            "placement": {"zone": node["zone"], "labels": {"instance_type": "c8i.2xlarge"}}}), None))
        host.retry = lambda check, **_options: check()
        host.wait_for_launch_evidence = Mock()
        host.ssm = Mock(return_value="-----END CERTIFICATE REQUEST-----\nssh-ed25519 fake-key\n")
        enrollment = {"pilot_id": "test-pilot", "certificate": "test-cert", "client_ca": "test-ca"}
        host.api = Mock(side_effect=lambda action, *_args, **_fields: {
            "enrollment-status": {"enrollment": None}, "enrollment-nonce": {"nonce": "b" * 64},
            "enroll": enrollment, "status": {"verified": True},
        }[action])
        host.install_options = Mock(return_value={})

        def remote(_instance, action, _key, payload):
            events.append(action)
            if action == "enrollment-attestation":
                self.assertEqual(payload["node_id"], node["node_id"])
                self.assertEqual(payload["host_id"], node["host_id"])
                return {"authority_public_key": "c" * 64}
            if action == "enroll":
                trust = json.loads(payload["trust"])
                self.assertEqual((trust["host_id"], trust["data_origin"], trust["max_sandboxes"]),
                                 (node["host_id"], "https://" + node["hostname"], 96))
            return {"verified": True, "seconds": 1}

        host.remote = remote
        host.confirm_activation = Mock(side_effect=lambda *_args: events.append("activate"))
        with tempfile.TemporaryDirectory() as scratch:
            host.cache = Path(scratch) / "host-enrollment.json"
            handoff = Path(scratch) / "handoff.json"
            handoff.write_text(json.dumps({"schema_version": 2, "node_id": node["node_id"], "pilot_host_id": node["host_id"],
                "account_id": host.account, "region": host.region, "installation": host.name, "operation_id": "test-op",
                "manifest_sha256": "a" * 64, "host": {"instance_id": instance},
                "endpoint": {"mode": "public", "data_origin": "https://" + node["hostname"]},
                "enrollment": {"build_digest": deployment["build_digest"]}}))
            host.enroll(handoff)
            self.assertEqual(events, ["enrollment-attestation", "enroll", "probe", "activate"])
            host.install_options.assert_called_once_with(enrollment, 96)
            self.assertTrue(host.cache.with_name("host-enrollment-n02.json").exists())
            self.assertFalse(host.cache.exists())
            host.enroll(handoff, verify_only=True)
            self.assertEqual(events, ["enrollment-attestation", "enroll", "probe", "activate"])
            host.instance.return_value["Tags"][1]["Value"] = "another-host"
            with self.assertRaisesRegex(ValueError, "does not identify one pinned fleet node"):
                host.enroll(handoff)

    def test_resumes_enrolling_the_known_nodes_of_a_partial_apply(self):
        self.mixed_launch()
        deployment = self.transport.deployment
        deployment["build_digest"] = "sha256:" + "a" * 64
        nodes = ordered_nodes(deployment)
        gate = Gate.__new__(Gate)
        gate.config = {"deployment": deployment}
        gate.environment = Mock(return_value={})
        gate.emit = Mock()
        gate.hook = Mock()
        with tempfile.TemporaryDirectory() as scratch:
            gate.private = Path(scratch)
            operation = gate.private / self.transport.guard.caller
            operation.mkdir()
            manifest = {"format": "paperplanes.fleet.execution.v2", "action": "apply", "operation_id": operation.name,
                        "revision": 1, "nodes": nodes, "installation": deployment["name"], "region": deployment["region"],
                        "aws_account_id": deployment["account_id"], "state_lineage": deployment["fleet_identity"], "state_serial": 0}
            exact = json.dumps(manifest)
            approval = hashlib.sha256(exact.encode()).hexdigest()
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", approval)
            receipt = {"schema_version": 3, "account_id": deployment["account_id"], "region": deployment["region"],
                       "name": deployment["name"], "serial": 1, "lineage": deployment["fleet_identity"],
                       "nodes": {node["node_id"]: {"host_id": node["host_id"], "hostname": node["hostname"],
                                  "instance_id": f"i-0123456789abcdef{index}"} for index, node in enumerate(nodes)}}
            pending = receipt["nodes"].pop("n02")
            gate.runtime = Mock(side_effect=lambda *_args: json.dumps(receipt))
            gate.current = {"phase": "verifying", "operation_id": operation.name}
            gate.resume_verifying()
            gate.hook.assert_called_once_with("verify-enrollment", operation / "n01" / "handoff.json")
            gate.emit.assert_called_with(gate.current, "recovery_required")
            saved = read(operation / "n01" / "handoff.json")
            self.assertEqual(saved["manifest_sha256"], approval)
            self.assertEqual(saved["pilot_host_id"], nodes[0]["host_id"])
            receipt["nodes"]["n02"] = pending
            receipt["tainted_nodes"] = ["n02"]
            write(operation / "apply-complete.json", approval)
            gate.hook.reset_mock()
            gate.resume_verifying()
            gate.hook.assert_called_once_with("verify-enrollment", operation / "n01" / "handoff.json")
            gate.emit.assert_called_with(gate.current, "recovery_required")
            receipt["tainted_nodes"] = []
            gate.hook.reset_mock()
            gate.resume_verifying()
            self.assertEqual({args[1].parent.name for args, _kwargs in gate.hook.call_args_list}, {"n01", "n02"})
            gate.emit.assert_called_with(gate.current, "verified")
            receipt["nodes"]["n01"]["instance_id"] = "i-11111111111111111"
            gate.hook.reset_mock()
            gate.resume_verifying()
            gate.hook.assert_not_called()
            gate.emit.assert_called_with(gate.current, "recovery_required", reason=None)
            self.assertEqual(read(operation / "n01" / "handoff.json"), saved)

    def test_source_fleet_reconcile_survives_later_settings_progress(self):
        with tempfile.TemporaryDirectory() as scratch:
            gate = Gate.__new__(Gate)
            gate.private = Path(scratch)
            gate.progress = gate.private / "progress.json"
            gate.results = gate.private / "results"
            gate.results.mkdir()
            gate.group = gate.private.stat().st_gid
            gate.current = None
            fleet = "78ba38c3-f130-44ba-bdfc-1caa7edfba42"
            settings = "10000000-0000-4000-8000-000000000001"
            for key in (fleet, settings):
                (gate.private / key).mkdir()
            source = {"operation_id": fleet, "revision_sha256": "a" * 64, "sequence": 8, "phase": "recovery_required"}
            write(gate.private / fleet / "prepared.json",
                  json.dumps({"format": "paperplanes.fleet.execution.v2", "action": "apply", "operation_id": fleet}))
            gate.save_progress(source)
            gate.save_progress({"operation_id": settings, "revision_sha256": "b" * 64, "sequence": 3, "phase": "verified"})
            gate.reconcile = Mock()
            gate.emit = Mock()
            frame = {"operation_id": fleet, "revision_sha256": "a" * 64, "command": {
                "kind": "reconcile", "durable_result": True, "check_id": "10000000-0000-4000-8000-000000000002"}}
            self.assertTrue(gate.step(frame))
            gate.reconcile.assert_called_once_with(frame, gate.private / fleet)
            self.assertEqual(gate.current, source)

    def test_prepare_full_teardown_after_either_node_is_removed(self):
        self.mixed_launch()
        deployment = self.transport.deployment
        deployment["endpoint"]["mode"] = "public"
        deployment["build_digest"] = "sha256:" + "a" * 64
        nodes = ordered_nodes(deployment)
        for retained in nodes:
            for internet in (False, True):
                with self.subTest(retained=retained["node_id"], internet=internet):
                    with tempfile.TemporaryDirectory() as scratch:
                        operation = Path(scratch)
                        gate = Gate.__new__(Gate)
                        gate.private = operation
                        gate.config = {"deployment": deepcopy(deployment), "stack_arn": "fixture-stack",
                                       "profile_ref": "agent@1", "host_id": nodes[0]["host_id"],
                                       "sandbox_internet": True}
                        gate.active_fleet = lambda: [retained["node_id"]]
                        gate.pin_module = Mock()
                        gate.environment = Mock(return_value={})
                        gate.init_backend = Mock()
                        gate.state_version = Mock(return_value=(deployment["fleet_identity"], 2))
                        gate.fleet_teardown_receipts = Mock(return_value=[])
                        gate.terraform = Mock(return_value='{"resource_changes":[]}')
                        gate.emit = Mock()
                        gate.module_commit = "a" * 40
                        target = {"address": retained["address"], "id": "i-0123456789abcdef0"}

                        def runtime(_env, subcommand, path, *_args):
                            if subcommand == "compile-manifest":
                                return json.dumps(read(path))
                            if subcommand == "summary":
                                saved = read(operation / "deployment.tfvars.json")["deployment"]
                                return json.dumps({"nodes": ordered_nodes(saved), "delete_targets": [target],
                                    "monthly_base_estimate_usd": {"on_demand": None}, "account_id": deployment["account_id"],
                                    "region": deployment["region"], "deployment": deployment["name"],
                                    "plan_sha256": "a" * 64, "deployment_sha256": "b" * 64,
                                    "data_origin": "https://runtime.example.test"})
                            return "{}"

                        gate.runtime = runtime
                        revision = json.dumps({
                            "aws": {"aws_account_id": deployment["account_id"], "stack_arn": gate.config["stack_arn"]},
                            "host": {"region": deployment["region"], "instance": deployment["instance_type"], "count": 2,
                                     "market": "on-demand", "type": "nested", "zones": deployment["availability_zones"], "nodes": nodes},
                            "endpoint": {"mode": "public", "domain": deployment["endpoint"]["hostname"], "clientReachable": True},
                            "network": {"mode": "new-vpc", "vpcCidr": deployment["vpc_cidr"],
                                        "egress": "nat-with-sandbox-internet" if internet else "nat"},
                            "mappings": [{"imageDigest": deployment["build_digest"], "profile": "agent@1", "peak": 1}],
                            "blockers": [], "awsChecksConfirmed": True, "estimates": {"selected": {"high": 5000}},
                        })
                        frame = {"account_id": "fixture", "pilot_id": deployment["fleet_identity"], "operation_id": "teardown",
                                 "revision_sha256": hashlib.sha256(revision.encode()).hexdigest(),
                                 "command": {"action": "teardown", "revision": 1, "revision_json": revision}}
                        gate.prepare(frame, operation)
                        manifest = json.loads(read(operation / "prepared.json"))
                        self.assertEqual(manifest["nodes"], nodes)
                        self.assertEqual(manifest["delete_targets"], [target])
                        self.assertEqual(gate.config["deployment"], deployment)

    def test_fleet_teardown_fences_each_present_node_and_resumes_missing_nodes(self):
        self.mixed_launch()
        deployment = self.transport.deployment
        nodes = ordered_nodes(deployment)
        gate = Gate.__new__(Gate)
        gate.config = {"deployment": deployment}
        gate.environment = Mock(return_value={})
        gate.emit = Mock()
        gate.state_version = Mock(return_value=(deployment["fleet_identity"], 2))
        gate.complete_approved_teardown = Mock(return_value=True)
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch) / "test-teardown"
            operation.mkdir()
            receipt = operation / "receipt.json"
            plan = operation / "plan.tfplan"
            plan.write_bytes(b"original full destroy plan")
            write(receipt, {"schema_version": 3, "account_id": deployment["account_id"], "region": deployment["region"],
                            "name": deployment["name"], "nodes": {
                                node["node_id"]: {"host_id": node["host_id"], "hostname": node["hostname"],
                                    "instance_id": f"i-0123456789abcdef{index}"} for index, node in enumerate(nodes)}})
            exact = json.dumps({"receipt_sha256": hashlib.sha256(receipt.read_bytes()).hexdigest(),
                "plan_sha256": hashlib.sha256(plan.read_bytes()).hexdigest(),
                "state_lineage": deployment["fleet_identity"], "state_serial": 2})
            approval = hashlib.sha256(exact.encode()).hexdigest()
            write(operation / "prepared.json", exact)
            frame = {"operation_id": operation.name}
            gate.teardown_approval = Mock(return_value=approval)
            gate.controller_instance_gone = Mock(return_value=False)
            gate.controller_instance_stopped = Mock(return_value=False)
            events = []

            def hook(action, path):
                events.append((action, path.parent.name))
                if action == "drain-check":
                    write(path.parent / "teardown-fence.json", {"operation_id": operation.name})

            gate.hook = hook
            gate.runtime = Mock(side_effect=lambda env, action, _saved, *_args: events.append((action, "shared")))
            self.assertTrue(gate.execute_fleet_teardown(frame, operation, exact))
            self.assertEqual(events, [("drain-check", "n01"), ("teardown-fence-begin", "n01"),
                                     ("drain-check", "n02"), ("teardown-fence-begin", "n02"), ("destroy", "shared")])
            self.assertEqual(read(operation / "dispatch.json"), approval)
            self.assertEqual(read(operation / "original-teardown.json"), exact)
            gate.controller_instance_gone = Mock(side_effect=lambda path: path.parent.name == "n01")
            gate.complete_approved_teardown.side_effect = [None, True]
            gate.terraform = Mock(side_effect=lambda *_args: (operation / "teardown-retry.tfplan").write_bytes(b"residual"))
            events.clear()
            self.assertTrue(gate.execute_fleet_teardown(frame, operation, exact, resume=True))
            self.assertEqual(events, [("teardown-fence-begin", "n02"), ("destroy", "shared")])
            self.assertEqual(read(operation / "original-teardown.json"), exact)

            # The remaining node can have been stopped by the owner when
            # its readiness or drain endpoint is unreachable.
            gate.complete_approved_teardown.side_effect = [None, True]
            gate.controller_instance_stopped = Mock(return_value=True)
            events.clear()
            self.assertTrue(gate.execute_fleet_teardown(frame, operation, exact, resume=True))
            self.assertEqual(events, [("destroy", "shared")])

    def test_fleet_review_uses_the_versioned_summary_and_detects_any_bare_metal_node(self):
        self.mixed_launch()
        deployment = self.transport.deployment
        self.assertTrue(includes_bare_metal(deployment))
        self.assertFalse(includes_bare_metal({**deployment, "fleet_active_nodes": ["n01"]}))
        self.assertTrue(includes_bare_metal({"virtualization": "metal"}))
        gate = Gate.__new__(Gate)
        gate.config = self.transport.config
        gate.root = self.private
        gate.scoped_command = lambda *args: args
        gate.guarded_env = nullcontext
        env = {"AWS_PROFILE": "plan"}
        with patch("fleet_gate.run", return_value="fixture") as run:
            self.assertEqual(gate.runtime(env, "summary", "fleet.tfplan"), "fixture")
            run.assert_called_once_with("python3", "../deployment.py", "--profile", "plan", "summary", "fleet.tfplan",
                                        cwd=self.private, env=env, timeout=1800)

    def test_retiring_a_tainted_instance_survives_a_lost_termination_response(self):
        node, _ = self.mixed_launch()
        instance = "i-0123456789abcdef0"
        gate = Gate.__new__(Gate)
        operation = self.private / self.transport.guard.caller
        operation.mkdir()
        gate.environment = Mock(return_value={})
        gate.aws_transport = Mock(return_value=Mock(read_control=Mock(return_value=({"fleet": {
            operation.name: {node["node_id"]: {"approval_sha256": "a" * 64, "instance_id": instance}},
        }}, None))))
        gate.controller_instance_state = Mock(side_effect=["running", "terminated"])
        gate.aws = Mock(side_effect=TimeoutError)
        target = {"node_id": node["node_id"], "replaces": instance}
        manifest = {"unserved_replacements": 1}
        with self.assertRaises(TimeoutError):
            gate.retire_tainted_instance(operation, manifest, "a" * 64, target)
        self.assertEqual(read(operation / node["node_id"] / "replacement.json")["instance_id"], instance)
        gate.retire_tainted_instance(operation, manifest, "a" * 64, target)
        gate.aws.assert_called_once()
        write(operation / node["node_id"] / "handoff.json", {})
        with self.assertRaisesRegex(ValueError, "may have served"):
            gate.retire_tainted_instance(operation, manifest, "a" * 64, target)

    def test_replacement_reservation_refuses_overlap_and_stale_replay(self):
        node, request = self.mixed_launch()
        transport = self.transport
        original = FleetLaunch(transport, transport.launch_approval, node, request)
        ledger = {"active": None, "fleet": {}}
        transport.read_control = Mock(side_effect=lambda _: (deepcopy(ledger), "etag"))
        transport.write_control = Mock(side_effect=lambda _name, proposed, _etag: ledger.update(proposed))
        old, new = "i-0123456789abcdef0", "i-0123456789abcdef1"
        original.reserve({"event_id": "original"})
        original.record(old)
        approval = {**transport.launch_approval, "replacements": {node["node_id"]: old}}
        replacement = FleetLaunch(transport, approval, node, request)
        with self.assertRaises(GuardDenied):
            replacement.reserve({"event_id": "overlap"}, {node["node_id"]})
        self.assertNotEqual(original.token, replacement.token)
        replacement.reserve({"event_id": "replacement"})
        replay = FleetLaunch(transport, approval, node, request)
        replay.reserve({"event_id": "restart"})
        self.assertEqual(replay.token, replacement.token)
        replay.record(new)
        with self.assertRaises(GuardDenied):
            original.record(old)
        with self.assertRaises(GuardDenied):
            FleetLaunch(transport, {**approval, "replacements": {node["node_id"]: new}}, node, request).reserve({"event_id": "third"})

    def test_urgent_off_rejects_recovery_teardown_and_unrelated_settings(self):
        revision = {"sandbox_internet_change": {"enabled": False, "source_operation": str(UUID(int=1)),
                    "host_id": str(UUID(int=2)), "expires_at_ms": 9_999_999_999_999}}
        command = {"kind": "prepare", "action": "apply", "revision_json": json.dumps(revision)}
        self.assertTrue(Gate.is_internet_off(command))
        for bad in ({**command, "recovery": True}, {**command, "action": "teardown"},
                    {**command, "revision_json": json.dumps({**revision, "remove_fleet_node": {}})}):
            with self.subTest(command=bad):
                self.assertFalse(Gate.is_internet_off(bad))

    def test_urgent_inbox_rejects_ambiguous_frames_before_step(self):
        node, _ = self.mixed_launch()
        base = self.private / "manager"
        (base / "inbox").mkdir(parents=True)
        (base / "private").mkdir()
        config = {"deployment": self.transport.deployment, "module_commit": "a" * 40,
                  "host_id": node["host_id"], "account_id": "fixture",
                  "pilot_id": str(UUID(int=1)), "sandbox_internet_toggle": True}
        gate = Gate(config, base, verify_paths=False, urgent_off=True)
        standard = Gate(config, base, verify_paths=False)
        gate.step = standard.step = Mock()
        operation = str(UUID(int=2))
        path = gate.inbox / f"{operation}.prepare.json"
        frame = {"type": "fleet.operation.request", "account_id": config["account_id"], "pilot_id": config["pilot_id"],
                 "revision_sha256": "a" * 64, "operation_id": operation}
        exact = json.dumps({"sandbox_internet_change": {"enabled": False, "source_operation": config["pilot_id"],
                            "host_id": node["host_id"], "expires_at_ms": int(time.time() * 1000) + 60_000}})
        for request in ({"recovery": True}, {"action": "teardown"}, {"override": True}):
            with self.subTest(request=request):
                write(path, {**frame, "command": {"kind": "prepare", "action": "apply", "revision": 1,
                      "revision_json": exact, **request}})
                gate.process_inbox(path)
                standard.process_inbox(path)
                gate.step.assert_not_called()
                standard.step.assert_not_called()
                self.assertFalse(path.exists())

    def test_urgent_execute_schedules_two_hosts_without_waiting_for_first(self):
        from fleet_launch import ordered_nodes

        self.mixed_launch()
        base = self.private / "manager"
        (base / "inbox").mkdir(parents=True)
        (base / "private").mkdir()
        config = {"deployment": self.transport.deployment, "module_commit": "a" * 40,
                  "host_id": "manager", "account_id": "fixture",
                  "pilot_id": str(UUID(int=1)), "sandbox_internet_toggle": True}
        gate = Gate(config, base, verify_paths=False, urgent_off=True)
        release = Event()
        started = [Event(), Event()]
        for index, node in enumerate(ordered_nodes(gate.config["deployment"])):
            operation = str(UUID(int=index + 2))
            scope = {"format": "paperplanes.sandbox-internet.v1", "action": "apply",
                     "account_id": config["account_id"], "pilot_id": config["pilot_id"],
                     "operation_id": operation, "revision_sha256": "a" * 64, "host_id": node["host_id"],
                     "source_operation": str(UUID(int=1)), "enabled": False,
                     "expires_at_ms": int(time.time() * 1000) + 240_000}
            write(gate.inbox / f"{operation}.execute.json", {
                "type": "fleet.operation.request", **{key: scope[key] for key in
                    ("account_id", "pilot_id", "operation_id", "revision_sha256")},
                "command": {"kind": "execute", "manifest": json.dumps(scope), "assertion": {}},
            })

        def work(_gate, path):
            operation = UUID(path.name.split(".")[0])
            started[operation.int - 2].set()
            release.wait(5)

        original = Gate
        def local_gate(*args, **kwargs):
            return original(*args, **kwargs, verify_paths=False)

        workers = {}
        with patch.object(Gate, "process_inbox", work), patch("fleet_gate.Gate", side_effect=local_gate):
            try:
                gate.dispatch_urgent_inbox(workers)
                self.assertEqual(len(workers), 2)
                self.assertTrue(all(event.wait(2) for event in started))
            finally:
                release.set()
                for worker, _ in workers.values():
                    worker.join(2)

    def test_urgent_startup_failure_still_drains_inbox(self):
        gate = Gate.__new__(Gate)
        gate.inbox = self.private
        request = self.private / "request.json"
        write(request, {})
        gate.recover_off_startup = Mock(side_effect=[ValueError, True])
        gate.dispatch_urgent_inbox = Mock()
        gate.recover_internet = Mock()
        with (patch("fleet_gate.time.sleep", side_effect=[None, KeyboardInterrupt]), patch("builtins.print") as logs,
              self.assertRaises(KeyboardInterrupt)):
            gate.serve_internet_off()
        self.assertEqual(gate.recover_off_startup.call_count, 2)
        self.assertEqual(gate.dispatch_urgent_inbox.call_count, 2)
        self.assertFalse(json.loads(logs.call_args.args[0])["healthy"])

    def test_single_node_removal_resumes_after_fence_or_apply_failure(self):
        node, _ = self.mixed_launch()
        operation = self.private / self.transport.guard.caller
        operation.mkdir()
        gate = Gate.__new__(Gate)
        gate.private = self.private
        gate.config = {"passkeys": "fixture"}
        gate.emit = Mock()
        gate.hook = Mock(side_effect=KeyboardInterrupt)
        gate.environment = Mock(return_value={})
        gate.controller_instance_gone = Mock(return_value=False)
        gate.controller_instance_stopped = Mock(return_value=False)
        gate.runtime = Mock()
        gate.plan_node_removal = Mock(return_value={"plan_sha256": "b" * 64})
        exact = json.dumps({"format": "paperplanes.fleet.node-removal.v1", "operation_id": operation.name,
            "revision_sha256": "a" * 64, "expires_at_ms": 9_999_999_999_999, "node": node, "plan_sha256": "c" * 64,
            "state_lineage": self.transport.deployment["fleet_identity"]})
        write(operation / "prepared.json", exact)
        write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
        write(operation / "before.tfvars.json", {"deployment": {}})
        write(operation / "reduced.tfvars.json", {"deployment": {"fleet_active_nodes": ["n01"]}})
        frame = {"revision_sha256": "a" * 64, "command": {"manifest": exact, "assertion": {}}}
        with patch("fleet_gate.run") as verify:
            with self.assertRaises(KeyboardInterrupt):
                gate.execute_node_removal(frame, operation, exact)
            gate.runtime.assert_not_called()
            self.assertTrue((operation / "removal-dispatch.json").exists())
            gate.hook = Mock()
            gate.runtime.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                gate.execute_node_removal(frame, operation, exact)
            self.assertIn("--dispatch", gate.runtime.call_args.args)
            gate.controller_instance_gone.return_value = True
            gate.runtime.side_effect = None
            gate.runtime.return_value = json.dumps({"removed_node": "n02", "state_lineage": self.transport.deployment["fleet_identity"]})
            gate.execute_node_removal(frame, operation, exact)
            self.assertEqual(gate.active_fleet(), ["n01"])
            assert gate.runtime.call_count == 2
            gate.execute_node_removal(frame, operation, exact)
            self.assertEqual(gate.runtime.call_count, 2)
            verify.assert_called_once()

    def test_reduced_retry_hands_real_preflight_the_recorded_membership(self):
        from fleet_gate import digest

        removed, _ = self.mixed_launch()
        config_deployment = deepcopy(self.transport.deployment)
        config_deployment["host_count"] = 3
        config_deployment["additional_nodes"]["n03"] = deepcopy(config_deployment["additional_nodes"]["n02"])
        config = {"deployment": config_deployment, "passkeys": "fixture"}
        gate = Gate.__new__(Gate)
        gate.config, gate.private = config, self.private / "private"
        gate.private.mkdir()
        operation = gate.private / self.transport.guard.caller
        operation.mkdir()
        pinned = {"deployment": config_deployment}
        write(operation / "deployment.tfvars.json", pinned)
        exact = json.dumps({"plan_sha256": "a" * 64})
        write(operation / "dispatch.json", digest(exact))
        removal = gate.private / str(UUID(int=3))
        removal.mkdir()
        removal_exact = json.dumps({"node": removed})
        approval = digest(removal_exact)
        write(removal / "prepared.json", removal_exact)
        write(removal / "removal-dispatch.json", approval)
        write(removal / "removal-complete.json", {"approval": approval})
        active = ["n01", "n03"]
        write(removal / "reduced.tfvars.json", {"deployment": {"fleet_active_nodes": active}})
        write(gate.private / "fleet-membership.json",
              {"operation_id": removal.name, "approval": approval, "active_nodes": active})
        host = Host.__new__(Host)
        host.gate, host.deployment = config, config_deployment
        host.check_offerings, host.check_quota, host.trust = Mock(), Mock(), Mock()
        gate.environment = Mock(return_value={})
        gate.approved_apply_environment = Mock(return_value={})

        def terraform(_env, action, *args):
            if action == "plan":
                Path(args[-1].removeprefix("-out=")).write_bytes(b"saved retry")
            else:
                return "{}"

        gate.terraform = terraform
        gate.runtime = Mock(side_effect=[json.dumps({"nodes": [{"node_id": "n03", "replaces": None}]}), ""])
        gate.hook = lambda action, path: host.preflight(read(path))
        with (patch("fleet_host.STATE", self.private), patch("fleet_host.check_delegation"),
              patch("fleet_host.zone_report"), patch("fleet_launch.launch_scope", return_value="approved"),
              patch("aws_guard.AwsGuard")):
            gate.retry_fleet_apply({"operation_id": operation.name}, operation, exact)
            host.check_quota.assert_called_once_with(pending=["n03"])
            retry = read(operation / "retry-preflight.json")
            retry["deployment"]["fleet_active_nodes"] = ["n01", "n02", "n03"]
            with self.assertRaises(ValueError):
                host.preflight(retry)
        self.assertEqual(read(operation / "apply-complete.json"), digest(exact))

    def test_dispatched_removal_with_unreachable_drain_can_be_reapproved(self):
        node, _ = self.mixed_launch()
        operation = self.private / self.transport.guard.caller
        operation.mkdir()
        gate = Gate.__new__(Gate)
        gate.private = self.private
        gate.config = {"passkeys": "fixture"}
        gate.emit = Mock()
        gate.hook = Mock(side_effect=KeyboardInterrupt)
        gate.environment = Mock(return_value={})
        gate.controller_instance_gone = Mock(return_value=False)
        gate.controller_instance_stopped = Mock(return_value=False)
        gate.runtime = Mock()
        gate.plan_node_removal = Mock(return_value={"plan_sha256": "b" * 64})
        exact = json.dumps({"format": "paperplanes.fleet.node-removal.v1", "operation_id": operation.name,
            "revision_sha256": "a" * 64, "expires_at_ms": 9_999_999_999_999, "node": node, "plan_sha256": "c" * 64,
            "state_lineage": self.transport.deployment["fleet_identity"]})
        write(operation / "prepared.json", exact)
        write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
        write(operation / "before.tfvars.json", {"deployment": {}})
        write(operation / "reduced.tfvars.json", {"deployment": {"fleet_active_nodes": ["n01"]}})
        frame = {"revision_sha256": "a" * 64, "command": {"manifest": exact, "assertion": {}}}
        with patch("fleet_gate.run") as verify:
            with self.assertRaises(KeyboardInterrupt):
                gate.execute_node_removal(frame, operation, exact)
            gate.runtime.assert_not_called()
            self.assertTrue((operation / "removal-dispatch.json").exists())
            gate.hook = Mock(side_effect=TimeoutError)
            gate.execute_node_removal(frame, operation, exact)
            self.assertTrue((operation / "removal-unreachable.json").exists())
            self.assertEqual(gate.emit.call_args.kwargs["reason"], "node_unreachable_before_destroy")
            gate.runtime.assert_not_called()

    def test_node_removal_recovery_matrix_keeps_the_original_scope(self):
        from fleet_gate import digest

        node, _ = self.mixed_launch()
        lineage = self.transport.deployment["fleet_identity"]
        disrupted = [
            (checkpoint, False, "running", failure, cancel)
            for checkpoint, failure in (("after dispatch", "drain"), ("during fence", "fence"),
                                        ("during drain", None))
            for cancel in (False, True) if failure or cancel
        ]
        resumed = [
            (checkpoint, force, state, None, cancel)
            for checkpoint, force, state in (("after stop", True, "stopped"),
                ("mid-destroy", False, "missing"), ("mid-destroy", True, "stopped"),
                ("after destroy before receipt", False, "missing"),
                ("after receipt before membership", False, "missing"))
            for cancel in (False, True)
        ]
        states = disrupted + resumed
        for count, (checkpoint, force, instance_state, failure, cancel) in enumerate(states, 1):
            with self.subTest(checkpoint=checkpoint, force=force, cancel=cancel):
                base = self.private / f"recovery-{count}"
                base.mkdir()
                operation = base / str(UUID(int=count))
                operation.mkdir()
                gate = Gate.__new__(Gate)
                gate.private = base
                gate.config = {"passkeys": "fixture"}
                gate.emit = Mock()
                gate.environment = Mock(return_value={})
                gate.controller_instance_gone = Mock(return_value=instance_state == "missing")
                gate.controller_instance_stopped = Mock(return_value=instance_state == "stopped")
                gate.stop_removed_node = Mock()
                gate.plan_node_removal = Mock(return_value={"plan_sha256": "b" * 64})
                result = {"removed_node": node["node_id"], "state_lineage": lineage}
                gate.runtime = Mock(return_value=json.dumps(result))

                def hook(action, _path):
                    if action == ("drain-check" if failure == "drain" else "teardown-fence-begin") and failure:
                        raise TimeoutError

                gate.hook = Mock(side_effect=hook)
                exact = json.dumps({"format": "paperplanes.fleet.node-removal.v1", "operation_id": operation.name,
                    "revision_sha256": "a" * 64, "expires_at_ms": 1, "node": node, "plan_sha256": "c" * 64,
                    "state_lineage": lineage, **({"force_stop": True} if force else {})})
                approval = digest(exact)
                started = checkpoint in {"mid-destroy", "after destroy before receipt", "after receipt before membership"}
                write(operation / "prepared.json", exact)
                write(operation / "receipt.json", {"instance_id": "i-0123456789abcdef0"})
                write(operation / "before.tfvars.json", {"deployment": {}})
                write(operation / "reduced.tfvars.json", {"deployment": {"fleet_active_nodes": ["n01"]}})
                write(operation / "removal-dispatch.json", approval)
                write(operation / "removal-stage.json", {"approval": approval, "destroy_started": started})
                if checkpoint == "after receipt before membership":
                    write(operation / "removal-complete.json", {"approval": approval, "result": result})
                frame = {"operation_id": operation.name, "revision_sha256": "a" * 64,
                         "command": {"manifest": exact, "assertion": {}}}
                if cancel:
                    gate.cancel_node_removal({**frame, "command": {"manifest_sha256": approval}}, operation)
                    self.assertEqual(gate.emit.call_args.kwargs["reason"],
                                     "node_destroy_started" if started else "node_removal_cancelled")
                gate.execute_node_removal(frame, operation, exact)
                if failure or cancel and not started:
                    self.assertIsNone(gate.active_fleet())
                    gate.runtime.assert_not_called()
                    self.assertEqual(gate.emit.call_args.kwargs["reason"],
                                     "node_removal_cancelled" if cancel else "node_unreachable_before_destroy")
                else:
                    self.assertEqual(gate.active_fleet(), ["n01"])
                    self.assertEqual(gate.emit.call_args.args[1], "verified")
                    self.assertEqual(gate.runtime.call_count, 0 if checkpoint == "after receipt before membership" else 1)
                    if gate.runtime.called:
                        self.assertEqual(gate.runtime.call_args.args[-2:], ("--dispatch", operation / "removal-dispatch.json"))
                gate.stop_removed_node.assert_not_called()

    def test_specialized_execute_waits_for_source_reconcile_and_then_restores_approval(self):
        base = self.private / "manager"
        (base / "inbox").mkdir(parents=True)
        config = {"account_id": "fixture", "pilot_id": str(UUID(int=1)), "module_commit": "a" * 40,
                  "host_id": "fixture", "deployment": {"contract_version": 2}}
        for num, format_name in enumerate(("paperplanes.fleet.node-removal.v1", "paperplanes.sandbox-internet.v1"), 2):
            with self.subTest(format=format_name):
                gate = Gate(config, base, verify_paths=False)
                operation = gate.private / str(UUID(int=num))
                operation.mkdir(parents=True)
                frame = {"operation_id": operation.name, "revision_sha256": "a" * 64}
                exact = json.dumps({"format": format_name, "enabled": True})
                write(operation / "prepared.json", exact)
                gate.save_progress({**frame, "phase": "prepared", "sequence": 2, "manifest": exact})
                gate.save_progress({"operation_id": config["pilot_id"], "revision_sha256": "b" * 64,
                                    "phase": "applying", "sequence": 8})
                request = {**frame, "command": {"kind": "execute", "manifest": exact, "assertion": {}}}
                gate.execute = Mock(return_value=True)
                self.assertFalse(gate.step(request))
                gate.execute.assert_not_called()
                gate.save_progress({**gate.current, "phase": "recovery_required"})
                self.assertTrue(gate.step(request))
                gate.execute.assert_called_once_with(request, operation)

    def test_reduction_completes_the_apply_only_if_survivors_need_no_work(self):
        from fleet_gate import digest

        base = self.private / "completion"
        base.mkdir()
        source = base / str(UUID(int=1))
        source.mkdir()
        gate = Gate.__new__(Gate)
        gate.private = base
        gate.environment = Mock(return_value={})
        gate.active_fleet_tfvars = Mock(return_value=(source / "active.tfvars.json", ["--active-node", "n01"]))
        exact = json.dumps({"plan_sha256": "a" * 64})
        write(source / "prepared.json", exact)
        write(source / "dispatch.json", digest(exact))
        gate.terraform = lambda _env, *args: Path(args[-1].removeprefix("-out=")).write_bytes(b"residual")
        gate.runtime = Mock(side_effect=[json.dumps({"nodes": [{"node_id": "n03"}]}), json.dumps({"nodes": []})])
        self.assertFalse(gate.finish_reduced_apply(source.name))
        self.assertFalse((source / "apply-complete.json").exists())
        self.assertTrue(gate.finish_reduced_apply(source.name))
        self.assertEqual(read(source / "apply-complete.json"), digest(exact))

    def test_approved_force_removal_confirms_stop_before_destroy(self):
        node, _ = self.mixed_launch()
        operation = self.private / self.transport.guard.caller
        operation.mkdir()
        gate = Gate.__new__(Gate)
        gate.private = self.private
        gate.config = {"passkeys": "fixture"}
        gate.emit = Mock()
        gate.hook = Mock()
        gate.environment = Mock(return_value={})
        gate.controller_instance_gone = Mock(return_value=False)
        gate.controller_instance_stopped = Mock(return_value=False)
        lineage = self.transport.deployment["fleet_identity"]
        instance = "i-0123456789abcdef0"
        gate.state_version = Mock(return_value=(lineage, 5))
        gate.controller_instance_state = Mock(return_value="running")
        transport = Mock()
        gate.aws_transport = Mock(return_value=transport)
        exact = json.dumps({"format": "paperplanes.fleet.node-removal.v1", "operation_id": operation.name,
            "revision_sha256": "a" * 64, "expires_at_ms": 9_999_999_999_999, "node": node, "plan_sha256": "c" * 64,
            "state_lineage": lineage, "state_serial": 5, "force_stop": True,
            "delete_targets": [{"address": node["address"], "id": instance}]})
        write(operation / "prepared.json", exact)
        write(operation / "receipt.json", {"instance_id": instance})
        write(operation / "before.tfvars.json", {"deployment": {}})
        write(operation / "reduced.tfvars.json", {"deployment": {"fleet_active_nodes": ["n01"]}})
        gate.plan_node_removal = Mock(return_value={"plan_sha256": "c" * 64})
        gate.runtime = Mock(return_value=json.dumps({"removed_node": node["node_id"], "state_lineage": lineage}))
        gate.aws = Mock()
        frame = {"revision_sha256": "a" * 64, "command": {"manifest": exact, "assertion": {}}}
        with patch("fleet_gate.run") as verify:
            with self.assertRaisesRegex(ValueError, "has not confirmed"):
                gate.execute_node_removal(frame, operation, exact)
            verify.assert_called_once()
            transport.stop_approved_fleet_node.assert_called_once_with(instance, node["node_id"])
            gate.runtime.assert_not_called()
            gate.hook.assert_not_called()
            gate.controller_instance_stopped.return_value = True
            gate.execute_node_removal(frame, operation, exact)
            gate.runtime.assert_called_once()
            transport.stop_approved_fleet_node.assert_called_once()

    def test_force_stop_request_is_scoped_to_the_approved_node(self):
        node, _ = self.mixed_launch()
        transport = self.transport
        transport.phase = "teardown"
        transport.config["aws_transport"]["teardown"] = ["ec2:StopInstances"]
        instance = "i-0123456789abcdef0"
        with self.assertRaises(GuardDenied):
            transport.query("ec2", "StopInstances", "2016-11-15", **{"InstanceId.1": instance, "Force": "true"})
        self.upstream.assert_not_called()
        transport.validate_ssm_instance = Mock()
        self.upstream.return_value = (200, {}, (
            f"<StopInstancesResponse><instancesSet><item><instanceId>{instance}</instanceId>"
            "<currentState><name>stopping</name></currentState></item></instancesSet></StopInstancesResponse>"
        ).encode())
        transport.stop_approved_fleet_node(instance, node["node_id"])
        transport.validate_ssm_instance.assert_called_once_with(instance, node["node_id"])
        self.assertEqual(parse_qs(self.upstream.call_args.args[6].decode())["Force"], ["true"])
        self.assertIsNone(transport.force_stop_scope)

    def test_off_prepare_and_execute_while_the_standard_gate_is_applying(self):
        node, _ = self.mixed_launch()
        source = self.transport.guard.caller
        operation = "10000000-0000-4000-8000-000000000001"
        base = self.private / "manager"
        inbox = base / "inbox"
        handoff = base / "private" / source / node["node_id"]
        inbox.mkdir(parents=True)
        handoff.mkdir(parents=True)
        config = {"deployment": self.transport.deployment, "module_commit": "a" * 40, "host_id": node["host_id"],
                  "account_id": "fixture", "pilot_id": source, "sandbox_internet_toggle": True, "passkeys": "fixture"}
        regular = Gate(config, base, verify_paths=False)
        urgent = Gate(config, base, verify_paths=False, urgent_off=True)
        regular.save_progress({"operation_id": source, "revision_sha256": "a" * 64, "phase": "applying", "sequence": 8})
        write(handoff / "handoff.json", {"node_id": node["node_id"], "pilot_host_id": node["host_id"],
                                        "network": {"managed_guest_egress": True}})
        write(handoff / "verify-progress.json", {"smoke": True})
        revision = json.dumps({"sandbox_internet_change": {"source_operation": source, "host_id": node["host_id"],
            "enabled": False, "expires_at_ms": int(time.time() * 1000) + 240_000}})
        frame = {"type": "fleet.operation.request", "account_id": "fixture", "pilot_id": source, "operation_id": operation,
                 "revision_sha256": hashlib.sha256(revision.encode()).hexdigest()}
        prepare = inbox / f"{operation}.prepare.json"
        write(prepare, {**frame, "command": {"kind": "prepare", "action": "apply", "revision": 1, "revision_json": revision}})
        regular.process_inbox(prepare)
        self.assertTrue(prepare.exists())
        urgent.process_inbox(prepare)
        self.assertFalse(prepare.exists())
        exact = read(base / "private" / operation / "prepared.json")
        execute = inbox / f"{operation}.execute.json"
        write(execute, {**frame, "command": {"kind": "execute", "manifest": exact, "assertion": {}}})
        urgent.hook = Mock()
        with patch("fleet_gate.run"):
            urgent.process_inbox(execute)
        urgent.hook.assert_called_once_with("internet-apply", base / "private" / operation / "internet-request.json")
        self.assertEqual(read(urgent.progress)["phase"], "verified")
        self.assertEqual(read(regular.progress)["phase"], "applying")

    def test_fleet_internet_preparation_binds_and_keeps_a_journal_per_node(self):
        self.mixed_launch()
        nodes = ordered_nodes(self.transport.deployment)
        source = self.private / self.transport.guard.caller
        source.mkdir()
        gate = Gate.__new__(Gate)
        gate.private = self.private
        gate.config = {"host_id": "legacy", "sandbox_internet_toggle": True, "deployment": self.transport.deployment}
        gate.emit = Mock()
        now = int(time.time() * 1000)
        for index, node in enumerate(nodes):
            directory = source / node["node_id"]
            directory.mkdir()
            write(directory / "handoff.json", {"node_id": node["node_id"], "pilot_host_id": node["host_id"],
                  "network": {"managed_guest_egress": True}})
            write(directory / "verify-progress.json", {"smoke": True})
            operation = self.private / f"30333333-aaaa-4aaa-8aaa-33333333333{index}"
            operation.mkdir()
            frame = {"account_id": "fixture", "pilot_id": source.name, "operation_id": operation.name,
                     "revision_sha256": "a" * 64}
            revision = {"sandbox_internet_change": {"source_operation": source.name, "host_id": node["host_id"],
                                                     "enabled": False, "expires_at_ms": now + 100_000}}
            gate.internet_plan(frame, operation, revision)
            exact = read(operation / "prepared.json")
            self.assertEqual(json.loads(exact)["host_id"], node["host_id"])
            write(operation / "internet-dispatch.json", hashlib.sha256(exact.encode()).hexdigest())
            journal, work = gate.internet_work(frame, operation, exact)
            self.assertEqual(journal, directory / "internet-work.json")
            self.assertEqual(work["generation"], 1)

    def test_fleet_retries_share_reservation_across_racing_workers_and_restart(self):
        node, request = self.mixed_launch()
        transport = self.transport
        private = self.private / "private"
        private.mkdir()
        (self.private / "inbox").mkdir()
        transport.guard.private = private
        write(self.private / "progress.json", {"operation_id": transport.guard.caller,
              "revision_sha256": "c" * 64, "sequence": 2, "phase": "applying"})
        node_progress = self.private / "node-progress.json"
        saved = {"active": None, "approvals": {}}
        generation = 0
        barrier = Barrier(2, timeout=3)
        lock = Lock()

        def read_control(_):
            with lock:
                return deepcopy(saved), generation

        def write_control(_name, ledger, etag):
            nonlocal generation
            if etag == 0:
                barrier.wait()
            with lock:
                if etag != generation:
                    raise GuardDenied("resource", "racing conditional write")
                saved.update(deepcopy(ledger))
                generation += 1

        transport.read_control = read_control
        transport.write_control = write_control
        failures = []

        def reserve(event):
            try:
                FleetLaunch(transport, transport.launch_approval, node, request).reserve({"event_id": event})
            except Exception as error:
                failures.append(error)

        workers = [Thread(target=reserve, args=(f"worker-{index}",)) for index in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(generation, 1)
        self.assertEqual(read(node_progress)["nodes"], [{"node_id": "n02", "sequence": 1, "phase": "launching"}])

        # A new transport after a lost EC2 response inherits only durable state.
        restarted = GuardedTransport(transport.config, private, "apply", transport.guard.caller, transport.session,
                                     launch_approval=transport.launch_approval, upstream=self.upstream)
        restarted.read_control = read_control
        restarted.write_control = write_control
        replay = FleetLaunch(restarted, restarted.launch_approval, node, {**request, "ClientToken": "new-provider-token"})
        replay.reserve({"event_id": "after-restart"})
        self.assertEqual(generation, 1)
        replay.record("i-0123456789abcdef0")
        replay.record("i-0123456789abcdef0")
        self.assertEqual(generation, 2)
        self.assertEqual(read(node_progress)["nodes"], [{"node_id": "n02", "sequence": 2, "phase": "enrolling"}])
        self.assertEqual(saved["fleet"][transport.guard.caller]["n02"]["instance_id"], "i-0123456789abcdef0")
        with self.assertRaisesRegex(GuardDenied, "missing from live inventory"):
            replay.reserve({"event_id": "missing-confirmed-instance"})
        saved["fleet"][transport.guard.caller]["n02"]["reservation_expires_at_ms"] = 0
        with self.assertRaisesRegex(GuardDenied, "reservation expired"):
            replay.reserve({"event_id": "replay-after-expiry"}, {"n02"})
        with self.assertRaises(GuardDenied):
            replay.record("i-0123456789abcdef1")
        with self.assertRaises(GuardDenied):
            FleetLaunch(restarted, restarted.launch_approval, node, {**request, "UserData": "changed"}).reserve({"event_id": "changed"})

    def test_fleet_launch_replays_the_same_aws_token_after_lost_launch_response(self):
        node, request = self.mixed_launch()
        transport = self.transport
        ledger = {"active": None, "approvals": {}}
        launches = []
        instance_id = "i-0123456789abcdef0"

        def upstream(_service, _region, _credentials, _method, _target, _headers, body):
            fields = parse_qs(body.decode())
            if fields["Action"] == ["DescribeInstances"]:
                row = (f"<item><instanceId>{instance_id}</instanceId><instanceType>{node['instance_type']}</instanceType>"
                       f"<imageId>{node['ami_id']}</imageId><clientToken>{launches[0]}</clientToken>"
                       f"<placement><availabilityZone>{node['zone']}</availabilityZone></placement>"
                       f"<tagSet><item><key>PaperplanesNode</key><value>n02</value></item>"
                       f"<item><key>PaperplanesHost</key><value>{node['host_id']}</value></item></tagSet></item>") if launches else ""
                return 200, {}, ("<DescribeInstancesResponse><reservationSet><item><instancesSet>" + row
                                 + "</instancesSet></item></reservationSet></DescribeInstancesResponse>").encode()
            launches.append(fields["ClientToken"][0])
            if len(launches) == 1:
                raise OSError("EC2 accepted the request before the connection closed")
            return 200, {}, (f"<RunInstancesResponse><instancesSet><item><instanceId>{instance_id}</instanceId>"
                             "</item></instancesSet></RunInstancesResponse>").encode()

        self.upstream.side_effect = upstream
        transport.read_control = lambda _name: (deepcopy(ledger), "etag")
        transport.write_control = lambda _name, value, _etag: ledger.update(deepcopy(value))
        with self.assertRaisesRegex(OSError, "accepted"):
            transport.dispatch("ec2", "POST", "/", {}, urlencode(request).encode())
        self.assertNotIn("instance_id", ledger["fleet"][transport.guard.caller]["n02"])
        status, _, _ = transport.dispatch("ec2", "POST", "/", {}, urlencode(request | {"ClientToken": "different"}).encode())
        self.assertEqual(status, 200)
        self.assertEqual(launches, [launches[0], launches[0]])
        self.assertEqual(ledger["fleet"][transport.guard.caller]["n02"]["instance_id"], instance_id)

    def test_fleet_preflight_includes_all_vcpus_and_each_types_zone(self):
        self.mixed_launch()
        host = Host.__new__(Host)
        host.deployment = self.transport.deployment
        present = {
            "describe-instance-types": {"InstanceTypes": [
                {"InstanceType": "c8i.2xlarge", "SupportedUsageClasses": ["on-demand"], "VCpuInfo": {"DefaultVCpus": 8}},
                {"InstanceType": "c7i.metal-24xl", "SupportedUsageClasses": ["on-demand"], "VCpuInfo": {"DefaultVCpus": 96}},
            ]},
            "describe-availability-zones": {"AvailabilityZones": [{"ZoneName": "us-east-2a"}, {"ZoneName": "us-east-2b"}]},
            "describe-instance-type-offerings": {"InstanceTypeOfferings": [
                {"InstanceType": "c8i.2xlarge", "Location": "us-east-2a"},
                {"InstanceType": "c7i.metal-24xl", "Location": "us-east-2b"},
            ]},
            "describe-instances": {"Reservations": [{"Instances": [
                {"InstanceType": "t3.small", "CpuOptions": {"CoreCount": 1, "ThreadsPerCore": 2}},
            ]}]},
        }
        host.aws = Mock(side_effect=lambda _service, action, *_args: present[action])
        with self.assertRaisesRegex(ValueError, "assigned zone"):
            host.check_offerings()
        present["describe-instance-type-offerings"]["InstanceTypeOfferings"][1]["Location"] = "us-east-2a"
        host.check_offerings()
        with self.assertRaisesRegex(VcpuQuotaExceeded, "104 vCPUs required, 103 available"):
            host.check_quota(lambda _: 105)
        self.assertEqual(host.check_quota(lambda _: 106), "104 vCPUs required, 104 available")

    def test_hostless_teardown_keeps_an_unconfirmed_launch_reservation(self):
        transport = self.transport
        transport.read_control = Mock(return_value=({"active": {"approval_sha256": "b" * 64}}, '"etag"'))
        transport.write_control = Mock()
        for receipt in (None, "i-0123456789abcdef0"):
            with self.assertRaisesRegex(GuardDenied, "does not match"):
                transport.release_launch(receipt)
        transport.write_control.assert_not_called()

    def test_lost_launch_reservation_response_preserves_the_approval_and_releases_the_slot(self):
        transport = self.transport
        request = self.launch_request()
        consumed = transport.session
        saved = {"active": None, "approvals": {}}
        lost = True

        def write_reservation(_name, value, _etag):
            nonlocal lost
            saved.update(deepcopy(value))
            if saved["active"] and lost:
                lost = False
                raise OSError("S3 committed without replying")

        def upstream(_service, _region, _credentials, _method, _target, _headers, body):
            if parse_qs(body.decode())["Action"] == ["DescribeInstances"]:
                return 200, {}, b"<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"
            return 200, {}, (b"<RunInstancesResponse><instancesSet><item><instanceId>i-0123456789abcdef0</instanceId>"
                             b"</item></instancesSet></RunInstancesResponse>")

        transport.read_control = Mock(side_effect=lambda _name: (deepcopy(saved), '"reserved"' if saved["active"] else '"empty"'))
        transport.write_control = Mock(side_effect=write_reservation)
        self.upstream.side_effect = upstream
        with self.assertRaisesRegex(OSError, "S3 committed"):
            transport.dispatch("ec2", "POST", "/", {}, urlencode(request).encode())
        self.assertIsNone(saved["active"])
        self.assertIn(consumed, saved["approvals"])
        transport.write_control.assert_called_with("launch", saved, '"reserved"')
        with self.assertRaisesRegex(GuardDenied, "already has a launch reservation"):
            transport.dispatch("ec2", "POST", "/", {}, urlencode(request).encode())
        self.assertEqual([parse_qs(call.args[6].decode())["Action"][0] for call in self.upstream.call_args_list],
                         ["DescribeInstances", "DescribeInstances"])
        transport.session = "c" * 64
        status, _, _ = transport.dispatch("ec2", "POST", "/", {}, urlencode(request | {"ClientToken": "fresh"}).encode())
        self.assertEqual(status, 200)
        self.assertEqual(saved["active"]["instance_id"], "i-0123456789abcdef0")
        self.assertIn(consumed, saved["approvals"])

    def test_competing_launch_cannot_roll_back_the_dispatched_event(self):
        transport = self.transport
        request = {key: str(value) for key, value in self.launch_request().items()}
        transport.query = Mock(return_value=(200, ElementTree.fromstring("<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>")))
        transport.consume_mutation = Mock()
        host = "i-0123456789abcdef0"
        response = (200, {}, f"<RunInstancesResponse><instancesSet><item><instanceId>{host}</instanceId>"
                             "</item></instancesSet></RunInstancesResponse>".encode())
        rng = Random(747)
        schedules = [(loses_at, hostless_first) for loses_at in ("dispatch", "confirmation", "teardown")
                     for hostless_first in (True, False)] * 3
        rng.shuffle(schedules)

        for loses_at, hostless_first in schedules:
            with self.subTest(loses_at=loses_at, hostless_first=hostless_first):
                saved, revision = {"active": None, "approvals": {}}, 0
                writes = []

                def write_reservation(_name, replacement, etag):
                    nonlocal saved, revision
                    if etag != str(revision):
                        raise GuardDenied("resource", "the reservation changed")
                    saved = deepcopy(replacement)
                    revision += 1
                    writes.append(saved)

                transport.read_control = Mock(side_effect=lambda _name: (deepcopy(saved), str(revision)))
                transport.write_control = Mock(side_effect=write_reservation)
                contenders = [transport.authorize_launch(request), transport.authorize_launch(request)]
                rng.shuffle(contenders)
                (winning_reserve, confirm), (losing_reserve, _) = contenders
                transport.guard.deliver.reset_mock()
                self.upstream.reset_mock()

                def submit(reserve):
                    return transport.forward("ec2", "RunInstances", {}, "POST", "/", {}, urlencode(request).encode(),
                                             before_dispatch=reserve)

                def lose():
                    original = deepcopy(saved)
                    with self.assertRaisesRegex(GuardDenied, "reservation changed"):
                        submit(losing_reserve)
                    self.assertEqual(saved, original)

                def dispatched(*_args):
                    self.assertIsNotNone(saved["active"])
                    if hostless_first:
                        with self.assertRaisesRegex(GuardDenied, "does not match"):
                            transport.release_launch(None)
                    if loses_at == "dispatch":
                        lose()  # The AWS call has started, but S3 still has no instance ID.
                    return response

                self.upstream.side_effect = dispatched
                status, _, body = submit(winning_reserve)
                winning_id = saved["active"]["event_id"]
                self.assertEqual(UUID(winning_id).version, 4)
                confirm(status, body)
                if loses_at == "confirmation":
                    lose()
                self.assertEqual(saved["active"]["instance_id"], host)
                transport.release_launch(host)
                if loses_at == "teardown":
                    lose()
                self.assertIsNone(saved["active"])
                self.assertEqual(saved["approvals"][transport.session]["event_id"], winning_id)
                self.assertEqual(len(writes), 3)
                self.upstream.assert_called_once()
                intents = [event["event_id"] for sent in transport.guard.deliver.call_args_list
                           for event in sent.args[0] if event["phase"] == "intent"]
                self.assertEqual(len(set(intents)), 2)
                self.assertIn(winning_id, intents)

    def test_launch_expiring_after_reservation_and_intent_never_reaches_ec2(self):
        transport = self.transport
        request = self.launch_request()
        transport.launch_approval["expires_at_ms"] = 2000
        now = 1.0
        saved = {"active": None, "approvals": {}}

        def reserve(_name, value, _etag):
            nonlocal now
            saved.update(deepcopy(value))
            if saved["active"]:
                self.assertEqual(transport.guard.deliver.call_args.args[0][0]["phase"], "intent")
                now = 3.0

        transport.read_control = Mock(side_effect=lambda _name: (deepcopy(saved), '"etag"'))
        transport.write_control = Mock(side_effect=reserve)
        self.upstream.return_value = (200, {}, b"<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>")
        with patch("aws_transport.time.time", side_effect=lambda: now):
            with self.assertRaisesRegex(GuardDenied, "expired before EC2 dispatch"):
                transport.dispatch("ec2", "POST", "/", {}, urlencode(request).encode())
        self.assertEqual([parse_qs(call.args[6].decode())["Action"][0] for call in self.upstream.call_args_list], ["DescribeInstances"])
        self.assertIsNone(saved["active"])
        self.assertIn(transport.session, saved["approvals"])
        event, = transport.guard.deliver.call_args.args[0]
        self.assertEqual((event["op"], event["result"]), ("ec2:RunInstances", "not_dispatched"))

    def test_approved_market_enforces_spot_type_and_interruption_behavior(self):
        transport = self.transport
        request = self.launch_request()
        market = {"InstanceMarketOptions.MarketType": "spot",
                  "InstanceMarketOptions.SpotOptions.InstanceInterruptionBehavior": "terminate",
                  "InstanceMarketOptions.SpotOptions.SpotInstanceType": "one-time"}

        def launch(fields):
            return transport.dispatch("ec2", "POST", "/", {}, urlencode(fields).encode())

        with self.assertRaisesRegex(GuardDenied, "approved market"):
            launch(request | market)
        transport.deployment["purchase"] = "spot"
        for fields in ({}, {"InstanceMarketOptions.MarketType": "spot"},
                       market | {"InstanceMarketOptions.SpotOptions.SpotInstanceType": "persistent"},
                       market | {"InstanceMarketOptions.SpotOptions.InstanceInterruptionBehavior": "stop"},
                       market | {"InstanceMarketOptions.SpotOptions.MaxPrice": "10"}):
            with self.assertRaisesRegex(GuardDenied, "approved market"):
                launch(request | fields)
        self.upstream.assert_not_called()
        transport.read_control = Mock(return_value=({"active": None, "approvals": {}}, '"etag"'))
        transport.write_control = Mock()
        self.upstream.side_effect = [(200, {}, b"<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"),
                                     (503, {}, b"<Response/>")]
        self.assertEqual(launch(request | market)[0], 503)
        self.assertEqual(parse_qs(self.upstream.call_args.args[6].decode())["InstanceMarketOptions.MarketType"], ["spot"])

    def test_planning_cannot_put_state_and_bootstrap_can_only_seed_once(self):
        transport = self.transport
        key = "/test-customer-state/installations/test/terraform.tfstate"
        for phase in ("plan", "bootstrap"):
            transport.config["aws_transport"][phase] = ["s3:PutObject"]
        transport.phase = "plan"
        with self.assertRaisesRegex(GuardDenied, "Planning can only write"):
            transport.dispatch("s3", "PUT", key, {}, b"replacement")
        self.upstream.assert_not_called()
        transport.phase = "bootstrap"
        for headers, content in (({}, b""), ({"if-none-match": "*"}, b"replacement")):
            with self.assertRaisesRegex(GuardDenied, "only initialize missing"):
                transport.dispatch("s3", "PUT", key, headers, content)
        with self.assertRaisesRegex(GuardDenied, "only initialize missing"):
            transport.dispatch("s3", "PUT", key + ".tflock", {"if-none-match": "*"}, b"")
        self.upstream.assert_not_called()
        transport.dispatch("s3", "PUT", key, {"if-none-match": "*"}, b"")
        self.upstream.assert_called_once()

    def test_ledger_compare_and_swap_is_only_available_to_the_controller_role(self):
        transport = self.transport
        controller_credentials = {"AccessKeyId": "controller-fixture"}
        transport.credential_source = Mock(return_value=controller_credentials)
        target = "/test-customer-state/installations/test/controller-launch.json"
        with self.assertRaisesRegex(GuardDenied, "different Terraform state"):
            transport.dispatch("s3", "GET", target, {}, b"")
        self.upstream.assert_not_called()
        self.upstream.side_effect = [
            (200, {"etag": '"0123456789abcdef"'}, b'{"active":null,"approvals":{}}'),
            (412, {}, b""),
        ]
        ledger, etag = transport.read_control("launch")
        with self.assertRaisesRegex(GuardDenied, "record changed"):
            transport.write_control("launch", {**ledger, "active": {"approval_sha256": "a" * 64}}, etag)
        self.assertEqual([call.args[2:5] for call in self.upstream.call_args_list], [
            (controller_credentials, "GET", target), (controller_credentials, "PUT", target),
        ])
        self.assertEqual(self.upstream.call_args.args[5]["if-match"], '"0123456789abcdef"')

    def test_failed_intent_delivery_refuses_the_mutation(self):
        self.transport.guard.deliver.side_effect = GuardDenied("audit_unavailable", "CloudWatch is unavailable")
        with self.assertRaisesRegex(GuardDenied, "CloudWatch"):
            self.transport.dispatch("ec2", "POST", "/", {}, b"Action=CreateVpc&CidrBlock=10.40.0.0%2F16")
        self.upstream.assert_not_called()

    def test_result_delivery_recovers_from_the_outbox_with_the_same_event_id(self):
        order = []

        def deliver(records):
            event = records[0]
            order.append(event)
            if event["phase"] == "result":
                raise GuardDenied("audit_unavailable", "CloudWatch is unavailable")

        self.transport.guard.deliver.side_effect = deliver
        self.upstream.side_effect = lambda *_: (order.append("AWS") or (200, {"x-amzn-requestid": "test-request-0001"}, b"{}"))
        self.transport.dispatch("ec2", "POST", "/", {}, b"Action=CreateVpc&CidrBlock=10.40.0.0%2F16")
        intent, dispatched, failed_result = order
        self.assertEqual((intent["phase"], dispatched, failed_result["phase"]), ("intent", "AWS", "result"))
        self.assertEqual(intent["event_id"], failed_result["event_id"])
        self.transport.guard.deliver.side_effect = None
        self.transport.guard.flush()
        self.assertEqual(self.transport.guard.deliver.call_args.args[0], [failed_result])
        self.assertEqual(failed_result["request_id"], "test-request-0001")
        self.upstream.assert_called_once()
        self.assertFalse(list((self.private / "aws-audit-outbox").glob("*.json")))

    def test_denial_survives_an_unavailable_audit_sink(self):
        del self.transport.guard.audit
        self.transport.guard.deliver.side_effect = GuardDenied("audit_unavailable", "CloudWatch is unavailable")
        with self.assertRaises(GuardDenied):
            self.transport.dispatch("ec2", "POST", "/", {}, b"Action=TerminateInstances")
        self.upstream.assert_not_called()
        self.transport.guard.deliver.side_effect = None
        self.transport.guard.flush()
        event, = self.transport.guard.deliver.call_args.args[0]
        self.assertEqual((event["phase"], event["guard_decision"], event["op"]), ("denial", "deny", "ec2:TerminateInstances"))
        denial = read(self.private / "aws-guard-denial.json")
        self.assertEqual(denial["action"], "ec2:TerminateInstances")

    def test_allowlisted_calls_report_safe_operation_scoped_aws_authorization_failures(self):
        denied = self.private / "aws-guard-denial.json"
        self.transport.config["aws_transport"]["apply"].append("servicequotas:GetServiceQuota")
        cases = [
            ("ec2", {}, b"<Response><Errors><Error><Code>UnauthorizedOperation</Code>"
                        b"<Message>RAW_PROVIDER_DETAIL</Message></Error></Errors></Response>", b"Action=DescribeInstances",
             {}, "DescribeInstances", "UnauthorizedOperation"),
            ("servicequotas", {}, b'{"__type":"com.amazonaws.servicequotas#AccessDeniedException","message":"RAW_PROVIDER_DETAIL"}',
             b'{"ServiceCode":"vpc","QuotaCode":"L-F678F1CE"}', {"x-amz-target": "ServiceQuotasV20190624.GetServiceQuota"},
             "GetServiceQuota", "AccessDeniedException"),
        ]
        for service, headers, response, body, request_headers, action, code in cases:
            with self.subTest(service=service):
                self.upstream.return_value = (400, headers, response)
                self.transport.dispatch(service, "POST", "/", request_headers, body)
                detail = read(denied)
                self.assertEqual(detail, {"operation_id": "test-console-id", "action": f"{service}:{action}",
                    "code": "aws_access_denied",
                    "message": f"AWS denied this request ({code}). Review the role and account policies."})
                self.assertNotIn("RAW_PROVIDER_DETAIL", encoded_denial := denied.read_text())
                self.transport.guard.caller = "controller"
                self.upstream.return_value = (403, {}, b"RAW_PROVIDER_DETAIL")
                self.transport.dispatch(service, "POST", "/", request_headers, body)
                self.assertEqual(denied.read_text(), encoded_denial)
                self.transport.guard.caller = "test-console-id"

    def test_expired_audit_history_is_quarantined_but_a_new_intent_must_be_acknowledged(self):
        guard = self.transport.guard
        event = guard.record("ec2:CreateVpc", "allow", result="response")
        event.update(event_id="00000000-0000-4000-8000-000000000001", phase="result", time_ms=1)
        with guard.audit_lock() as outbox:
            path = outbox / f"{event['event_id']}-result.json"
            write(path, event)
        guard.deliver.side_effect = [AuditExpired(), AuditExpired()]
        with self.assertRaisesRegex(GuardDenied, "retention window"):
            self.transport.dispatch("ec2", "POST", "/", {}, b"Action=CreateVpc&CidrBlock=10.40.0.0%2F16")
        self.upstream.assert_not_called()
        self.assertEqual(json.loads((self.private / "aws-audit-dead-letter" / path.name).read_text()), event)
        pending_intent, = outbox.glob("*-intent.json")
        event_id = UUID(pending_intent.name.removesuffix("-intent.json"))
        with self.assertRaisesRegex(ValueError, "Only historical"):
            guard.acknowledge_audit(event_id, "intent")
        os.utime(pending_intent, times=(1, 1))
        self.assertTrue(guard.acknowledge_audit(event_id, "intent").is_file())
        guard.deliver.side_effect = None
        self.transport.dispatch("ec2", "POST", "/", {}, b"Action=CreateVpc&CidrBlock=10.40.0.0%2F16")
        self.upstream.assert_called_once()

    def test_crash_after_intent_acknowledgement_leaves_a_pending_result(self):
        guard = self.transport.guard

        def crash_after_intent_removal(path, event):
            if event["phase"] == "result" and not (path.parent / f"{event['event_id']}-intent.json").exists():
                raise SystemExit("simulated crash after the intent left the outbox")
            write(path, event)

        with patch("aws_guard.write", side_effect=crash_after_intent_removal):
            with self.assertRaises(SystemExit):
                self.transport.dispatch("ec2", "POST", "/", {}, b"Action=CreateVpc&CidrBlock=10.40.0.0%2F16")
        self.upstream.assert_not_called()
        intent, = guard.deliver.call_args.args[0]
        result_path, = (self.private / "aws-audit-outbox").glob("*.json")
        pending = json.loads(result_path.read_text())
        self.assertEqual((pending["event_id"], pending["result"]), (intent["event_id"], "dispatch_pending"))
        with patch("aws_guard.time.time", return_value=(pending["time_ms"] + 120_001) / 1000):
            guard.flush()
        result, = guard.deliver.call_args.args[0]
        self.assertEqual((result["event_id"], result["result"]), (intent["event_id"], "response_unknown"))

    def test_slow_certificate_reservation_cannot_replay_a_live_event_as_abandoned(self):
        transport = self.transport
        transport.config["aws_transport"]["apply"].append("acm:RequestCertificate")
        transport.deployment["endpoint"] = {"mode": "public", "hostname": "runtime.example.com"}
        saved = {"arn": None}
        now = 1000.0
        reader = AwsGuard(transport.config, self.private, "replay")
        reader.deliver = transport.guard.deliver

        def write_record(_name, value, _etag):
            nonlocal now
            saved.clear()
            saved.update(value)
            if "requesting" in value:
                now += 121
                reader.flush()
                pending, = (self.private / "aws-audit-outbox").glob("*-result.json")
                self.assertEqual(json.loads(pending.read_text())["result"], "dispatch_pending")

        transport.read_control = Mock(side_effect=lambda _name: (saved.copy(), '"etag"'))
        transport.write_control = Mock(side_effect=write_record)
        certificate = "arn:aws:acm:us-east-2:123456789012:certificate/01234567-89ab-4cde-8fab-0123456789ab"
        self.upstream.return_value = (200, {"x-amzn-requestid": "test-request-0001"},
                                      json.dumps({"CertificateArn": certificate}).encode())
        request = {"DomainName": "runtime.example.com", "ValidationMethod": "DNS",
                   "Tags": [{"Key": "PaperplanesDeployment", "Value": "test"}]}
        with patch("aws_guard.time.time", side_effect=lambda: now):
            transport.dispatch("acm", "POST", "/", {"x-amz-target": "CertificateManager.RequestCertificate"},
                               json.dumps(request).encode())
        intent, result = [call.args[0][0] for call in reader.deliver.call_args_list]
        self.assertEqual([intent["phase"], result["phase"]], ["intent", "result"])
        self.assertEqual(intent["event_id"], result["event_id"])
        self.assertEqual(result["result"], "response")
        self.assertEqual(saved, {"arn": certificate})

    def test_acm_intent_failure_leaves_no_pending_issuance(self):
        transport = self.transport
        transport.config["aws_transport"]["apply"].append("acm:RequestCertificate")
        transport.deployment["endpoint"] = {"mode": "public", "hostname": "runtime.example.com"}
        transport.read_control = Mock(return_value=({"arn": None}, '"etag"'))
        transport.write_control = Mock()
        transport.guard.deliver.side_effect = GuardDenied("audit_unavailable", "CloudWatch is unavailable")
        request = {"DomainName": "runtime.example.com", "ValidationMethod": "DNS",
                   "Tags": [{"Key": "PaperplanesDeployment", "Value": "test"}]}
        with self.assertRaisesRegex(GuardDenied, "CloudWatch"):
            transport.dispatch("acm", "POST", "/", {"x-amz-target": "CertificateManager.RequestCertificate"},
                               json.dumps(request).encode())
        self.upstream.assert_not_called()
        transport.read_control.assert_not_called()
        transport.write_control.assert_not_called()

    def test_acm_reservation_with_a_lost_s3_response_is_cleared_by_matching_etag(self):
        transport = self.transport
        transport.config["aws_transport"]["apply"].append("acm:RequestCertificate")
        transport.deployment["endpoint"] = {"mode": "public", "hostname": "runtime.example.com"}
        saved = {"arn": None}

        def write_record(_name, value, _etag):
            saved.clear()
            saved.update(value)
            if "requesting" in value:
                raise OSError("lost S3 response")

        transport.read_control = Mock(side_effect=lambda _name: (saved.copy(), '"pending"' if "requesting" in saved else '"empty"'))
        transport.write_control = Mock(side_effect=write_record)
        request = {"DomainName": "runtime.example.com", "ValidationMethod": "DNS",
                   "Tags": [{"Key": "PaperplanesDeployment", "Value": "test"}]}
        with self.assertRaisesRegex(OSError, "lost S3"):
            transport.dispatch("acm", "POST", "/", {"x-amz-target": "CertificateManager.RequestCertificate"},
                               json.dumps(request).encode())
        self.upstream.assert_not_called()
        transport.write_control.assert_called_with("certificate", {"arn": None}, '"pending"')
        self.assertEqual(saved, {"arn": None})

    def test_provider_request_allows_the_primary_san_and_pins_the_returned_certificate(self):
        transport = self.transport
        transport.deployment["endpoint"] = {"mode": "public", "hostname": "runtime.example.com"}
        transport.config["aws_transport"]["apply"].extend(("acm:RequestCertificate", "acm:AddTagsToCertificate"))
        transport.config["aws_transport"]["teardown"] = ["acm:DeleteCertificate"]
        certificate = "arn:aws:acm:us-east-2:123456789012:certificate/01234567-89ab-4cde-8fab-0123456789ab"
        another = certificate[:-1] + "c"
        # AWS provider v6.33.0 sends the primary name in the SAN array when the planned set contains it.
        request = {"DomainName": "runtime.example.com", "SubjectAlternativeNames": ["runtime.example.com"],
                   "ValidationMethod": "DNS", "IdempotencyToken": "terraformfixture",
                   "Tags": [{"Key": "PaperplanesDeployment", "Value": "test"}]}
        record = {"arn": None}

        def change_record(_name, value, _etag):
            record.clear()
            record.update(value)

        transport.read_control = Mock(side_effect=lambda _name: (record.copy(), '"etag"'))
        transport.write_control = Mock(side_effect=change_record)
        self.upstream.return_value = (200, {"x-amzn-requestid": "test-request-0001"},
                                      json.dumps({"CertificateArn": certificate}).encode())

        def acm(operation, body):
            return transport.dispatch("acm", "POST", "/", {"x-amz-target": "CertificateManager." + operation},
                                      json.dumps(body).encode())

        for sans in (["somewhere.example.com"], ["runtime.example.com", "somewhere.example.com"]):
            with self.assertRaisesRegex(GuardDenied, "reviewed runtime hostname"):
                acm("RequestCertificate", request | {"SubjectAlternativeNames": sans})
        with self.assertRaisesRegex(GuardDenied, "did not issue"):
            acm("AddTagsToCertificate", {"CertificateArn": another, "Tags": request["Tags"]})
        self.upstream.assert_not_called()
        self.assertEqual(acm("RequestCertificate", request)[0], 200)
        self.assertEqual(record, {"arn": certificate})
        with self.assertRaisesRegex(GuardDenied, "did not issue"):
            acm("AddTagsToCertificate", {"CertificateArn": another, "Tags": request["Tags"]})
        transport.phase = "teardown"
        with self.assertRaisesRegex(GuardDenied, "did not issue"):
            acm("DeleteCertificate", {"CertificateArn": another})
        self.upstream.assert_called_once()
        self.assertEqual(acm("DeleteCertificate", {"CertificateArn": certificate})[0], 200)
        self.assertEqual(record, {"arn": None})

    def test_ssm_matches_each_runtime_to_its_approved_fleet_slot(self):
        metal, _ = self.mixed_launch()
        transport = self.transport
        primary = ordered_nodes(transport.deployment)[0]
        transport.phase = "host"
        transport.config["aws_transport"]["host"] = ["ec2:DescribeInstances", "ssm:SendCommand"]
        transport.config["host_document"] = "fixture-runtime-host"
        instance = "i-0123456789abcdef0"
        request = {"InstanceIds": [instance], "DocumentName": "fixture-runtime-host", "DocumentVersion": "1",
                   "Parameters": {"Operation": ["Bootstrap"]}}

        def send(node, **overrides):
            attributes = {"instanceId": instance, "instanceType": node["instance_type"],
                          "imageId": node["ami_id"]}
            tags = {"PaperplanesDeployment": "test", "PaperplanesNode": node["node_id"],
                    "PaperplanesHost": node["host_id"]}
            for key, value in overrides.items():
                (attributes if key in attributes else tags)[key] = value
            response = ElementTree.fromstring(
                "<DescribeInstancesResponse><reservationSet><item><instancesSet><item>"
                "<placement><availabilityZone/></placement><tagSet/>"
                "</item></instancesSet></item></reservationSet></DescribeInstancesResponse>"
            )
            entry = response.find("./reservationSet/item/instancesSet/item")
            entry.find("./placement/availabilityZone").text = node["zone"]
            for key, value in attributes.items():
                ElementTree.SubElement(entry, key).text = value
            for key, value in tags.items():
                tag = ElementTree.SubElement(entry.find("tagSet"), "item")
                ElementTree.SubElement(tag, "key").text = key
                ElementTree.SubElement(tag, "value").text = value
            self.upstream.side_effect = [(200, {}, ElementTree.tostring(response)),
                                         (200, {}, b'{"Command":{"CommandId":"fixture"}}')]
            return transport.dispatch("ssm", "POST", "/", {"x-amz-target": "AmazonSSM.SendCommand"},
                                      json.dumps(request).encode())[0]

        for node in (primary, metal):
            with self.subTest(node=node["node_id"]):
                self.assertEqual(send(node), 200)
        for mismatch in ({"PaperplanesHost": primary["host_id"]}, {"instanceType": primary["instance_type"]},
                         {"PaperplanesNode": "n03"}, {"PaperplanesDeployment": "another-installation"},
                         {"instanceId": "i-11111111111111111"}):
            with self.subTest(mismatch=mismatch), self.assertRaises(GuardDenied):
                send(metal, **mismatch)

    def test_fixed_ssm_document_rejects_free_form_commands_and_unissued_invocations(self):
        transport = self.transport
        transport.phase = "host"
        transport.config["aws_transport"]["host"] = ["ssm:SendCommand", "ssm:GetCommandInvocation"]
        transport.config["host_document"] = "fixture-runtime-host"
        transport.validate_ssm_instance = Mock()
        instance = "i-0123456789abcdef0"
        headers = {"x-amz-target": "AmazonSSM.SendCommand"}
        request = {"InstanceIds": [instance], "DocumentName": "fixture-runtime-host", "DocumentVersion": "1",
                   "Parameters": {"Operation": ["Bootstrap"]}}
        for bad in (request | {"DocumentName": "AWS-RunShellScript"}, request | {"DocumentVersion": "$LATEST"},
                    request | {"Parameters": {"Operation": ["Bootstrap"], "commands": ["unexpected"]}},
                    request | {"Parameters": {"Operation": ["not-an-operation"]}}):
            with self.assertRaises(GuardDenied):
                transport.dispatch("ssm", "POST", "/", headers, json.dumps(bad).encode())
        duplicate = b'{"Parameters":{"commands":["unexpected"]},' + json.dumps(request).encode()[1:]
        with self.assertRaises(GuardDenied):
            transport.dispatch("ssm", "POST", "/", headers, duplicate)
        self.upstream.assert_not_called()
        invocation = {"x-amz-target": "AmazonSSM.GetCommandInvocation"}
        body = json.dumps({"CommandId": "test-command", "InstanceId": instance}).encode()
        with self.assertRaises(GuardDenied):
            transport.dispatch("ssm", "POST", "/", invocation, body)
        self.upstream.assert_not_called()
        self.upstream.return_value = (200, {}, b'{"Command":{"CommandId":"test-command"}}')
        transport.dispatch("ssm", "POST", "/", headers, json.dumps(request).encode())
        transport.dispatch("ssm", "POST", "/", invocation, body)
        self.assertEqual(self.upstream.call_count, 2)

    def test_modify_instance_attribute_is_rejected_even_if_configured(self):
        self.transport.config["aws_transport"]["apply"].append("ec2:ModifyInstanceAttribute")
        with self.assertRaisesRegex(GuardDenied, "cannot change instance attributes"):
            self.transport.dispatch("ec2", "POST", "/", {},
                                    b"Action=ModifyInstanceAttribute&InstanceId=i-0123456789abcdef0&InstanceType.Value=c8i.4xlarge")
        self.upstream.assert_not_called()
