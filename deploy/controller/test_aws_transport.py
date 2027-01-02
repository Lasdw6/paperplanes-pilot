from contextlib import nullcontext
import hashlib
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
from threading import Event, Thread
import time
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlencode
from uuid import UUID
from xml.etree import ElementTree

from aws_guard import AuditExpired, AwsGuard
from aws_transport import DeadlineConnection, ElbApprovalExpired, GuardDenied, GuardedTransport, deadline_addresses, http_exchange, metadata_request, request_deadline
from fleet_gate import read, write


class GuardedTransportTests(unittest.TestCase):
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

    def elb_transport(self):
        config = self.transport.config
        config["deployment"]["name"] = "test"
        config["aws_transport"]["apply"] = ["iam:CreateServiceLinkedRole", "elasticloadbalancing:CreateLoadBalancer"]
        transport = GuardedTransport(config, self.private, "apply", "test-console-id", "fixture", upstream=self.upstream)
        transport.role_credentials = self.transport.role_credentials
        transport.guard.audit = Mock()
        transport.guard.deliver = Mock()
        return transport

    @staticmethod
    def elb_already_exists():
        return 400, {}, (b"<ErrorResponse><Error><Code>InvalidInput</Code><Message>Service role name "
                         b"AWSServiceRoleForElasticLoadBalancing has been taken in this account, "
                         b"please try a different suffix.</Message></Error></ErrorResponse>")

    @staticmethod
    def create_load_balancer(transport):
        body = urlencode({"Action": "CreateLoadBalancer", "Version": "2015-12-01", "Name": "test-public",
                          "Subnets.member.1": "subnet-0123456789abcdef0"}).encode()
        return transport.dispatch("elasticloadbalancing", "POST", "/", {"content-type": "application/x-www-form-urlencoded"}, body)

    def test_new_elb_role_waits_a_full_minute_after_the_reply(self):
        transport = self.elb_transport()
        marker = self.private / "elb-service-role-wait.json"
        with patch("aws_transport.time.time", return_value=1000) as clock, patch("aws_transport.time.sleep") as sleep:
            def create(*_args):
                clock.return_value = 1009
                return 200, {}, b"<CreateServiceLinkedRoleResponse/>"

            def wait(seconds):
                self.assertEqual(read(marker), {"ready_after": 1069})
                clock.return_value += seconds

            self.upstream.side_effect = create
            sleep.side_effect = wait
            transport.ensure_elb_service_role(1100000)
        sleep.assert_called_once_with(60)
        self.assertFalse(marker.exists())
        request = self.upstream.call_args.args
        self.assertEqual(request[0], "iam")
        self.assertEqual(parse_qs(request[-1].decode()), {"Action": ["CreateServiceLinkedRole"], "Version": ["2010-05-08"],
                                                        "AWSServiceName": ["elasticloadbalancing.amazonaws.com"]})

    def test_existing_elb_role_waits_zero_seconds(self):
        transport = self.elb_transport()
        self.upstream.return_value = self.elb_already_exists()
        with patch("aws_transport.time.time", return_value=1000), patch("aws_transport.time.sleep") as sleep:
            transport.ensure_elb_service_role(1100000)
        sleep.assert_not_called()
        self.upstream.assert_called_once()
        self.assertFalse((self.private / "elb-service-role-wait.json").exists())

    def test_elb_role_wait_resumes_after_restart(self):
        transport = self.elb_transport()
        marker = self.private / "elb-service-role-wait.json"
        self.upstream.return_value = 200, {}, b"<CreateServiceLinkedRoleResponse/>"
        with patch("aws_transport.time.time", return_value=1000) as clock, patch("aws_transport.time.sleep") as sleep:
            sleep.side_effect = [InterruptedError("reboot during propagation wait"), None]
            with self.assertRaises(InterruptedError):
                transport.ensure_elb_service_role(1100000)
            self.assertEqual(read(marker), {"ready_after": 1060})
            clock.return_value = 1020
            self.elb_transport().ensure_elb_service_role(1100000)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [60, 40])
        self.upstream.assert_called_once()
        self.assertFalse(marker.exists())

    def test_lost_elb_role_reply_waits_from_the_existing_role_confirmation(self):
        transport = self.elb_transport()
        marker = self.private / "elb-service-role-wait.json"
        with patch("aws_transport.time.time", return_value=1000) as clock, patch("aws_transport.time.sleep") as sleep:
            self.upstream.side_effect = KeyboardInterrupt
            with self.assertRaises(KeyboardInterrupt):
                transport.ensure_elb_service_role(1200000)
            self.assertEqual(read(marker), {"ready_after": None})

            def already_exists(*_args):
                clock.return_value = 1040
                return self.elb_already_exists()

            def wait(seconds):
                self.assertEqual(read(marker), {"ready_after": 1100})
                clock.return_value += seconds

            self.upstream.side_effect = already_exists
            sleep.side_effect = wait
            clock.return_value = 1030
            self.elb_transport().ensure_elb_service_role(1200000)
        sleep.assert_called_once_with(60)
        self.assertFalse(marker.exists())

    def test_elb_role_does_not_dispatch_when_audit_uses_the_remaining_approval_time(self):
        transport = self.elb_transport()
        with patch("aws_transport.time.time", return_value=1000) as clock, patch("aws_transport.time.sleep") as sleep:
            with self.assertRaises(ElbApprovalExpired):
                transport.ensure_elb_service_role(1059000)
            transport.guard.deliver.side_effect = lambda *_args: setattr(clock, "return_value", 1071)
            with self.assertRaises(ElbApprovalExpired):
                transport.ensure_elb_service_role(1070000)
        transport.role_credentials.assert_called_once()
        self.upstream.assert_not_called()
        sleep.assert_not_called()
        self.assertFalse((self.private / "elb-service-role-wait.json").exists())

    def test_approval_expiring_during_elb_wait_requires_a_fresh_approval(self):
        transport = self.elb_transport()
        marker = self.private / "elb-service-role-wait.json"
        self.upstream.return_value = 200, {}, b"<CreateServiceLinkedRoleResponse/>"
        with patch("aws_transport.time.time", return_value=1000) as clock, patch("aws_transport.time.sleep") as sleep:
            sleep.side_effect = lambda _: setattr(clock, "return_value", 1090)
            with self.assertRaises(ElbApprovalExpired):
                transport.ensure_elb_service_role(1080000)
            self.assertEqual(read(marker), {"ready_after": 1060})
            self.elb_transport().ensure_elb_service_role(1200000)
        sleep.assert_called_once_with(60)
        self.upstream.assert_called_once()
        self.assertFalse(marker.exists())

    def test_transient_elb_role_failures_retry_then_leave_the_answer_to_terraform(self):
        throttled = (429, {}, b"<ErrorResponse><Error><Code>Throttling</Code></Error></ErrorResponse>")
        unavailable = (500, {}, b"<ErrorResponse><Error><Code>ServiceFailure</Code></Error></ErrorResponse>")
        refused = (403, {}, b"<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>")
        for first, final, waits in ((throttled, self.elb_already_exists(), [1]), (throttled, throttled, [1]),
                                    (unavailable, unavailable, [1, 60]), (unavailable, self.elb_already_exists(), [1, 60]),
                                    (TimeoutError("IAM request timed out"), refused, [1, 60])):
            with self.subTest(first=first, final=final):
                transport = self.elb_transport()
                self.upstream.reset_mock()
                self.upstream.side_effect = [first, final]
                with patch("aws_transport.time.time", return_value=1000), patch("aws_transport.time.sleep") as sleep:
                    transport.ensure_elb_service_role(1200000)
                self.assertEqual([call.args[0] for call in sleep.call_args_list], waits)
                self.assertEqual(self.upstream.call_count, 2)
                self.assertFalse((self.private / "elb-service-role-wait.json").exists())

    def test_elb_role_authorization_refusal_leaves_the_answer_to_terraform(self):
        transport = self.elb_transport()
        self.upstream.return_value = 403, {}, b"<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>"
        with patch("aws_transport.time.time", return_value=1000), patch("aws_transport.time.sleep") as sleep:
            transport.ensure_elb_service_role(1100000)
        self.upstream.assert_called_once()
        sleep.assert_not_called()

    def test_definitive_elb_role_errors_are_audited_and_leave_the_answer_to_terraform(self):
        for status, code, message in ((400, "InvalidInput", "A role with this name is present already."),
                                      (409, "LimitExceeded", "This response carries customer-specific details.")):
            with self.subTest(code=code):
                transport = self.elb_transport()
                self.upstream.reset_mock()
                self.upstream.return_value = status, {}, (
                    f"<ErrorResponse><Error><Code>{code}</Code><Message>{message}</Message></Error></ErrorResponse>".encode())
                with patch("aws_transport.time.time", return_value=1000), patch("aws_transport.time.sleep") as sleep:
                    transport.ensure_elb_service_role(1100000)
                sleep.assert_not_called()
                self.upstream.assert_called_once()
                self.assertFalse((self.private / "elb-service-role-wait.json").exists())
                events = [event for batch in transport.guard.deliver.call_args_list for event in batch.args[0]]
                result = next(event for event in events if event["phase"] == "result")
                self.assertEqual(result["error_code"], code)
                self.assertNotIn(message, json.dumps(events))

    def test_broker_returns_the_first_elb_denial_even_after_recent_role_creation(self):
        transport = self.elb_transport()
        write(self.private / "elb-service-role-created.json", 1000)
        denied = (403, {}, b"<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>")
        self.upstream.side_effect = [denied, OSError("a second request would be unsafe")]
        with patch("aws_transport.time.time", return_value=1000), patch("aws_transport.time.sleep") as sleep:
            self.assertEqual(self.create_load_balancer(transport), denied)
        sleep.assert_not_called()
        self.upstream.assert_called_once()
        self.assertEqual(read(self.private / "aws-guard-denial.json"), {
            "code": "aws_access_denied", "action": "elasticloadbalancing:CreateLoadBalancer", "operation_id": "test-console-id",
            "message": "AWS denied this request (AccessDenied). Review the role and account policies.",
        })

    def test_pinned_gateway_and_inline_policy_provider_calls(self):
        from render_provisioner import role_policies, template, transport_operations
        from test_provisioner import PINS, policy_fixture

        def fixture(deployment):
            policies = policy_fixture(deployment)
            policies['provisioner']['Statement'].append({'Effect': 'Allow', 'Resource': '*', 'Action': [
                'ec2:DescribeTags', 'iam:GetRolePolicy', 'iam:PutRolePolicy', 'iam:DeleteRolePolicy',
            ]})
            return policies

        if pinned := os.environ.get('PPR_TEST_RUNTIME_POLICY'):
            from runpy import run_path
            fixture = run_path(pinned)['policies']
        pins = {**PINS, 'sandbox_backups': True, 'deployment': {**PINS['deployment'], 'contract_version': 1}}
        resources = template(fixture, pins, 'https://release.example/v2.tar.gz', 'a' * 64, 12345)['Resources']
        self.transport.config['sandbox_backup'] = {'bucket': 'fixture-backups'}
        self.transport.deployment['name'] = 'test'
        self.transport.config['aws_transport'] = transport_operations(role_policies(fixture, pins), True)
        # Provider 6.33.0 reads gateways during create, refresh, update and delete.
        # Gateway endpoints have no ENIs or private-service acceptance handshake.
        reads = {'ec2:DescribeVpcEndpoints', 'ec2:DescribePrefixLists', 'ec2:DescribeTags', 'iam:GetRolePolicy'}
        provider_calls = {
            'Plan': reads,
            'Apply': reads | {'ec2:CreateVpcEndpoint', 'ec2:ModifyVpcEndpoint', 'ec2:CreateTags', 'ec2:DeleteTags', 'iam:PutRolePolicy'},
            'Teardown': reads | {'ec2:DeleteVpcEndpoints', 'iam:DeleteRolePolicy'},
        }
        arguments = {
            'CreateVpcEndpoint': {'VpcEndpointType': 'Gateway', 'ServiceName': 'com.amazonaws.us-east-2.s3'},
            'ModifyVpcEndpoint': {'VpcEndpointId': 'vpce-12345678901234567', 'AddRouteTableId.1': 'rtb-12345678901234567'},
        }
        gateway = ElementTree.fromstring('''<item><vpcEndpointId>vpce-12345678901234567</vpcEndpointId>
            <vpcEndpointType>Gateway</vpcEndpointType><serviceName>com.amazonaws.us-east-2.s3</serviceName></item>''')
        self.transport.ec2_inventory = Mock(return_value=gateway)
        for role, expected in provider_calls.items():
            with self.subTest(role=role):
                iam = {action for name, resource in resources.items()
                       if name.startswith(role) and resource['Type'] == 'AWS::IAM::ManagedPolicy'
                       for statement in resource['Properties']['PolicyDocument']['Statement']
                       for action in ([statement['Action']] if isinstance(statement['Action'], str) else statement['Action'])}
                self.assertFalse(expected - iam, expected - iam)
                self.transport.phase = role.lower()
                for request in expected:
                    service, action = request.split(':')
                    params = {'RoleName': 'test-runtime', 'PolicyName': 'paperplanes-sandbox-backups'} if service == 'iam' else arguments.get(action, {})
                    self.transport.authorize(service, action, params, {}, b'')
        self.transport.phase = 'apply'
        with self.assertRaises(GuardDenied):
            self.transport.authorize('ec2', 'CreateVpcEndpoint', {
                **arguments['CreateVpcEndpoint'], 'VpcEndpointType': 'Interface',
            }, {}, b'')
        with self.assertRaises(GuardDenied):
            self.transport.authorize('ec2', 'ModifyVpcEndpoint', {
                'VpcEndpointId': 'vpce-12345678901234567', 'ResetPolicy': 'true',
            }, {}, b'')
        gateway.find('serviceName').text = 'com.amazonaws.us-east-2.dynamodb'
        with self.assertRaises(GuardDenied):
            self.transport.authorize('ec2', 'ModifyVpcEndpoint', arguments['ModifyVpcEndpoint'], {}, b'')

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
                        guard.begin_tracked({**event, "event_id": "unstarted"}, True)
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
        old_teardown = "/paperplanes/test/teardown"
        transport.config["test_runtime_key_parameter"] = name
        transport.config["teardown_parameter"] = old_teardown
        transport.config["aws_transport"]["host"] = ["ssm:GetParameter"]
        transport.config["aws_transport"]["apply"].append("ssm:GetParameter")
        headers = {"x-amz-target": "AmazonSSM.GetParameter"}
        for phase, requested, decrypt in (("apply", name, True), ("host", name, False), ("host", name + "x", True),
                                           ("apply", old_teardown, False)):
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

    def test_a_network_that_stays_in_use_stops_the_removal_after_a_minute(self):
        self.transport.authorize = Mock(return_value=None)
        used = (400, {}, b"<Response><Errors><Error><Code>DependencyViolation</Code></Error></Errors></Response>")

        def send(action, seconds):
            with patch("aws_transport.time.monotonic", return_value=1000 + seconds):
                status, _, body = self.transport.dispatch("ec2", "POST", "/", {}, f"Action={action}".encode())
            return status, b"PaperplanesVpcStillInUse" in body

        self.upstream.return_value = used
        self.transport.report_blockers = Mock(return_value=False)
        self.assertEqual([send("DeleteSubnet", 0), send("DeleteVpc", 100), send("DeleteVpc", 159), send("DeleteSubnet", 500)],
                         [(400, False)] * 4)
        self.transport.report_blockers.return_value = True
        self.assertEqual([send("DeleteSubnet", 501), send("DetachInternetGateway", 501), send("DetachInternetGateway", 561)],
                         [(400, True), (400, False), (400, True)])
        self.assertEqual(send("DeleteVpc", 160), (400, True))  # Terraform repeats only DependencyViolation.
        self.upstream.return_value = (200, {}, b"<DeleteVpcResponse/>")
        self.assertEqual(send("DeleteVpc", 170), (200, False))

    def test_a_blocked_removal_names_what_is_in_the_network(self):
        def answer(gateways="", interfaces="", status=200, balancer=400):
            def query(_service, action, _version, **parameters):
                if action == "DescribeLoadBalancers":
                    return balancer, None
                if action == "DescribeNatGateways":
                    if status is None:
                        raise GuardDenied("aws_unavailable", "throttled")
                    return status, ElementTree.fromstring(f'<r xmlns="http://x/"><natGatewaySet>{gateways}</natGatewaySet></r>')
                more = "" if "NextToken" in parameters or "<!--page-->" not in interfaces else "<nextToken>2</nextToken>"
                rows = interfaces.split("<!--page-->")["NextToken" in parameters]
                return 200, ElementTree.fromstring(f'<r xmlns="http://x/"><networkInterfaceSet>{rows}</networkInterfaceSet>{more}</r>')

            self.transport.query = Mock(side_effect=query)
            (self.private / "aws-guard-denial.json").unlink(missing_ok=True)
            found = self.transport.report_blockers("DetachInternetGateway", {"VpcId": "vpc-1"})
            return found and read(self.private / "aws-guard-denial.json")["message"]

        gateway = "<item><natGatewayId>nat-0123456789abcdef0</natGatewayId><state>{}</state></item>"
        interface = "<item><networkInterfaceId>eni-0123456789abcdef0</networkInterfaceId><description>{}</description></item>"
        self.assertEqual(answer(gateway.format("pending"), interface.format("")), "Still in AWS: NAT gateway nat-0123456789abcdef0. Delete it.")
        self.assertEqual(answer(gateway.format("deleted"), interface.format("mine")),
                         "Still in AWS: network interface eni-0123456789abcdef0. Delete it.")
        balancer = interface.format("ELB app/fleet/0123456789abcdef")
        self.assertFalse(answer(gateway.format("deleted"), balancer))
        self.assertEqual(answer("", balancer, balancer=200), "Still in AWS: load balancer fleet. Delete it.")
        self.assertFalse(answer(gateway.format("pending"), status=503))
        for status in (503, None):
            self.assertIn("eni-0123456789abcdef0", answer("", interface.format("mine"), status=status))
        self.assertIn("eni-0123456789abcdef0", answer("", balancer + "<!--page-->" + interface.format("on the second page")))

    def test_an_approved_removal_deletes_only_what_its_list_names(self):
        self.transport.phase = "teardown"
        actions = {"DeleteNatGateway": "NatGatewayId", "DeleteRouteTable": "RouteTableId", "DeleteSecurityGroup": "GroupId",
                   "DeleteSubnet": "SubnetId", "DetachInternetGateway": "InternetGatewayId", "DeleteInternetGateway": "InternetGatewayId",
                   "DeleteVpc": "VpcId", "ReleaseAddress": "AllocationId", "TerminateInstances": "InstanceId.1",
                   "DeleteVpcEndpoints": "VpcEndpointId.1", "DeleteLaunchTemplate": "LaunchTemplateId", "DeleteKeyPair": "KeyName",
                   "DisassociateRouteTable": "AssociationId", "RevokeSecurityGroupIngress": "GroupId", "RevokeSecurityGroupEgress": "GroupId",
                   "DeleteNetworkInterface": "NetworkInterfaceId"}
        self.transport.ec2_inventory = Mock(return_value=ElementTree.fromstring("<item><keyPairId>listed-2</keyPairId></item>"))
        self.transport.config["aws_transport"]["teardown"] = ["ec2:" + action for action in actions]
        for action, field in actions.items():
            with self.subTest(action):
                self.transport.approved_deletes = ["listed-1", "listed-2"]
                self.transport.authorize("ec2", action, {field: "listed-1"}, {}, b"")
                for parameters in ({field: "other-1"}, {}, {field: "listed-1", field.replace(".1", ".2") + ("" if "." in field else ".2"): "other-1"}):
                    with self.assertRaisesRegex(GuardDenied, "does not list"):
                        self.transport.authorize("ec2", action, parameters, {}, b"")

    def test_a_key_pair_that_was_replaced_under_the_approved_name_is_kept(self):
        self.transport.phase = "teardown"
        self.transport.config["aws_transport"]["teardown"] = ["ec2:DeleteKeyPair", "ec2:DescribeKeyPairs"]
        self.transport.approved_deletes = ["demo-operator", "key-0123456789abcdef0"]
        tags = "".join(f"<item><key>{key}</key><value>{value}</value></item>" for key, value in self.transport.guard.limits["required_tags"].items())
        for live, allowed in (("key-0123456789abcdef0", True), ("key-1123456789abcdef0", False)):
            self.upstream.reset_mock()
            self.upstream.return_value = (200, {}, f'<r><keySet><item><keyPairId>{live}</keyPairId><keyName>demo-operator</keyName>'
                                                   f'<tagSet>{tags}</tagSet></item></keySet></r>'.encode())
            with self.subTest(live), (nullcontext() if allowed else self.assertRaisesRegex(GuardDenied, "demo-operator was replaced")):
                self.transport.dispatch("ec2", "POST", "/", {}, b"Action=DeleteKeyPair&Version=2016-11-15&KeyName=demo-operator")
            deletes = [body for body in (parse_qs(call.args[-1].decode()) for call in self.upstream.call_args_list) if body["Action"] == ["DeleteKeyPair"]]
            # By ID: the name can be reused between the check and the deletion.
            self.assertEqual(deletes, [{"Action": ["DeleteKeyPair"], "Version": ["2016-11-15"], "KeyPairId": [live]}] if allowed else [])

    def test_the_expected_address_refusal_is_not_shown_as_a_permission_problem(self):
        for action, shown in (("DisassociateAddress", False), ("DeleteSnapshot", True)):
            with self.assertRaises(GuardDenied):
                self.transport.dispatch("ec2", "POST", "/", {}, f"Action={action}".encode())
            self.assertEqual((self.private / "aws-guard-denial.json").exists(), shown)
        self.assertEqual([call.args[:2] for call in self.transport.guard.audit.call_args_list],
                         [("ec2:DisassociateAddress", "deny"), ("ec2:DeleteSnapshot", "deny")])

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

    def test_the_extra_server_does_not_use_up_the_main_servers_place(self):
        params, transport = self.launch_request(), self.transport
        transport.read_control = Mock(side_effect=GuardDenied("host_count", "past the inventory"))
        tag = "<tagSet><item><key>PaperplanesElasticSlot</key><value>test</value></item></tagSet>"
        for tags, message in ((tag, "past the inventory"), ("", "live tagged AWS inventory")):
            self.upstream.return_value = (200, {}, (
                "<DescribeInstancesResponse><reservationSet><item><instancesSet><item>" + tags
                + "</item></instancesSet></item></reservationSet></DescribeInstancesResponse>").encode())
            with self.subTest(tags=tags), self.assertRaisesRegex(GuardDenied, message):
                transport.dispatch("ec2", "POST", "/", {}, urlencode(params).encode())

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

    def test_the_extra_server_has_its_own_certificate_and_dns_records_only_with_a_slot(self):
        transport = self.transport
        transport.deployment["endpoint"] = {"mode": "public", "hostname": "runtime.example.com", "public_zone_id": "ZFIXTURE1"}
        transport.config["aws_transport"]["apply"].append("acm:RequestCertificate")
        transport.config["aws_transport"]["teardown"] = ["acm:DeleteCertificate"]
        records = {"certificate": {"arn": None}, "extra-certificate": {"arn": None}}
        transport.read_control = Mock(side_effect=lambda name: (dict(records[name]), '"etag"'))
        transport.write_control = Mock(side_effect=lambda name, value, _etag: records.update({name: value}))
        arn = "arn:aws:acm:us-east-2:123456789012:certificate/01234567-89ab-4cde-8fab-0123456789a"

        def acm(operation, body):
            return transport.dispatch("acm", "POST", "/", {"x-amz-target": "CertificateManager." + operation},
                                      json.dumps(body).encode())[0]

        def request(hostname, number):
            self.upstream.return_value = 200, {}, json.dumps({"CertificateArn": arn + number}).encode()
            return acm("RequestCertificate", {"DomainName": hostname, "ValidationMethod": "DNS",
                                              "Tags": [{"Key": "PaperplanesDeployment", "Value": "test"}]})

        with self.assertRaisesRegex(GuardDenied, "reviewed runtime hostname"):
            request("extra.runtime.example.com", "2")
        transport.deployment["extra_server"] = {"types": {"c8i.2xlarge": {}}}
        self.assertEqual((request("runtime.example.com", "1"), request("extra.runtime.example.com", "2")), (200, 200))
        self.assertEqual(records, {"certificate": {"arn": arn + "1"}, "extra-certificate": {"arn": arn + "2"}})
        for hostname in ("extra.runtime.example.com", "other.runtime.example.com"):
            with self.assertRaises(GuardDenied):
                request(hostname, "3")
        self.assertEqual(transport.hostnames(), ["runtime.example.com", "extra.runtime.example.com"])
        transport.phase = "teardown"
        self.assertEqual(acm("DeleteCertificate", {"CertificateArn": arn + "2"}), 200)
        self.assertEqual(records, {"certificate": {"arn": arn + "1"}, "extra-certificate": {"arn": None}})

    LISTENER = "arn:aws:elasticloadbalancing:us-east-2:123456789012:listener/app/test-data/0123456789abcdef/%016x"
    CERTIFICATE = "arn:aws:acm:us-east-2:123456789012:certificate/01234567-89ab-4cde-8fab-%012x"

    def change_listener_certificate(self, operation, listener, *certificates, **extra):
        body = {"Action": operation, "Version": "2015-12-01", "ListenerArn": listener} | extra | {
            f"Certificates.member.{number}.CertificateArn": arn for number, arn in enumerate(certificates, 1)}
        self.upstream.reset_mock()
        status = self.transport.dispatch("elasticloadbalancing", "POST", "/", {}, urlencode(body).encode())[0]
        self.assertEqual(parse_qs(self.upstream.call_args.args[-1].decode())["Action"], [operation])
        return status

    def refuse_listener_certificate(self, operation, *request, **extra):
        with self.assertRaises(GuardDenied):
            self.change_listener_certificate(operation, *request, **extra)
        self.assertNotIn(operation.encode(), b"".join(call.args[-1] for call in self.upstream.call_args_list))

    def test_a_removal_detaches_only_the_approved_certificate_from_its_approved_listener(self):
        transport, operation = self.transport, "RemoveListenerCertificates"
        transport.deployment["name"] = "test"
        transport.config["aws_transport"].update(dict.fromkeys(("teardown", "apply"), ["elasticloadbalancing:" + operation]))
        transport.phase = "teardown"
        (listener, other), (first, second) = ([arn % number for number in (1, 2)] for arn in (self.LISTENER, self.CERTIFICATE))
        transport.approved_deletes = [listener, other, first, second, f"{listener}_{first}", f"{other}_{second}"]
        for pair in ((listener, first), (other, second), (listener, first)):  # Terraform can repeat a removal.
            self.assertEqual(self.change_listener_certificate(operation, *pair), 200)
        for request in ((listener, second), (other, first), (listener, first, second), (listener,), (f"{listener}_{first}", first)):
            with self.subTest(request):
                self.refuse_listener_certificate(operation, *request)
        for extra in ({"Certificates.member.1.IsDefault": "true"}, {"Certificates.member.2.CertificateArn": first}, {"Other": "1"}):
            with self.subTest(extra):
                self.refuse_listener_certificate(operation, listener, first, **extra)
        # A removal without an extra server lists no pair.
        for approved in ([listener, first], [], None):
            transport.approved_deletes = approved
            self.refuse_listener_certificate(operation, listener, first)
        transport.phase, transport.approved_deletes = "apply", [f"{listener}_{first}"]
        self.refuse_listener_certificate(operation, listener, first)

    def test_a_launch_attaches_only_the_extra_certificate_to_its_own_https_listener(self):
        transport, operation = self.transport, "AddListenerCertificates"
        main, extra, foreign = (self.CERTIFICATE % number for number in (1, 2, 3))
        listener, other = (self.LISTENER % number for number in (1, 2))
        transport.deployment.update(name="test", extra_server={"types": {"c8i.2xlarge": {}}}, endpoint={
            "mode": "public", "hostname": "runtime.example.com", "public_zone_id": "ZFIXTURE1"})
        transport.config["aws_transport"].update(dict.fromkeys(
            ("teardown", "apply"), ["elasticloadbalancing:" + operation, "elasticloadbalancing:DescribeListeners"]))
        records = {"certificate": {"arn": main}, "extra-certificate": {"arn": extra}}
        transport.read_control = Mock(side_effect=lambda name: (records[name], '"etag"'))
        live = {listener: ("HTTPS", "443", main), other: ("HTTPS", "8443", main)}

        def answer(*call):
            request = parse_qs(call[-1].decode())
            if request["Action"] == [operation]:
                return 200, {}, b"<AddListenerCertificatesResponse/>"
            arn = request["ListenerArns.member.1"][0]
            protocol, port, certificate = live[arn]
            return 200, {}, (
                '<DescribeListenersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"><DescribeListenersResult>'
                f'<Listeners><member><ListenerArn>{arn}</ListenerArn><Protocol>{protocol}</Protocol><Port>{port}</Port><Certificates>'
                f'<member><CertificateArn>{certificate}</CertificateArn></member></Certificates></member></Listeners>'
                '</DescribeListenersResult></DescribeListenersResponse>').encode()

        self.upstream.side_effect = answer
        for _ in range(2):  # The provider repeats the request until AWS knows the new certificate.
            self.assertEqual(self.change_listener_certificate(operation, listener, extra), 200)
        elsewhere = listener.replace("test-data", "other-data")
        live[elsewhere] = live[listener]
        for request in ((listener, main), (listener, foreign), (other, extra), (elsewhere, extra), (listener, extra, foreign), (listener,)):
            with self.subTest(request):
                self.refuse_listener_certificate(operation, *request)
        self.refuse_listener_certificate(operation, listener, extra, **{"Certificates.member.1.IsDefault": "true"})
        live[listener] = "HTTPS", "443", foreign
        self.refuse_listener_certificate(operation, listener, extra)
        live[listener] = "HTTPS", "443", main
        transport.phase, transport.approved_deletes = "teardown", [f"{listener}_{extra}"]
        self.refuse_listener_certificate(operation, listener, extra)
        transport.phase = "apply"
        for pending in ({"arn": None}, {"arn": None, "requesting": "event"}):
            records["extra-certificate"] = pending
            self.refuse_listener_certificate(operation, listener, extra)
        records["extra-certificate"] = {"arn": extra}
        del transport.deployment["extra_server"]
        self.refuse_listener_certificate(operation, listener, extra)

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
        for operation in ("RetrySetup", "HostKey"):
            fixed = request | {"Parameters": {"Operation": [operation]}}
            transport.dispatch("ssm", "POST", "/", headers, json.dumps(fixed).encode())
        self.assertEqual(self.upstream.call_count, 4)

    def test_modify_instance_attribute_is_rejected_even_if_configured(self):
        self.transport.config["aws_transport"]["apply"].append("ec2:ModifyInstanceAttribute")
        with self.assertRaisesRegex(GuardDenied, "cannot change instance attributes"):
            self.transport.dispatch("ec2", "POST", "/", {},
                                    b"Action=ModifyInstanceAttribute&InstanceId=i-0123456789abcdef0&InstanceType.Value=c8i.4xlarge")
        self.upstream.assert_not_called()
