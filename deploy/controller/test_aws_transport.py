import hashlib
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlencode

from aws_transport import GuardDenied, GuardedTransport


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
