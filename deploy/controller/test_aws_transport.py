import hashlib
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
        transport.guard.deliver.assert_called_once()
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
        self.transport.guard.deliver.assert_called_once()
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

        self.upstream.side_effect = [(200, {}, xml.encode()) for xml in (descriptor, version, "<RunInstancesResponse/>")]
        status, _, _ = call_ec2()
        self.assertEqual(status, 200)
        self.assertEqual(parse_qs(self.upstream.call_args.args[6].decode())["Action"], ["RunInstances"])
