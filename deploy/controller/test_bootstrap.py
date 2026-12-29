import datetime
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from bootstrap import ARTIFACT, ARTIFACT_BYTES, InstanceCredentialsPending, aws_proof, download_release, enroll
from render import ORIGIN, render


class BootstrapTests(unittest.TestCase):
    def test_gateway_preflight_uses_the_controller_pin(self):
        self.assertEqual(ARTIFACT, "/v0/bootstrap/artifacts/v0.1.0-alpha.5/pilot-linux-x86_64.tar.gz")
        with patch("bootstrap.request", return_value=bytes(ARTIFACT_BYTES)) as request:
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                download_release(ORIGIN)
            request.assert_called_once_with(ORIGIN + ARTIFACT, 7871082)

    def test_signed_request_depends_on_csr_attempt_instance_and_token(self):
        credentials = {"AccessKeyId": "ASIAEXAMPLE", "SecretAccessKey": "test-only", "Token": "fixture"}
        payload = {
            "account_id": "alice", "attempt_id": "attempt", "instance_id": "i-abc", "external_id": "external",
            "csr_pem": "test CSR", "enrollment_token": "one-time",
        }
        when = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        proof = aws_proof(credentials, "us-east-2", payload, when)
        self.assertEqual(set(proof), {"authorization", "date", "session_token"})
        self.assertEqual(proof["date"], "20260101T000000Z")
        self.assertIn("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-ppr-pilot-enrollment", proof["authorization"])
        for field in payload:
            modified = aws_proof(credentials, "us-east-2", dict(payload, **{field: "different"}), when)
            self.assertNotEqual(proof["authorization"], modified["authorization"], field)

    def test_incomplete_metadata_credentials_never_reach_console(self):
        identity = b'{"accountId":"123456789012","region":"us-east-2","instanceId":"i-abc"}'
        config = {"aws_account": "123456789012", "region": "us-east-2", "attempt": "test"}
        with patch("bootstrap.request", side_effect=[b"imds-token", identity, b'{"Code":"Success","Token":"pending"}']) as request:
            with self.assertRaises(InstanceCredentialsPending):
                enroll(config, b"test CSR")
        self.assertEqual(request.call_count, 3)

    def test_enrollment_resumes_its_issued_challenge_after_a_transient_failure(self):
        url = "https://example.test/v0/bootstrap/aws"
        config = {"aws_account": "123456789012", "region": "us-east-2", "origin": "https://example.test",
                  "attempt": "test", "console_account": "tenant", "external_id": "example"}
        metadata = [b"imds-token", b'{"accountId":"123456789012","region":"us-east-2","instanceId":"i-abc"}',
                    b'{"AccessKeyId":"fixture","SecretAccessKey":"fixture","Token":"fixture"}']
        pending = HTTPError(url, 503, "Pending", None, None)
        outstanding = HTTPError(url, 409, "Challenge outstanding", None, None)
        state = {}
        with patch("bootstrap.request", side_effect=[
            *metadata, b'{"enrollment_token":"challenge"}', pending,
            *metadata, outstanding, b'{"certificate":"issued"}',
        ]) as request:
            with self.assertRaises(HTTPError):
                enroll(config, b"same CSR", exchange_state=state)
            self.assertEqual(enroll(config, b"same CSR", exchange_state=state), {"certificate": "issued"})
        payloads = [json.loads(invocation.kwargs["data"]) for invocation in request.call_args_list if invocation.args == (url, 8192)]
        self.assertEqual([payload.get("enrollment_token") for payload in payloads], [None, "challenge", None, "challenge"])
        self.assertEqual({payload["csr_pem"] for payload in payloads}, {"same CSR"})

    def test_release_uses_private_bootstrap_and_deletable_resources(self):
        expected = Path(__file__).resolve().with_name("controller.json")
        template = render()
        self.assertEqual(json.loads(expected.read_text(encoding="utf-8")), template)
        resources = template["Resources"]
        self.assertNotIn("Policies", resources["ControllerRole"]["Properties"])
        group = resources["ControllerSecurityGroup"]["Properties"]
        self.assertNotIn("SecurityGroupIngress", group)
        self.assertCountEqual(group["SecurityGroupEgress"], [
            {"IpProtocol": protocol, "FromPort": port, "ToPort": port, "CidrIp": "0.0.0.0/0"}
            for protocol, port in (("tcp", 443), ("udp", 53), ("tcp", 53))
        ])
        launch = resources["ControllerLaunch"]["Properties"]["LaunchTemplateData"]
        self.assertEqual(launch["MetadataOptions"]["HttpTokens"], "required")
        volume = launch["BlockDeviceMappings"][0]["Ebs"]
        self.assertTrue(volume["Encrypted"] and volume["DeleteOnTermination"])
        script = launch["UserData"]["Fn::Base64"]["Fn::Sub"]
        self.assertIn(ORIGIN, script)
        self.assertIn("sshd.service amazon-ssm-agent.service", script)
        self.assertIn('operations=("pilot.info",)', script)
        self.assertFalse(any(item.get("DeletionPolicy") == "Retain" for item in resources.values()))


if __name__ == "__main__":
    unittest.main()
