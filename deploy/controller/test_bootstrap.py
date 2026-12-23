import datetime
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from bootstrap import ARTIFACT, ARTIFACT_BYTES, aws_proof, download_release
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
