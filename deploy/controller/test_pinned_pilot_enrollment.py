"""Offline enrollment check using the verified host Pilot release binary."""
import base64
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import fleet_host_remote
from provisioner_artifact import pin_from, verify


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("PPR_TEST_PILOT_ARCHIVE")
                     and os.environ.get("PPR_TEST_RELEASE_PINS"), "requires the pinned Linux release archive and pins")
class PinnedPilotEnrollmentTests(unittest.TestCase):
    def test_verified_binary_checks_both_guided_enrollment_limits(self):
        pins = json.loads(Path(os.environ["PPR_TEST_RELEASE_PINS"]).read_bytes())
        pin = pin_from(pins)
        self.assertEqual(pins["deployment"]["pilot"], {"tag": pin["version"], "archive_sha256": pin["sha256"]})
        with Path(os.environ["PPR_TEST_PILOT_ARCHIVE"]).open("rb") as stream:
            archive = verify(stream, pin)
        fixtures = Path(__file__).resolve().parents[2] / "contracts/onboarding-tenant-trust.ndjson"
        fixture = json.loads(fixtures.read_text().splitlines()[0])
        trust = json.loads(base64.b64decode(fixture["bundle"], validate=True))

        with tempfile.TemporaryDirectory() as scratch, tarfile.open(fileobj=io.BytesIO(archive)) as package:
            root = Path(scratch)
            pilot = root / "pilot"
            member_name = "pilot-linux-x86_64/pilot"
            self.assertTrue(package.getmember(member_name).isfile())
            with package.extractfile(member_name) as executable:
                pilot.write_bytes(executable.read())
            pilot.chmod(0o700)
            with patch.object(fleet_host_remote, "PILOT_BINARY", pilot):
                fleet_host_remote.check_host_pilot_version(pin["version"][1:])
            for instance_type, slots in (("c8i.2xlarge", 7), ("c8i.4xlarge", 16), ("c7i.metal-24xl", 96)):
                with self.subTest(instance_type=instance_type):
                    document = json.dumps(trust | {"max_sandboxes": slots}).encode()
                    path = root / "trust.json"
                    path.write_bytes(document)
                    command = [str(pilot), "check-hosted-enrollment", "--trust", str(path),
                               "--account-id", trust["account_id"], "--sha256"]
                    subprocess.run([*command, sha256(document).hexdigest()], check=True, timeout=10)
                    denied = subprocess.run([*command, fixture["sha256"]], capture_output=True, timeout=10)
                    self.assertNotEqual(denied.returncode, 0)


if __name__ == "__main__":
    unittest.main()
