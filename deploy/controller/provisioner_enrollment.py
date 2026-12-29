"""Enroll a v2 controller while its verified release and local tools install."""
import json
from pathlib import Path
import sys
import time
from urllib.error import HTTPError

from bootstrap import CONF, install_identity


OPERATIONS = ("pilot.info", "fleet.capabilities.v1", "fleet.preflight.v1")


def milestone(name, **fields):
    print(json.dumps({"milestone": name, "time_ms": int(time.time() * 1000), **fields}), flush=True)


def enroll_controller(config):
    if (CONF / "pilot.toml").exists():
        return
    milestone("enrollment_started")
    deadline = time.monotonic() + 600
    while True:
        try:
            # The verified local package is installed independently. No service
            # starts until provisioner_bootstrap has checked the local setup.
            install_identity(config, release_installer=lambda _origin: None, operations=OPERATIONS)
            milestone("enrollment_finished")
            return
        except HTTPError as error:
            milestone("enrollment_http_response", status=error.code)
            # The Console waits for stack completion and IMDS can briefly
            # return 404 before EC2 attaches profile credentials.
            if error.code != 503 and (error.code != 404 or not error.url.startswith("http://169.254.169.254/")):
                raise
        except OSError:
            milestone("enrollment_connection_pending")
        if time.monotonic() >= deadline:
            raise TimeoutError("waiting for controller enrollment")
        # install_identity retains the CSR and key and signs a fresh proof.
        time.sleep(5)


if __name__ == "__main__":
    config = json.loads(Path(sys.argv[1]).read_bytes())
    ca = Path(__file__).with_name("gateway-ca.pem")
    if ca.is_file():
        config["gateway_ca"] = str(ca)
    enroll_controller(config)
