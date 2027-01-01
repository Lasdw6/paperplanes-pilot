"""Enroll a v2 controller while its verified release and local tools install."""
import json
from pathlib import Path
import sys
import time
from urllib.error import HTTPError

from bootstrap import CONF, IMDS, InstanceCredentialsPending, enroll, install_identity


OPERATIONS = ("pilot.info", "fleet.capabilities.v1", "fleet.preflight.v1")
EXTRA_SERVER = "automatic.capacity.v1"


def milestone(name, **fields):
    print(json.dumps({"milestone": name, "time_ms": int(time.time() * 1000), **fields}), flush=True)


def enroll_with_retry(config, csr):
    deadline = time.monotonic() + 600
    exchange_state = {}
    while True:
        try:
            return enroll(config, csr, exchange_state=exchange_state)
        except HTTPError as error:
            milestone("enrollment_http_response", status=error.code)
            missing_profile = error.code == 404 and error.url.startswith(IMDS + "/")
            if not (missing_profile or error.code in (409, 429) or 500 <= error.code <= 599):
                raise
        except InstanceCredentialsPending:
            milestone("enrollment_credentials_pending")
        except OSError:
            milestone("enrollment_connection_pending")
        if time.monotonic() >= deadline:
            raise TimeoutError("waiting for controller enrollment")
        time.sleep(5)


def enroll_controller(config):
    if (CONF / "pilot.toml").exists():
        return
    milestone("enrollment_started")
    # Retry only the exchange. The local key and CSR remain the same and
    # every exchange signs a new proof. Bootstrap gates service startup.
    install_identity(config, release_installer=lambda _origin: None, operations=(*OPERATIONS, *([EXTRA_SERVER] if config.get("extra_role") else [])),
                     enroller=enroll_with_retry)
    milestone("enrollment_finished")


if __name__ == "__main__":
    config = json.loads(Path(sys.argv[1]).read_bytes())
    ca = Path(__file__).with_name("gateway-ca.pem")
    if ca.is_file():
        config["gateway_ca"] = str(ca)
    enroll_controller(config)
