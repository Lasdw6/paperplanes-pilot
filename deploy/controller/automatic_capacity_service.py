"""Local service for the optional automatic capacity controller."""
import argparse
import json
import os
from pathlib import Path
import socketserver
import subprocess

from automatic_capacity import Ledger
from automatic_capacity_plan import canonical, fields, number
from fleet_gate import read, strict_object

CONFIG = Path("/etc/pilot/automatic-capacity.json")
JOURNAL = Path("/var/lib/paperplanes-fleet-ops/private/automatic-capacity.sqlite3")
SOCKET = Path("/var/lib/paperplanes-fleet-ops/automatic-capacity.sock")
MAX_REQUEST = 48 * 1024


def dispatch(config, ledger, command):
    action = command.get("action")
    if action == "status":
        fields(command, "action")
        return ledger.status()
    if action == "prepare":
        fields(command, "action duration_seconds hourly_micros monthly_micros")
        number(command["duration_seconds"], 3600, 90 * 86400)
        number(command["hourly_micros"])
        number(command["monthly_micros"])
        return {"exact": ledger.prepare(config["installed"], command)}
    if action == "approve":
        fields(command, "action exact assertion")
        fields(command["assertion"], "credential_id authenticator_data client_data_json signature")
        if not all(isinstance(value, str) for value in command["assertion"].values()):
            raise ValueError("invalid passkey response")
        return ledger.approve(command["exact"], command["assertion"], trust=config["passkeys"])
    if action in ("disable", "revoke"):
        fields(command, "action revision epoch")
        number(command["revision"], low=0)
        return ledger.disable(command["revision"], revoke=action == "revoke", epoch=command["epoch"])
    raise ValueError("unknown automatic capacity action")


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        try:
            exact = self.rfile.readline(MAX_REQUEST + 1)
            if len(exact) > MAX_REQUEST or not exact.endswith(b"\n"):
                raise ValueError("invalid automatic capacity request length")
            command = json.loads(exact, object_pairs_hook=strict_object)
            if not isinstance(command, dict):
                raise ValueError("invalid automatic capacity request")
            result = dispatch(self.server.config, self.server.ledger, command)
        except (KeyError, ValueError, TypeError, RecursionError, subprocess.CalledProcessError):
            result = {"error": "automatic_capacity_request_rejected"}
        except (OSError, subprocess.TimeoutExpired):
            result = {"error": "automatic_capacity_unavailable"}
        self.wfile.write(canonical(result).encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initialize", action="store_true")
    parser.add_argument("--disable", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    config = read(CONFIG)
    ledger = Ledger(JOURNAL, config["scope"])
    if args.initialize:
        ledger.initialize()
    elif args.disable:
        from automatic_capacity_plan import MAX_VALUE
        ledger.disable(MAX_VALUE)
    else:
        # A missing journal stays unavailable. Only explicit setup can create it.
        ledger.status()
        SOCKET.unlink(missing_ok=True)
        with socketserver.UnixStreamServer(str(SOCKET), Handler) as server:
            server.config, server.ledger = config, ledger
            os.chown(SOCKET, 0, SOCKET.parent.stat().st_gid)
            os.chmod(SOCKET, 0o660)
            try:
                server.serve_forever()
            finally:
                SOCKET.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
