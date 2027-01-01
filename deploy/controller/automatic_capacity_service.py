"""Local service for the optional automatic capacity controller."""
import argparse
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import threading

from automatic_capacity import Declined, Ledger
from automatic_capacity_plan import DEFAULT_LIFETIME, MAX_VALUE, canonical, fields, number, offers
from fleet_gate import read, strict_object

CONFIG = Path("/etc/pilot/automatic-capacity.json")
JOURNAL = Path("/var/lib/paperplanes-fleet-ops/private/automatic-capacity.sqlite3")
SOCKET = Path("/var/lib/paperplanes-fleet-ops/automatic-capacity.sock")
MAX_REQUEST = 48 * 1024
STEP_SECONDS = 10


def dispatch(config, ledger, command, *, launching=False):
    action = command.get("action")
    if action == "status":
        fields(command, "action")
        return {**ledger.status(), "offers": offers(config["installed"]), "default_lifetime_seconds": DEFAULT_LIFETIME}
    if action == "prepare":
        fields(command, "action instance_type lifetime_seconds monthly_micros")
        return ledger.prepare(config["installed"], command)
    if action == "approve":
        fields(command, "action exact assertion")
        fields(command["assertion"], "credential_id authenticator_data client_data_json signature")
        if not all(isinstance(value, str) for value in command["assertion"].values()):
            raise ValueError("invalid passkey response")
        return ledger.approve(command["exact"], command["assertion"], trust=config["passkeys"])
    if action == "disable":
        fields(command, "action revision epoch")
        number(command["revision"], low=0)
        return ledger.disable(command["revision"], epoch=command["epoch"])
    if action == "demand":
        fields(command, "action demand_id epoch")
        if not launching:
            raise Declined("not_available")
        return ledger.demand(command["demand_id"], epoch=command["epoch"])
    if action in ("opening", "challenge"):
        fields(command, "action server epoch")
        return getattr(ledger, action)(command["server"], epoch=command["epoch"])
    if action == "retire":
        fields(command, "action server receipt epoch")
        return ledger.retire(command["server"], command["receipt"], epoch=command["epoch"])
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
            result = dispatch(self.server.config, self.server.ledger, command, launching=self.server.launching)
        except Declined as reason:
            result = {"declined": reason.reason}
        except (KeyError, ValueError, TypeError, RecursionError, subprocess.CalledProcessError):
            result = {"error": "automatic_capacity_request_rejected"}
        except (OSError, subprocess.TimeoutExpired):
            result = {"error": "automatic_capacity_unavailable"}
        self.wfile.write(canonical(result).encode())


def look_after(worker, stopped):
    """One failed step changes nothing that the next step cannot pick up from the record."""
    while not stopped.wait(STEP_SECONDS):
        try:
            worker.step()
        except Exception as error:
            # AWS messages can hold account details, so only the kind of failure goes to the log.
            print(canonical({"event": "automatic_capacity_step_failed", "kind": type(error).__name__}),
                  file=sys.stderr, flush=True)


def adapters(config):
    """The parts that reach AWS and enroll servers come separately. Without them nothing can start."""
    return None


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
        ledger.disable(MAX_VALUE)
    else:
        # A missing journal stays unavailable. Only explicit setup can create it.
        ledger.status()
        SOCKET.unlink(missing_ok=True)
        with socketserver.UnixStreamServer(str(SOCKET), Handler) as server:
            worker = adapters(config)
            server.config, server.ledger, server.launching = config, ledger, worker is not None
            stopped = threading.Event()
            if worker:
                threading.Thread(target=look_after, args=(worker, stopped), daemon=True).start()
            os.chown(SOCKET, 0, SOCKET.parent.stat().st_gid)
            os.chmod(SOCKET, 0o660)
            try:
                server.serve_forever()
            finally:
                stopped.set()
                SOCKET.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
