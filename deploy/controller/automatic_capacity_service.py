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
from automatic_capacity_setup import Setup
from fleet_gate import EXTRA_CONFIG, EXTRA_JOURNAL, STATE, read, strict_object

CONFIG = EXTRA_CONFIG
JOURNAL = STATE / "private" / EXTRA_JOURNAL
SOCKET = Path("/var/lib/paperplanes-fleet-ops/automatic-capacity.sock")
MAX_REQUEST = 48 * 1024
STEP_SECONDS = 10


def passkey_response(value):
    fields(value, "credential_id authenticator_data client_data_json signature")
    if not all(isinstance(part, str) for part in value.values()):
        raise ValueError("invalid passkey response")


def dispatch(config, ledger, command, *, installed=None):
    """`installed` is None until the setup has a checked main server. Nothing can be approved or start before that."""
    action = command.get("action")
    if action == "status":
        fields(command, "action")
        return {**ledger.status(installed=installed), "offers": offers(installed) if installed else [],
                "default_lifetime_seconds": DEFAULT_LIFETIME}
    if action == "prepare":
        fields(command, "action instance_type lifetime_seconds monthly_micros")
        if installed is None:
            raise Declined("not_available")
        return ledger.prepare(installed, command)
    if action == "approve":
        fields(command, "action exact assertion")
        passkey_response(command["assertion"])
        return ledger.approve(command["exact"], command["assertion"], trust=config["passkeys"])
    if action == "disable":
        fields(command, "action revision epoch")
        number(command["revision"], low=0)
        return ledger.disable(command["revision"], epoch=command["epoch"])
    if action == "demand":
        fields(command, "action demand_id epoch")
        if installed is None:
            raise Declined("not_available")
        return ledger.demand(command["demand_id"], epoch=command["epoch"], installed=installed)
    if action in ("opening", "challenge"):
        fields(command, "action server epoch")
        return getattr(ledger, action)(command["server"], epoch=command["epoch"])
    if action == "retire":
        fields(command, "action server receipt epoch")
        return ledger.retire(command["server"], command["receipt"], epoch=command["epoch"])
    if action == "prepare_end":
        fields(command, "action server losses inventory epoch")
        return ledger.prepare_end(command["server"], command["losses"], command["inventory"], epoch=command["epoch"])
    if action == "end":
        fields(command, "action exact assertion epoch")
        passkey_response(command["assertion"])
        return ledger.end(command["exact"], command["assertion"], trust=config["passkeys"], epoch=command["epoch"])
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
            result = dispatch(self.server.config, self.server.ledger, command, installed=self.server.setup.installed())
        except Declined as reason:
            result = {"declined": reason.reason}
        except (KeyError, ValueError, TypeError, RecursionError, subprocess.CalledProcessError):
            result = {"error": "automatic_capacity_request_rejected"}
        except (OSError, subprocess.TimeoutExpired):
            result = {"error": "automatic_capacity_unavailable"}
        self.wfile.write(canonical(result).encode())


def look_after(setup, stopped):
    """One failed step changes nothing that the next step cannot pick up from the record."""
    while not stopped.wait(STEP_SECONDS):
        try:
            worker = setup.worker()
            if worker:
                worker.step()
        except Exception as error:
            # AWS messages can hold account details, so only the kind of failure goes to the log.
            print(canonical({"event": "automatic_capacity_step_failed", "kind": type(error).__name__}),
                  file=sys.stderr, flush=True)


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
            setup = Setup(ledger)
            server.config, server.ledger, server.setup = config, ledger, setup
            stopped = threading.Event()
            threading.Thread(target=look_after, args=(setup, stopped), daemon=True).start()
            os.chown(SOCKET, 0, SOCKET.parent.stat().st_gid)
            os.chmod(SOCKET, 0o660)
            try:
                server.serve_forever()
            finally:
                stopped.set()
                SOCKET.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
