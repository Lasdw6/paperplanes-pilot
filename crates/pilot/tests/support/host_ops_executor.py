"""Run a tick of the host executor against Pilot's inbox and admin socket."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace

installer, state, pilot_pid, action = sys.argv[1:]
sys.path.insert(0, installer)
spec = importlib.util.spec_from_file_location("host_ops", Path(installer) / "host-ops.py")
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
ops.STATE = Path(state)
ops.BIN = ops.STATE / "bin"
ops.PILOT_SOCKET = ops.STATE / "admin.sock"
ops.HOST_CONFIG = ops.STATE / "hosted.json"
ops.RELEASE_KEYS = ops.STATE / "release-keys.json"
ops.SPOT = ops.STATE / "spot"
ops.SPOT_LOCK = ops.STATE / "spot.lock"
ops.HOST_CONFIG.write_text(json.dumps({"enrollment": {"account_id": "account", "host_id": "host"}}))
ops.pwd.getpwnam = lambda _: SimpleNamespace(pw_uid=os.getuid())
identity = {"account_id": "account", "pilot_id": "pilot"}


def run(*args, **kwargs):
    assert args[:2] == ("systemctl", "show") or args == ("systemctl", "restart", ops.PILOT), args
    if args[1] == "restart":
        (ops.STATE / "restart-requested").touch()
        deadline = time.monotonic() + 10
        while not (ops.STATE / "restart-complete").exists():
            if time.monotonic() >= deadline:
                raise AssertionError("the fixture did not reconnect Pilot")
            time.sleep(0.01)
    return SimpleNamespace(stdout=pilot_pid)


ops.run = run
if action == "probe":
    print(json.dumps(ops.probe_pilot(identity, reconciled=True)))
    sys.exit()

ops.BIN.mkdir(exist_ok=True)
if not (ops.BIN / "pilot").exists():
    (ops.BIN / "pilot").write_text("old")
ops.time.time = lambda: 1100 if action == "early" else 1400
ops.local_pins = lambda: {"pilot": {"v1.2.3": "a" * 64, "v0.9.9": "c" * 64}}
# The subprocess runs as the CI user. Supply fixture public keys while using
# the production statement parser, OpenSSL verification and inbox reader.
vectors = json.loads((Path(installer) / "host-release-statement-vectors.json").read_bytes())
ops.RELEASE_KEYS.write_text(json.dumps(vectors["public_keys"]))
ops.root_json = lambda path, limit: json.loads(path.read_bytes())

def stage(work, releases, signed=()):
    if action == "apply":
        assert signed == {"pilot"} and releases["pilot"] == vectors["release"]
    assert action not in ("unpinned", "downgrade"), "a refused release must never reach staging"
    (work / "pilot").write_text("new")


ops.stage = stage
ops.enrollment_state = lambda: {"identity": identity}
ops.version = lambda *_: "1.0.0"
ops.wait_healthy = lambda *args, **kwargs: None
ops.poll_inbox()

request = json.loads((ops.STATE / "inbox/request.json").read_text())
status = ops.STATE / "status" / f"{request['id']}.json"
if action == "apply":
    assert (ops.BIN / "pilot").read_text() == "new"
if action in ("unpinned", "downgrade"):
    assert (ops.BIN / "pilot").read_text() == "old"
print(json.loads(status.read_text()) if status.exists() else "queued")
