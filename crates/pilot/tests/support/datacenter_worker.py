"""Runs the real install worker as root of a private filesystem, with stand-ins for system tools.

Usage: datacenter_worker.py PILOT_BINARY REPOSITORY CASE [ACME_TOOLS]
"""

import base64
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DISK = "0f2b8c1e-1111-4222-8333-444455556666"
STAGE = Path("/var/lib/pilot-assess-install")
JOURNAL = STAGE / "managed-install.json"
CALLS = Path("/var/calls")
CONFIG = Path("/etc/pilot")
SYSTEMD = Path("/etc/systemd/system")
POLICY = Path("/usr/sbin/policy-rc.d")
SOCKET = "/run/pilot-datacenter-install.sock"
FIXTURES = Path("/repo/contracts/datacenter-install-v1/fixtures")
V2 = Path("/repo/contracts/datacenter-install-v2")
# The real /usr is read-only here, with empty folders over the places the worker writes to.
ENTER = """
set -eu
mount -t tmpfs -o mode=755 none "$1"; cd "$1"
mkdir usr proc dev run tmp var etc repo
mount --rbind /usr usr; mount -o remount,bind,ro usr
for name in local sbin lib/ssl; do mount -t tmpfs -o mode=755 none "usr/$name"; done
for name in bin sbin lib lib64; do ln -s "usr/$name" "$name"; done
mount --rbind /dev dev; mount -t proc proc proc; mount --bind "$3" repo
echo root:x:0:0::/root:/bin/bash >etc/passwd; echo root:x:0: >etc/group
mkdir -p usr/local/bin; cp "$2" usr/local/bin/pilot
if [ -n "${5:-}" ]; then mkdir tools; mount --bind "$5" tools; fi
if [ -e /usr/sbin/mkfs.xfs ]; then cp /usr/sbin/mkfs.xfs usr/sbin/; fi
exec /usr/sbin/chroot . /usr/bin/python3 -B /repo/crates/pilot/tests/support/datacenter_worker.py --inside "$4"
"""
SYSTEMCTL = """#!/bin/bash
echo "systemctl $*" >>/var/calls
if [[ "$*" == show*ActiveEnterTimestampMonotonic* ]]; then cat /var/mounted-at; fi
if [[ "$1" == is-active && -e /var/stopped ]]; then exit 3; fi
"""
# Every host step prints and exits with what the case asked for.
HOST = """#!/bin/bash
echo "host $*" >>/var/calls
cat "/var/print-$1" 2>/dev/null
exit "$(cat "/var/exit-$1" 2>/dev/null || echo 0)"
"""
ACTIVATE = 'LISTEN_FDS=1 LISTEN_PID=$$ exec /usr/local/bin/pilot datacenter-install-worker-internal'


def write(path, text, mode=0o644):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text)
    Path(path).chmod(mode)


def stand_in(program, text):
    copy = f"/var/stand-in/{program}"
    write(copy, text, 0o755)
    subprocess.run(["mount", "--bind", copy, f"/usr/bin/{program}"], check=True)


def journal():
    return json.loads(JOURNAL.read_text())


def operation(**changes):
    saved = {
        "operation_id": "19c962ff-1780-43ce-a8ee-dc591a1386fa", "seq": 9, "phase": "removing", "step": "drain",
        "prep": None, "keys": None, "enrollment": None, "plan_sha256": "a" * 64, "removal_sha256": None,
        "plan": {"managed_pilot_id": "ours", "issued_at_ms": now(), "disk": {"filesystem_uuid": DISK},
                 "data": {"hostname": "sandboxes.example.test"}},
        "footprint_sha256": None, "stop_at_boundary": False, "format_handoff_recorded": True,
        "packages_started": True, "internet_profile": None, "internet_enabled": None,
        "internet_off_reason": None, "canary_attempt": 0, "completion": None, "error_code": None,
        "active_sandboxes": 0, "challenge": None, "activation": {"x": 1}, "cutover_done": True,
        "local_removal": True, "removed_at_ms": None, "receipt_at_ms": None, "pilot_removed": False,
    }
    write(JOURNAL, json.dumps(saved | changes), 0o600)
    CALLS.write_text("")


def now():
    return int(time.time() * 1000)


def calls(name="host"):
    return [line for line in CALLS.read_text().splitlines() if line.startswith(name)]


class worker:
    """The worker as systemd starts it, stopped at the end of the block like a power cut would."""

    def __init__(self, log=None):
        self.log = log

    def __enter__(self):
        Path(SOCKET).unlink(missing_ok=True)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(SOCKET)
        listener.listen(4)

        def activate():
            os.dup2(listener.fileno(), 3)
            os.set_inheritable(3, True)

        self.process = subprocess.Popen(
            ["/bin/bash", "-c", ACTIVATE], preexec_fn=activate, close_fds=False, start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "RUST_LOG": "info"}, stdout=self.log, stderr=self.log,
        )
        listener.close()
        return self

    def __exit__(self, *_):
        os.killpg(self.process.pid, signal.SIGKILL)
        self.process.wait()

    def until(self, reached):
        """Wait for a saved state. The worker looks at its journal every three seconds."""
        deadline = time.time() + 300
        while time.time() < deadline:
            saved = journal()
            if reached(saved):
                return saved
            time.sleep(0.05)
        raise AssertionError(f"never reached: {saved} {CALLS.read_text()}")

    def ask(self, request):
        with socket.socket(socket.AF_UNIX) as stream:
            # With a timeout set, a full queue refuses at once instead of waiting.
            stream.connect(SOCKET)
            stream.settimeout(30)
            stream.sendall(json.dumps(request).encode())
            stream.shutdown(socket.SHUT_WR)
            return json.loads(b"".join(iter(lambda: stream.recv(65536), b"")))["result"]


def failed(saved):
    return saved["error_code"]


def registered(saved):
    """The step after the account failed. Now and then the test CA refuses every try to make an
    account, and Pilot tries again a minute later."""
    return saved["step"] != "checking_address" and failed(saved)


def removed(saved):
    return saved["phase"] == "removed"


def hosted_pilot(unit=None, settings='[identity]\npilot_id = "ours"\n'):
    unit = unit or Path("/repo/install/pilot.service").read_text()
    write(SYSTEMD / "pilot.service", unit)
    write(CONFIG / "pilot.toml", settings)
    for name in ("runtime.env", "pilot-client.key", "hosted-enrollment.json", "hosted-lifecycle.token",
                 "hosted-customer-delete.token", "hosted-trust-admin.token", ".tmpAbC123/pilot-client.key"):
        write(CONFIG / name, "secret")
    write(CONFIG / "datacenter-host", "marker")
    write("/var/lib/pilot/hosted-state.json", "state")


def assessment():
    """The saved approval of a paired server, from the shared contract fixtures."""
    pin = (FIXTURES / "pin.json").read_text().strip()
    url = "https://console.example.test/"
    write(STAGE / "state.json", json.dumps({
        "label_key": [0] * 32, "approved_at": 1, "code_sha256": "", "key_pem": "", "console": url,
        "console_ca": None, "first_report": {}, "machine_key": None, "hostname": "host",
        "hide_image_names": False, "install_pin_sha256": hashlib.sha256(pin.encode()).hexdigest(),
        "pin_verified_at": 1, "install_started": True, "installed": True,
        "enrollment": {
            "schema": "", "pilot_id": "assessment", "account_id": json.loads(pin)["account_id"], "site": "",
            "mode": "", "certificate_pem": "", "client_ca_pem": "", "gateway_url": "wss://gateway.example.test/",
            "confirm_phrase": "", "install_pin": pin,
        },
    }), 0o600)


def disk_works():
    folder = Path("/var/lib/paperplanes-sandboxes")
    folder.mkdir(parents=True)
    stand_in("findmnt", f"#!/bin/bash\necho 'xfs {DISK} /'\n")
    return folder


def case_a_refused_drain_deletes_nothing():
    disk_works()
    for status, count, code in ((3, 2, "workloads_active"), (3, 0, "cleanup_unconfirmed"),
                                (1, 0, "cleanup_unconfirmed"), (4, 0, "disk_mount_failed")):
        write("/var/exit-drain", str(status))
        write("/var/print-sandboxes", str(count))
        operation()
        with worker() as run:
            saved = run.until(failed)
        assert (saved["step"], saved["error_code"], saved["active_sandboxes"]) == ("drain", code, count), saved
        assert calls()[0] == f"host drain {DISK}" and set(calls()[1:]) <= {"host sandboxes"}, calls()


def case_every_removal_step_runs_and_is_saved():
    hosted_pilot()
    policy = "#!/bin/sh\n# Paperplanes install: keep new services stopped\nexit 101\n"
    write(POLICY, policy, 0o755)
    write("/var/print-remove-runtime", "/etc/paperplanes/edited.conf\n")
    write("/var/print-hand-back-disk", "/etc/paperplanes/\n")
    write("/var/exit-clear-disk", "1")
    operation()
    with worker() as run:
        saved = run.until(failed)
    assert (saved["step"], saved["error_code"]) == ("clear_disk", "disk_mount_failed"), saved
    assert POLICY.exists() and (CONFIG / "pilot-client.key").exists()
    write("/var/exit-clear-disk", "0")
    with worker() as run:
        saved = run.until(removed)
    steps = [f"host drain {DISK}", f"host clear-disk {DISK}", f"host clear-disk {DISK}",
             "host remove-runtime", "host hand-back-disk"]
    assert calls() == steps, calls()
    assert saved["kept"] == ["/etc/paperplanes/", "/etc/paperplanes/edited.conf"], saved
    assert saved["pilot_removed"] and not POLICY.exists() and not CONFIG.exists()
    assert not (SYSTEMD / "pilot.service").exists() and not Path("/var/lib/pilot").exists()
    assert "systemctl stop pilot.service" in calls("systemctl")


def case_changed_files_of_the_hosted_pilot_never_block_removal():
    unit = Path("/repo/install/pilot.service").read_text().replace("[Service]", "[Service]\nEnvironment=A=b")
    settings = '[identity]\npilot_id = "ours"\nlog = debug\n'
    marker = str(CONFIG / "datacenter-host")
    hosted_pilot(unit, settings)
    write(SYSTEMD / "pilot.service.d/proxy.conf", "[Service]\n")
    write("/var/print-remove-runtime", marker)
    operation()
    with worker() as run:
        saved = run.until(removed)
    assert saved["kept"] == ["/etc/pilot/", marker, "/etc/pilot/pilot.toml", "/etc/systemd/system/pilot.service",
                             "/etc/systemd/system/pilot.service.d/"], saved
    assert sorted(os.listdir(CONFIG)) == ["datacenter-host", "pilot.toml"]
    assert (SYSTEMD / "pilot.service").read_text() == unit
    assert {"systemctl stop pilot.service", "systemctl disable pilot.service"} <= set(calls("systemctl"))


def case_edited_settings_are_kept_and_listed():
    write(CONFIG / "pilot.toml", "x")
    settings = '[identity]\npilot_id = "ours"\n'
    for digest, kept in ((hashlib.sha256(settings.encode()).hexdigest(), []),
                         ("b" * 64, ["/etc/pilot/", "/etc/pilot/pilot.toml"])):
        hosted_pilot(settings=settings)
        write(STAGE / "source/install/datacenter-host.sh", HOST)
        write(STAGE / "baseline.json", "{}")
        operation(pilot_settings_sha256=digest)
        with worker() as run:
            saved = run.until(removed)
        assert saved["kept"] == kept, saved


def case_another_pilot_is_left_alone():
    hosted_pilot(settings='[identity]\npilot_id = "another"\n')
    operation()
    with worker() as run:
        saved = run.until(removed)
    # Its own files stay, and the removal still ends.
    assert saved["kept"] == ["/etc/pilot/", "/etc/pilot/pilot.toml"], saved
    assert (CONFIG / "pilot-client.key").exists() and (SYSTEMD / "pilot.service").exists()
    assert not calls("systemctl stop") and not list(CONFIG.glob("hosted-*.token")), calls("systemctl")


def booted(ago):
    """This boot's clock, some milliseconds ago."""
    uptime = float(Path("/proc/uptime").read_text().split()[0])
    return {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "ms": int(uptime * 1000) - ago}


def case_the_wait_for_a_receipt_counts_only_time_with_the_server_on():
    limit = day = 24 * 60 * 60 * 1000
    done = {"phase": "removed", "step": "complete", "local_removal": False}
    hosted_pilot()
    # Long ago by the date, but the server was off or the date jumped ahead.
    other_boot = {"boot_id": "another boot", "ms": 0}
    operation(**done, removed_at_ms=now() - day, waited_ms=limit - 9000, waited_at=other_boot)
    with worker() as run:
        saved = run.until(lambda saved: saved["waited_at"] != other_boot)
    assert saved["waited_ms"] == limit - 9000, saved
    # Every start of the worker adds the time since the last look.
    for _ in range(2):
        time.sleep(1)
        before = saved
        with worker() as run:
            saved = run.until(lambda saved: saved["waited_at"] != before["waited_at"])
        assert saved["waited_ms"] >= before["waited_ms"] + 1000, saved
    assert not saved["pilot_removed"] and (CONFIG / "pilot-client.key").exists()
    assert not calls("systemctl"), calls("systemctl")
    # A date that was set back cannot keep it for ever.
    operation(**done, removed_at_ms=now() + day, waited_ms=limit - 5000, waited_at=booted(5000))
    with worker() as run:
        run.until(lambda saved: saved["pilot_removed"])
    assert not CONFIG.exists()


def case_the_owner_can_end_the_wait_for_a_receipt():
    receipt = json.loads((FIXTURES / "hosted-cleanup-receipt.json").read_text())
    done = {
        "phase": "removed", "step": "complete", "local_removal": False, "removed_at_ms": now(),
        "operation_id": receipt["operation_id"], "plan_sha256": receipt["plan_sha256"],
        "removal_sha256": receipt["remove_sha256"], "seq": receipt["seq"],
    }
    ask = {"verb": "managed", "action": "receipt", "receipt": receipt}
    remove = ["/usr/local/bin/pilot", "datacenter-remove", "--plan-sha256", receipt["plan_sha256"]]
    disconnect = ["/usr/local/bin/pilot", "disconnect", "--remove"]
    for receipts in (0, 6):
        # The first round removed this folder.
        STAGE.mkdir(exist_ok=True)
        STAGE.chmod(0o700)
        hosted_pilot()
        operation(**done)
        assessment()
        with worker() as run, ThreadPoolExecutor() as pool:
            shown = subprocess.run(remove, check=True, capture_output=True, text=True).stdout
            assert "sudo pilot disconnect --remove" in shown and "24 hours" in shown, shown
            # Receipts that arrive at the same moment either count or find nothing.
            answers = [pool.submit(run.ask, ask) for _ in range(receipts)]
            ended = subprocess.run(disconnect, check=False, capture_output=True, text=True)
            assert ended.returncode == 0, (ended.stdout, ended.stderr)
            for answer in answers:
                assert answer.result() in ({"Ok": {"accepted": True}}, {"Err": "not_found"}), answer.result()
            time.sleep(4)
        assert not CONFIG.exists() and not JOURNAL.exists(), list(CONFIG.glob("*"))
    # Before that, the answer depends on whether waiting helps. No worker runs here.
    STAGE.mkdir(exist_ok=True)
    STAGE.chmod(0o700)
    assessment()
    for state, answer in (({"phase": "removing", "step": "drain"}, "Wait a minute and try again."),
                          ({"phase": "removing", "step": "drain", "error_code": "workloads_active"}, "Finish the approved"),
                          ({"phase": "ready", "removed_at_ms": None}, "Finish the approved")):
        operation(**done | state)
        ended = subprocess.run(disconnect, check=False, capture_output=True, text=True)
        assert ended.returncode and answer in ended.stderr and JOURNAL.exists(), (state, ended)


def case_a_receipt_starts_its_own_wait():
    receipt = json.loads((FIXTURES / "hosted-cleanup-receipt.json").read_text())
    done = {
        "phase": "removed", "step": "complete", "local_removal": False, "removed_at_ms": now(),
        "operation_id": receipt["operation_id"], "plan_sha256": receipt["plan_sha256"],
        "removal_sha256": receipt["remove_sha256"], "seq": receipt["seq"],
    }
    hosted_pilot()
    operation(**done, waited_ms=14 * 60 * 1000)
    with worker() as run:
        answer = run.ask({"verb": "managed", "action": "receipt", "receipt": receipt})
        assert answer == {"Ok": {"accepted": True}}, answer
        saved = journal()
    assert saved["receipt_at_ms"] and saved["waited_ms"] < 5000 and not saved["pilot_removed"], saved
    late = now() + 24 * 60 * 60 * 1000
    operation(**done, receipt_at_ms=late, waited_ms=55 * 1000, waited_at=booted(5000))
    with worker() as run:
        run.until(lambda saved: saved["pilot_removed"])


def case_the_owner_is_told_what_to_do():
    write("/var/exit-drain", "3")
    write("/var/print-sandboxes", "0")
    remove = ["/usr/local/bin/pilot", "datacenter-remove", "--plan-sha256", "a" * 64]
    operation()
    with open("/var/shown", "w") as shown, subprocess.Popen(remove, stdout=shown) as command, worker() as run:
        try:
            run.until(lambda _: "restart the server" in Path("/var/shown").read_text())
        finally:
            command.kill()
    operation(phase="removed", step="complete", kept=["/etc/pilot/pilot.toml"])
    shown = subprocess.run(remove, check=True, capture_output=True, text=True).stdout
    assert "  /etc/pilot/pilot.toml\nMove or delete them before you install again" in shown, shown


def case_a_lost_disk_is_left_alone():
    write("/var/exit-drain", "4")
    write("/var/print-sandboxes", "3")
    write("/var/stopped", "")
    remove = ["/usr/local/bin/pilot", "datacenter-remove", "--plan-sha256", "a" * 64]
    operation()
    with open("/var/shown", "w") as shown, subprocess.Popen(remove, stdout=shown) as command, worker() as run:
        try:
            run.until(lambda _: "--disk-lost" in Path("/var/shown").read_text())
        finally:
            command.kill()
        assert "remove-runtime" not in CALLS.read_text(), CALLS.read_text()
    # The records of sandboxes on a lost disk are no reason to ask for their deletion.
    write("/var/exit-drain", "3")
    operation()
    with worker() as run:
        saved = run.until(lambda saved: saved["error_code"])
    assert saved["error_code"] == "disk_mount_failed", saved
    # A disk that works keeps the normal checks, whatever the owner says.
    folder = disk_works()
    refused = subprocess.run([*remove, "--disk-lost"], capture_output=True, text=True)
    assert refused.returncode and "The sandbox disk works" in refused.stderr, refused
    assert "disk_lost" not in journal() and not list(folder.iterdir())
    write("/var/stand-in/findmnt", "#!/bin/bash\nexit 1\n", 0o755)
    CALLS.write_text("")
    with worker():
        done = subprocess.run([*remove, "--disk-lost"], capture_output=True, text=True, timeout=90)
    assert done.returncode == 0, done
    assert "3 sandboxes were on the lost disk" in done.stdout and "everything on the lost disk" in done.stdout, done.stdout
    steps = [call.split()[1] for call in calls()]
    assert "clear-disk" not in steps, steps
    assert steps.index("remove-runtime") < steps.index("hand-back-disk"), steps


def case_a_disk_lost_after_the_drain_is_left_alone():
    write("/var/print-sandboxes", "0")
    write("/var/exit-clear-disk", "1")
    write("/var/stopped", "")
    remove = ["/usr/local/bin/pilot", "datacenter-remove", "--plan-sha256", "a" * 64]
    operation()
    with open("/var/shown", "w") as shown, subprocess.Popen(remove, stdout=shown) as command, worker() as run:
        try:
            run.until(lambda _: "--disk-lost" in Path("/var/shown").read_text().partition("clear_disk disk_mount_failed")[2])
        finally:
            command.kill()
    saved = journal()
    assert (saved["step"], saved["error_code"]) == ("clear_disk", "disk_mount_failed"), saved
    assert "remove-runtime" not in CALLS.read_text(), CALLS.read_text()
    # A disk that works is still cleared, whatever the owner says.
    folder = disk_works()
    refused = subprocess.run([*remove, "--disk-lost"], capture_output=True, text=True)
    assert refused.returncode and "The sandbox disk works" in refused.stderr, refused
    assert not journal().get("disk_lost") and not list(folder.iterdir())
    operation(step="clear_disk", disk_lost=True)
    with worker() as run:
        saved = run.until(failed)
    assert (saved["step"], saved["error_code"]) == ("clear_disk", "disk_mount_failed"), saved
    assert f"host clear-disk {DISK}" in calls(), calls()
    write("/var/stand-in/findmnt", "#!/bin/bash\nexit 1\n", 0o755)
    CALLS.write_text("")
    with worker():
        done = subprocess.run([*remove, "--disk-lost"], capture_output=True, text=True, timeout=90)
    assert done.returncode == 0 and "everything on the lost disk" in done.stdout, done
    steps = [call.split()[1] for call in calls()]
    assert "clear-disk" not in steps and "drain" not in steps, steps
    assert steps.index("remove-runtime") < steps.index("hand-back-disk"), steps


def case_a_damaged_sandbox_folder_is_named():
    write("/var/exit-drain", "3")
    jails = Path("/var/lib/paperplanes-sandboxes/jails/firecracker")
    write(jails / "good/vm.json", '{"owner": "internal"}')
    write(jails / "bad/vm.json", "{")
    remove = ["/usr/local/bin/pilot", "datacenter-remove", "--plan-sha256", "a" * 64]
    # With a sandbox that is still listed, the runtime cannot delete it because of that folder.
    for sandboxes in ("0", "1"):
        write("/var/print-sandboxes", sandboxes)
        operation()
        with open("/var/shown", "w") as shown, subprocess.Popen(remove, stdout=shown) as command, worker() as run:
            try:
                run.until(lambda _: f"damaged: {jails}/bad" in Path("/var/shown").read_text())
            finally:
                command.kill()
        assert f"{jails}/good" not in Path("/var/shown").read_text()


def case_setup_saves_the_digest_of_its_settings():
    assessment()
    shutil.move("/usr/local/bin/pilot", "/var/worker")
    write("/usr/local/bin/pilot", """#!/bin/bash
if [[ $1 != setup ]]; then exec /var/worker "$@"; fi
mkdir -p /etc/pilot; echo 'from setup' >/etc/pilot/pilot.toml
""", 0o755)
    empty = base64.urlsafe_b64encode(b"x").decode().rstrip("=")
    operation(
        phase="verifying", step="enroll_managed", activation=None, cutover_done=False, local_removal=False,
        plan=journal_plan(hosted_trust_sha256="c" * 64, gateway_url="wss://gateway.example.test/"),
        enrollment={"client_ca_pem": "ca", "certificate_pem": "certificate", "hosted_trust_bytes": empty},
        keys={"management_pem": "key", "authority_der": empty},
    )
    with worker() as run:
        saved = run.until(lambda saved: saved["step"] != "enroll_managed" or failed(saved))
    digest = hashlib.sha256(b"from setup\n").hexdigest()
    assert (saved["step"], saved.get("pilot_settings_sha256")) == ("activate", digest), saved


def case_a_day_old_approval_changes_nothing():
    assessment()
    changes = {"phase": "formatting", "step": "mount_disk", "local_removal": False, "activation": None}
    old = journal_plan(issued_at_ms=now() - 25 * 60 * 60 * 1000)
    operation(**changes, plan=old, format_handoff_recorded=False)
    with worker() as run:
        saved = run.until(failed)
    assert (saved["step"], saved["error_code"]) == ("mount_disk", "disk_changed"), saved
    assert not calls(), calls()
    # After the handoff the same step may finish at any age.
    operation(**changes, plan=old)
    write("/var/exit-start", "1")
    with worker() as run:
        run.until(lambda _: calls() == [f"host mount {DISK}"])


def journal_plan(**changes):
    operation()
    return journal()["plan"] | changes


def case_a_wrong_formatter_stops_before_any_package():
    assessment()
    write("/tmp/deb/DEBIAN/control", "Package: xfsprogs\nVersion: 1\nArchitecture: all\n"
          "Maintainer: Test <test@example.test>\nDescription: wrong build\n")
    write("/tmp/deb/usr/sbin/mkfs.xfs", "another build", 0o755)
    package = STAGE / "packages/xfsprogs.deb"
    package.parent.mkdir(mode=0o700)
    subprocess.run(["dpkg-deb", "--build", "/tmp/deb", package], check=True, stdout=subprocess.DEVNULL)
    for name in ("apt-get", "dpkg"):
        stand_in(name, f'#!/bin/bash\necho "{name} $*" >>/var/calls\n')
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    packages = [{"name": "xfsprogs", "version": "1", "sha256": digest}]
    operation(phase="staging", step="install_packages", plan=journal_plan(packages=packages))
    with worker() as run:
        saved = run.until(failed)
    assert (saved["step"], saved["error_code"]) == ("install_packages", "package_plan_changed"), saved
    assert not calls("apt-get") and not calls("dpkg") and not POLICY.exists(), CALLS.read_text()


def case_a_power_cut_after_the_packages_repeats_their_setup():
    assessment()
    if not Path("/usr/sbin/mkfs.xfs").exists():
        assert "PILOT_REQUIRE_NAMESPACE_TESTS" not in os.environ, "needs xfsprogs"
        print("skipped: needs xfsprogs")
        return
    # Installing the package writes /var/made, like a setup script that never flushes its files.
    stand_in("apt-get", """#!/bin/bash
echo "apt-get $*" >>/var/calls
if [[ " $* " == *" download "* ]]; then printf archive >tool_1_all.deb; exit; fi
if [[ ! -e /var/installed || " $* " == *" --reinstall "* ]]; then echo made >/var/made; touch /var/installed; fi
""")
    stand_in("dpkg", "#!/bin/bash\n")
    # The worker looks at the package once more after the install. The power fails right there.
    stand_in("dpkg-query", """#!/bin/bash
[[ -e /var/installed ]] || exit 1
if [[ -e /var/hold ]]; then touch /var/holding; sleep 1000; fi
printf 'installed 1'
""")
    made, archive = Path("/var/made"), STAGE / "packages/tool.deb"
    digest = hashlib.sha256(b"archive").hexdigest()
    packages = [{"name": "tool", "version": "1", "sha256": digest}]
    operation(phase="staging", step="install_packages", plan=journal_plan(packages=packages), format_handoff_recorded=False)
    write("/var/hold", "")
    with worker():
        deadline = time.time() + 300
        while not Path("/var/holding").exists():
            assert time.time() < deadline, (journal(), CALLS.read_text())
            time.sleep(0.05)
        assert made.read_text() == "made\n"
    saved = journal()
    assert (saved["step"], saved["error_code"]) == ("install_packages", None), saved
    # Both files were never flushed, so they come back empty.
    for torn in (made, archive):
        torn.write_text("")
    Path("/var/hold").unlink()
    with worker() as run:
        saved = run.until(lambda saved: saved["step"] != "install_packages" or failed(saved))
    assert saved["step"] == "check_disk", (saved, CALLS.read_text())
    assert made.read_text() == "made\n" and archive.read_text() == "archive", CALLS.read_text()


def case_a_power_cut_empties_the_package_indexes():
    assessment()
    Path("/etc/apt/apt.conf.d").mkdir(parents=True)
    write("/etc/apt/sources.list.d/ubuntu.sources", "Types: deb\nURIs: http://archive.example.test/\nSuites: noble\n"
          "Components: main\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
    archive = hashlib.sha256(b"archive").hexdigest()
    # Like the real one, update leaves an index alone that is there already, and works with what it holds.
    stand_in("apt-get", """#!/bin/bash
index=/var/lib/pilot-assess-install/apt/lists/index
echo "apt-get $*" >>/var/calls
case " $* " in
    *" update "*) [[ -e $index ]] || { echo "apt-get fetches" >>/var/calls; echo tool >$index; } ;;
    *" --simulate "*) [[ -s $index ]] && echo "Inst tool (1 Ubuntu:24.04/noble [all])" ;;
    *) exit 1 ;;
esac
""")
    stand_in("apt-cache", f"""#!/bin/bash
printf 'Package: tool\\nVersion: 1\\nArchitecture: all\\nSHA256: {archive}\\n'
""")
    stand_in("dpkg-query", "#!/bin/bash\nexit 1\n")
    packages = [{"name": "tool", "version": "1", "architecture": "all", "sha256": archive}]
    index, owner = STAGE / "apt/lists/index", STAGE / "apt/boot_id"
    setup = {"phase": "staging", "step": "install_packages", "format_handoff_recorded": False, "packages_started": False}

    def planned():
        """The plan is confirmed as soon as the worker goes on and downloads the package."""
        operation(**setup, plan=journal_plan(packages=packages))
        with worker() as run:
            run.until(failed)
        assert any(" download tool=1" in call for call in calls("apt-get")), CALLS.read_text()
        return "apt-get fetches" in calls("apt-get")

    # Written before the power cut and never flushed.
    for torn in ("another boot", ""):
        write(index, "")
        write(owner, torn)
        assert planned() and index.read_text() == "tool\n"
    # The same boot keeps what it has.
    assert not planned()


def case_requests_after_a_removal():
    assessment()
    request = json.loads((FIXTURES / "prepare.json").read_text())
    cancel = json.loads((FIXTURES / "cancel.json").read_text())
    done = {"phase": "removed", "step": "complete", "local_removal": False, "removed_at_ms": now()}
    # The record has to outlive the Pilot that it still has to delete.
    operation(**done)
    with worker() as run:
        assert run.ask(request) == {"Err": "busy"}
        # An install that never got saved here can still be cancelled.
        answer = run.ask(cancel)["Ok"]
        assert (answer["operation_id"], answer["phase"]) == (cancel["operation_id"], "cancelled"), answer
        assert journal()["phase"] == "removed"
    operation(**done, pilot_removed=True)
    with worker() as run:
        answer = run.ask(request)
        assert "Err" in answer and answer != {"Err": "busy"}, answer


def case_the_hosted_pilot_asks_about_either_kind_of_install_once():
    assessment()
    write("/var/mounted-at", "ActiveEnterTimestampMonotonic=8123456\n")
    saved = {"phase": "ready", "step": "complete", "local_removal": False}
    status = json.loads((FIXTURES / "status.json").read_text())
    for kind, other_kind in ((None, V2 / "fixtures"), ("address", FIXTURES)):
        operation(**saved, operation_id=status["operation_id"],
                  managed=kind and {"keys": {"proof_pem": "", "account_pem": ""}, "nonces": [], "proofs": {"signed": []}})

        def about(params):
            return run.ask({"verb": "managed", "action": "install", "params": params})

        with open("/var/log-worker", "w") as log, worker(log) as run:
            answer = about(status)
            assert answer["Ok"]["phase"] == "ready", (kind, answer)
            assert "request refused" not in Path("/var/log-worker").read_text(), (kind, Path("/var/log-worker").read_text())
            # A real refusal still gets its answer and its line.
            other = about(status | {"operation_id": str(uuid.uuid4())})
            assert other == {"Err": "not_found"}, (kind, other)
            assert Path("/var/log-worker").read_text().count("request refused") == 1, kind
            # Nothing but a question or a removal comes in this way, and a removal has to fit the install.
            assert about({"verb": "stop"}) == {"Err": "invalid_params"}, kind
            misfit = json.loads((other_kind / "remove.json").read_text())
            assert about(misfit) == {"Err": "invalid_params"}, kind
        assert journal()["phase"] == "ready" and journal()["removal_sha256"] is None, kind


def case_a_mount_missed_at_boot_is_tried_again():
    for since, expected in (("0", ["host start"]), ("8123456", [])):
        write("/var/mounted-at", f"ActiveEnterTimestampMonotonic={since}\n")
        operation(phase="ready", step="complete", local_removal=False)
        with worker() as run:
            run.until(failed)
        assert [call for call in calls() if call == "host start"] == expected, calls()


def case_a_renewed_certificate_is_loaded():
    write("/var/mounted-at", "ActiveEnterTimestampMonotonic=5\n")
    write("/usr/lib/ssl/openssl.cnf", "[req]\ndistinguished_name = name\n[name]\n")
    tls, loaded = Path("/etc/paperplanes/datacenter-tls"), Path("/run/paperplanes-datacenter-proxy/certificate.sha256")

    tls.mkdir(parents=True)

    def issue(key):
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-subj", "/CN=test", "-addext", "subjectAltName=DNS:sandboxes.example.test", "-days", "30",
             "-keyout", key, "-out", tls / "fullchain.pem"], check=True, capture_output=True)
        write("/usr/lib/ssl/cert.pem", (tls / "fullchain.pem").read_text())
        (tls / "privkey.pem").chmod(0o600)

    write(loaded, "the one from setup")
    reload = "systemctl reload paperplanes-datacenter-proxy.service"
    issue(tls / "privkey.pem")
    operation(phase="ready", step="complete", local_removal=False)
    with worker() as run:
        run.until(failed)
    digest = hashlib.sha256((tls / "fullchain.pem").read_bytes() + b"\0" + (tls / "privkey.pem").read_bytes())
    assert loaded.read_text() == digest.hexdigest() and reload in calls("systemctl"), CALLS.read_text()
    # A certificate without its key never replaces the one in use.
    issue("/tmp/other.pem")
    operation(phase="ready", step="complete", local_removal=False)
    with worker() as run:
        run.until(failed)
    assert loaded.read_text() == digest.hexdigest() and reload not in calls("systemctl")


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, check=True, capture_output=True).stdout


def public_key(pem):
    return openssl("pkey", *([] if b"PRIVATE" in pem else ["-pubin"]), "-pubout", "-outform", "DER", data=pem)


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def prepared_address():
    """A saved preparation from the shared fixtures, with keys that belong to it."""
    assessment()
    Path("/usr/sbin/ip").symlink_to("/usr/bin/ip")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    response = json.loads((V2 / "fixtures/prepare-result.json").read_text())
    proof, account = (openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256") for _ in "12")
    prep = json.loads(unb64(response["prep_bytes"]))
    prep["tls_proof_spki_sha256"] = hashlib.sha256(public_key(proof)).hexdigest()
    prep["acme_account_spki_sha256"] = hashlib.sha256(public_key(account)).hexdigest()
    raw = json.dumps(prep, separators=(",", ":")).encode()
    seed = bytes.fromhex(json.loads((V2 / "vectors.json").read_text())["authority_test_seed"])
    authority = bytes.fromhex("302e020100300506032b657004220420") + seed
    operation(
        operation_id=prep["operation_id"], phase="prepared", step="prepare", plan=None, plan_sha256=None,
        prep=response | {"prep_bytes": b64(raw)}, activation=None, cutover_done=False, local_removal=False,
        keys={"management_pem": "key", "authority_der": b64(authority)},
        managed={"keys": {"proof_pem": proof.decode(), "account_pem": account.decode()}, "nonces": [], "proofs": {"signed": []}},
    )
    write("/tmp/authority.pem", openssl("pkey", "-inform", "DER", "-pubout", data=authority).decode())
    return prep, hashlib.sha256(raw).hexdigest()


def v2(request, request_id=None):
    return {"verb": "v2", "request_id": request_id or str(uuid.uuid4()), "params": request}


def proof_request(prep, **changes):
    return {"verb": "endpoint-proof", "operation_id": prep["operation_id"], "revision": 1,
            "nonce": os.urandom(32).hex(), "expires_at_ms": now() + 30_000} | changes


def served(name, family=socket.AF_INET):
    """The digest of the key that port 443 serves for a name."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with socket.socket(family) as stream:
        stream.settimeout(5)
        stream.connect(("127.0.0.1" if family == socket.AF_INET else "::1", 443))
        with context.wrap_socket(stream, server_hostname=name) as tls:
            pem = ssl.DER_cert_to_PEM_cert(tls.getpeercert(True)).encode()
    return hashlib.sha256(public_key(openssl("x509", "-pubkey", "-noout", data=pem))).hexdigest()


def listening():
    rows = [row.split() for name in ("tcp", "tcp6") for row in Path("/proc/net", name).read_text().splitlines()[1:]]
    return sorted(int(row[1].rpartition(":")[2], 16) for row in rows if row[3] == "0A")


def case_an_address_is_proven_on_port_443_only():
    prep, digest = prepared_address()
    name, key = prep["hostname"], prep["tls_proof_spki_sha256"]
    request, request_id = proof_request(prep), str(uuid.uuid4())
    with worker() as run:
        assert run.ask({"verb": "status", "operation_id": prep["operation_id"]}) == {"Err": "not_found"}
        assert run.ask(v2(request, "not-an-id")) == {"Err": "invalid_params"}
        assert run.ask(v2(proof_request(prep, revision=2))) == {"Err": "not_found"}
        assert listening() == [], listening()
        answer = run.ask(v2(request, request_id))["Ok"]
        body = json.loads(answer["body"])
        assert answer["request_id"] == request_id and body == {
            "account_id": prep["account_id"], "host_id": None, "pilot_id": prep["assessment_id"],
            "operation_id": prep["operation_id"], "revision": 1, "plan_sha256": digest, "session_nonce": None,
            "nonce": request["nonce"], "expires_at_ms": request["expires_at_ms"], "hostname": name,
            "addresses": prep["addresses"], "served_spki_sha256": key, "cert_not_after_ms": None,
            "acme_account_url": None, "phase": "prepared"}, answer
        lines = ["paperplanes.host-authority.v1", "POST", "/authorize/datacenter-endpoint",
                 hashlib.sha256(answer["body"].encode()).hexdigest(), request_id, str(answer["issued_at"])]
        write("/tmp/message", "\n".join(lines))
        Path("/tmp/signature").write_bytes(unb64(answer["signature"]))
        openssl("pkeyutl", "-verify", "-pubin", "-inkey", "/tmp/authority.pem", "-rawin", "-in", "/tmp/message",
                "-sigfile", "/tmp/signature")
        assert listening() == [443, 443], listening()
        assert served(name) == key and served(name, socket.AF_INET6) == key
        for other in ("p-other.example.test", None):
            try:
                served(other)
            except ssl.SSLError:
                continue
            raise AssertionError(f"served {other}")
        assert run.ask(v2(request)) == {"Err": "approval_replayed"}
        saved = journal()["managed"]
        assert saved["proofs"]["signed"] == [hashlib.sha256(answer["body"].encode()).hexdigest()], saved
    # The port closes with the worker, and a used nonce stays used.
    with worker() as run:
        assert run.ask(v2(request)) == {"Err": "approval_replayed"}
        assert run.ask(v2(proof_request(prep, expires_at_ms=now() - 1))) == {"Err": "approval_expired"}
        assert listening() == [], listening()
        assert "Ok" in run.ask(v2(proof_request(prep))) and listening() == [443, 443]
        cancelled = run.ask(v2({"verb": "cancel", "operation_id": prep["operation_id"]}))
        assert cancelled["Ok"]["phase"] == "cancelled" and listening() == [], cancelled
        assert run.ask(v2(proof_request(prep))) == {"Err": "forbidden"}
    assert journal()["managed"]["keys"] is None and not calls(), CALLS.read_text()


def case_a_nonce_stays_used_when_the_power_fails_during_its_proof():
    prep, _ = prepared_address()
    for _ in range(25):
        request, before = proof_request(prep), journal()["managed"]["proofs"]["signed"]
        with worker() as run:
            def ask():
                with contextlib.suppress(OSError, ValueError):
                    run.ask(v2(request))
            asking = threading.Thread(target=ask)
            asking.start()
            deadline = time.time() + 60
            while request["nonce"] not in [nonce for nonce, _ in journal()["managed"]["nonces"]]:
                assert time.time() < deadline, "the nonce was never saved"
        asking.join()
        early = journal()["managed"]["proofs"]["signed"] == before
        with worker() as run:
            assert run.ask(v2(request)) == {"Err": "approval_replayed"}
        if early:
            return
    raise AssertionError("the nonce was never saved before the proof was made")


def case_a_used_port_is_left_alone():
    prep, _ = prepared_address()
    with socket.socket() as other, worker() as run:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("127.0.0.1", 443))
        other.listen()
        assert run.ask(v2(proof_request(prep))) == {"Err": "runtime_conflict"}
        assert listening() == [443], listening()
        assert journal()["phase"] == "prepared" and journal()["managed"]["proofs"]["signed"] == []


def case_addresses_come_from_the_servers_own_interfaces():
    prepared_address()

    def ip(*args):
        subprocess.run(["ip", *args], check=True)

    with worker() as run:
        nothing = {"address": None, "reason": "none"}
        assert run.ask(v2({"verb": "address-candidates"})) == {"Ok": {"ipv4": nothing, "ipv6": nothing}}
        ip("link", "add", "wan", "type", "veth", "peer", "name", "far")
        ip("address", "add", "9.9.9.9/24", "dev", "wan")
        ip("-6", "address", "add", "2620:fe::fe/64", "dev", "wan", "nodad")
        for name in ("wan", "far"):
            ip("link", "set", name, "up")
        ip("route", "add", "default", "via", "9.9.9.1")
        ip("-6", "route", "add", "default", "via", "2620:fe::1")
        assert run.ask(v2({"verb": "address-candidates"})) == {"Ok": {
            "ipv4": {"address": "9.9.9.9", "reason": "found"}, "ipv6": {"address": "2620:fe::fe", "reason": "found"}}}
        assert listening() == [], listening()


# Runs the proxy the way its unit does. A real systemd is only in the tests on a whole machine.
PROXY = """#!/bin/bash
echo "systemctl $*" >>/var/calls
unit=paperplanes-datacenter-proxy.service
if [[ "${!#}" == "$unit" && "$1" =~ ^(restart|stop)$ ]]; then
    if [[ -e /run/caddy.pid ]]; then kill "$(cat /run/caddy.pid)"; rm /run/caddy.pid; sleep 0.3; fi
fi
if [[ "$1 ${!#}" == "restart $unit" ]]; then
    export CREDENTIALS_DIRECTORY=/run/credentials/$unit HOME=/var/lib/paperplanes-caddy
    mkdir -p "$CREDENTIALS_DIRECTORY" /run/paperplanes-datacenter-proxy "$HOME"
    cp /var/lib/pilot-assess-install/{caddy.json,ca-roots.pem} "$CREDENTIALS_DIRECTORY/"
    /usr/local/bin/paperplanes-caddy run --config "$CREDENTIALS_DIRECTORY/caddy.json" >/dev/null 2>/var/caddy.log </dev/null &
    echo $! >/run/caddy.pid
fi
"""
RESOLVE = """#!/bin/bash
kind="${4#--type=}"
[[ -s "/var/dns-$kind" ]] || exit 1
while read -r data; do echo "$5 IN $kind $data -- link: eth0"; done <"/var/dns-$kind"
"""
CA = "https://ca.example.test:14000/dir"


def fetch(url):
    return subprocess.run(["curl", "-ksSf", url], check=True, capture_output=True, text=True).stdout


def ready(check):
    deadline = time.time() + 90
    while not check():
        assert time.time() < deadline, ("a test program did not start", ca_state())
        time.sleep(0.05)


CA_PROGRAMS = {}


def ca_answers():
    return subprocess.run(["curl", "-ksSf", "--max-time", "5", "-o", "/dev/null", "https://127.0.0.1:14000/dir"],
                          check=False, capture_output=True).returncode == 0


def ca_state():
    """Tells a broken test machine from a broken worker."""
    return "\n".join([
        *(f"{name}: {'running' if program.poll() is None else f'ended with {program.returncode}'}" for name, program in CA_PROGRAMS.items()),
        f"the test CA {'answers' if ca_answers() else 'does not answer'}", Path("/var/pebble.log").read_text()[-3000:]])


def test_ca():
    """Start a real ACME server that asks this private network for every name."""
    write("/usr/lib/ssl/openssl.cnf", "[req]\ndistinguished_name = name\n[name]\n")
    write("/etc/hosts", "127.0.0.1 localhost ca.example.test\n")
    for address in ("9.9.9.9/32", "2620:fe::fe/128"):
        subprocess.run(["ip", "address", "add", address, "dev", "lo"], check=True)
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
            "-subj", "/CN=test", "-addext", "subjectAltName=DNS:ca.example.test", "-keyout", "/tmp/ca.key", "-out", "/tmp/ca.pem")
    write("/tmp/pebble.json", json.dumps({"pebble": {
        "listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
        "certificate": "/tmp/ca.pem", "privateKey": "/tmp/ca.key", "httpPort": 80, "tlsPort": 443}}))
    quiet = {"stdout": open("/var/pebble.log", "w"), "stderr": subprocess.STDOUT}
    CA_PROGRAMS["DNS"] = subprocess.Popen(["/tools/pebble-challtestsrv", "-defaultIPv4", "", "-defaultIPv6", "", "-http01", "", "-https01", "",
                      "-tlsalpn01", "", "-doh", "", "-dnsserver", "127.0.0.1:8053", "-management", "127.0.0.1:8055"], **quiet)
    CA_PROGRAMS["CA"] = subprocess.Popen(["/tools/pebble", "-config", "/tmp/pebble.json", "-dnsserver", "127.0.0.1:8053"],
                                         env={"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "20"}, **quiet)
    ready(lambda: {8055, 14000, 15000} <= set(listening()) and ca_answers())
    return Path("/tmp/ca.pem").read_text() + fetch("https://127.0.0.1:15000/roots/0")


def visible(kind, name, *values):
    """Publish records both for the CA and for this server's own resolver."""
    write(f"/var/dns-{kind}", "".join(f"{value}\n" for value in values))
    if kind in ("A", "AAAA"):
        body = json.dumps({"host": name, "addresses": values})
        subprocess.run(["curl", "-sSf", "-d", body, f"http://127.0.0.1:8055/add-{kind.lower()}"], check=True)


def accepted_address(step):
    """A saved, accepted plan for the shared address and the test CA, right before a step."""
    prep, _ = prepared_address()
    stand_in("systemctl", PROXY)
    stand_in("resolvectl", RESOLVE)
    stand_in("journalctl", "#!/bin/bash\ncat /var/caddy.log\n")
    saved = journal()
    saved["managed"]["ca_root_pem"] = test_ca()
    plan = json.loads((V2 / "fixtures/install-plan.json").read_text())
    plan["issued_at_ms"] = now()
    plan["data"].update(ca_directory=CA, acme_account_spki_sha256=prep["acme_account_spki_sha256"])
    (STAGE / "artifacts").mkdir()
    shutil.copy("/tools/caddy.tar.gz", STAGE / "artifacts/caddy.tar.gz")
    trust = (V2 / "fixtures/hosted-trust.json").read_bytes()
    changes = {"phase": "staging", "step": step, "plan": plan, "plan_sha256": "d" * 64,
               "enrollment": {"hosted_trust_bytes": b64(trust)}, "format_handoff_recorded": False}
    write(JOURNAL, json.dumps(saved | changes), 0o600)
    return prep, plan


def again(step):
    """What resuming does: run a saved step now."""
    saved = journal() | {"phase": "staging", "step": step, "error_code": None}
    saved["managed"]["retry_at_ms"] = None
    write(JOURNAL, json.dumps(saved), 0o600)


def caa_records(url):
    return (f'0 issue "letsencrypt.org; accounturi={url}; validationmethods=tls-alpn-01"', '0 issuewild ";"')


def console_word(plan, verb, kind, signer, claims):
    """What the Console signs about an address."""
    scalar = hashlib.sha256(f"paperplanes fixture {signer}".encode()).digest()
    # A P-256 private key without its public half, which openssl works out itself.
    key = bytes.fromhex("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420") + scalar
    write("/tmp/signer.pem", openssl("pkey", "-inform", "DER", data=key).decode())
    seconds = int(time.time())
    claims = {"account_id": plan["account_id"], "host_id": plan["host_id"], "managed_pilot_id": plan["managed_pilot_id"],
              "operation_id": plan["operation_id"], "endpoint_revision": 1, "endpoint_sha256": "d" * 64,
              "iat": seconds, "exp": seconds + 30} | claims
    head = {"alg": "ES256", "kid": "fixture-endpoint-verifier", "typ": kind}
    text = ".".join(b64(json.dumps(part).encode()) for part in (head, claims))
    der = openssl("dgst", "-sha256", "-sign", "/tmp/signer.pem", data=text.encode())
    size = der[3]
    numbers = der[4:4 + size], der[6 + size:]
    signature = b"".join(number[-32:].rjust(32, b"\0") for number in numbers)
    return {"verb": verb, "operation_id": plan["operation_id"], "authorization": f"{text}.{b64(signature)}"}


def confirmation(plan, proof, signer="endpoint verifier", **changes):
    """The address works from outside."""
    return console_word(plan, "endpoint-confirm", "pp-datacenter-endpoint+jwt", signer, {
        "https_proof_sha256": hashlib.sha256(proof["body"].encode()).hexdigest(),
        "proof_request_id": proof["request_id"]} | changes)


def publication(plan, url, signer="endpoint verifier", kind="pp-datacenter-dns+jwt", **changes):
    """Every name server returns exactly the approved records."""
    return console_word(plan, "endpoint-published", kind, signer, {
        "hostname": plan["data"]["hostname"], "addresses": plan["data"]["addresses"], "acme_account_url": url} | changes)


def case_acme_a_certificate_and_a_confirmed_check_come_before_the_disk():
    prep, plan = accepted_address("checking_address")
    name, proof_key = prep["hostname"], prep["tls_proof_spki_sha256"]
    status = v2({"verb": "status", "operation_id": plan["operation_id"]})
    # While the CA does not answer there is no account yet. The Console has to send its word again.
    CA_PROGRAMS["CA"].send_signal(signal.SIGSTOP)
    with worker() as run:
        for _ in range(3):
            assert run.ask(v2(publication(plan, "https://ca.example.test:14000/my-account/1"))) == {"Err": "busy"}
        assert not journal()["managed"].get("account_url") and not journal()["managed"].get("published"), journal()
    CA_PROGRAMS["CA"].send_signal(signal.SIGCONT)
    again("checking_address")
    with worker() as run:
        # The next step needs the internet, which is not here. The account is already saved.
        saved = run.until(registered)
        url = saved["managed"]["account_url"]
        assert saved["step"] == "stage_artifacts" and url.startswith("https://ca.example.test:14000/"), saved
        proof = run.ask(v2(proof_request(prep)))
        body = json.loads(proof["Ok"]["body"])
        assert (body["phase"], body["acme_account_url"], body["host_id"], body["plan_sha256"]) == (
            "accepted", url, plan["host_id"], "d" * 64), proof
    # A power cut before the account was saved finds the same account again.
    saved = journal()
    saved["managed"]["account_url"] = None
    write(JOURNAL, json.dumps(saved), 0o600)
    again("checking_address")
    with worker() as run:
        assert run.until(registered)["managed"]["account_url"] == url
    # Its own resolver already shows the right records. Without the Console's word no order starts.
    visible("CAA", name, *caa_records(url))
    write("/var/dns-A", "9.9.9.9\n")
    write("/var/dns-AAAA", "2620:fe::fe\n")
    for step in ("publishing_dns", "issuing_certificate"):
        again(step)
        with worker() as run:
            saved = run.until(failed)
            assert (saved["step"], saved["error_code"], saved["phase"]) == (step, "dns_pending", "staging"), saved
            assert run.ask(status)["Ok"]["retry_at_ms"] > now() and listening().count(443) == 0
    again("publishing_dns")
    for kind in ("A", "AAAA", "CAA"):
        Path(f"/var/dns-{kind}").unlink()
    with worker() as run:
        for changes in ({"acme_account_url": url + "0"}, {"addresses": ["9.9.9.9"]}, {"host_id": "x"},
                        {"hostname": "p-" + "f" * 32 + ".run.paperplanes.sh"}, {"endpoint_sha256": "e" * 64},
                        {"endpoint_revision": 2}, {"signer": "hosted signer"}, {"kind": "pp-datacenter-endpoint+jwt"}):
            assert run.ask(v2(publication(plan, url, **changes))) == {"Err": "approval_invalid"}, changes
        assert run.ask(v2(publication(plan, url, iat=1, exp=31))) == {"Err": "approval_expired"}
        assert not journal()["managed"]["published"]
        assert "Ok" in run.ask(v2(publication(plan, url))) and journal()["managed"]["published"]
        seq = journal()["seq"]
        run.ask(v2(publication(plan, url)))
        assert journal()["seq"] == seq or failed(journal()), journal()
    # The word survives a power cut. The server still wants to see the records itself.
    with worker() as run:
        assert run.until(failed)["error_code"] == "dns_pending"
        assert run.ask(status)["Ok"]["retry_at_ms"] > now() and journal()["phase"] == "staging"
        visible("A", name, "9.9.9.9")
        visible("CAA", name, *caa_records(url + "0"))
        again("publishing_dns")
        assert run.until(failed)["error_code"] == "dns_conflict"
        # An address nobody approved also stops it.
        visible("CAA", name, *caa_records(url))
        visible("AAAA", name, "2620:fe::fe", "2620:fe::1")
        again("publishing_dns")
        assert run.until(failed)["error_code"] == "dns_conflict"
        assert listening().count(443) == 0, listening()
        visible("AAAA", name, "2620:fe::fe")
        again("publishing_dns")
        run.until(lambda saved: saved["managed"]["certificate"] or failed(saved))
        shown = run.ask(status)["Ok"]
        assert shown["step"] == "checking_https" and shown["certificate"]["trusted"], (shown, Path("/var/caddy.log").read_text())
        assert "error_code" not in shown and "https_proof_sha256" not in shown, shown
        assert served(name) == served(name, socket.AF_INET6) != proof_key
        assert 80 not in listening(), listening()
        first, second = (run.ask(v2(proof_request(prep)))["Ok"] for _ in "12")
        body = json.loads(first["body"])
        assert body["phase"] == "issued" and body["served_spki_sha256"] == served(name), body
        assert body["cert_not_after_ms"] == shown["certificate"]["not_after_ms"], body
        for changes, code in (({"endpoint_sha256": "e" * 64}, "approval_invalid"), ({"host_id": "x"}, "approval_invalid"),
                              ({"https_proof_sha256": "e" * 64}, "approval_invalid"),
                              ({"proof_request_id": second["request_id"]}, "approval_invalid"),
                              ({"endpoint_revision": 2}, "approval_invalid"), ({"signer": "hosted signer"}, "approval_invalid"),
                              ({"iat": 1, "exp": 31}, "approval_expired")):
            assert run.ask(v2(confirmation(plan, first, **changes))) == {"Err": code}, changes
        time.sleep(4)
        assert journal()["step"] == "checking_https" and not failed(journal()), journal()
        confirm = confirmation(plan, first)
        answer = run.ask(v2(confirm))["Ok"]
        digest = hashlib.sha256(first["body"].encode()).hexdigest()
        assert answer["https_proof_sha256"] == digest, answer
        assert run.ask(v2(confirm))["Ok"]["https_proof_sha256"] == digest
        assert run.ask(v2(confirmation(plan, second))) == {"Err": "approval_replayed"}
        # The saved report is not of this machine, so the disk step refuses. It is reached only now.
        saved = run.until(failed)
        assert saved["step"] == "check_disk" and not saved["format_handoff_recorded"], saved
    log = Path("/var/caddy.log").read_text()
    assert "BEGIN" not in log and "tls-alpn-01" in log and "http-01" not in log, log


def case_acme_a_refused_order_waits_and_tries_again():
    prep, plan = accepted_address("checking_address")
    with worker() as run:
        url = run.until(registered)["managed"]["account_url"]
        # Setup is still downloading here. The Console does not have to wait for that.
        assert "Ok" in run.ask(v2(publication(plan, url)))
    # The records are right here, but the CA reaches another address.
    visible("CAA", prep["hostname"], *caa_records(url))
    visible("A", prep["hostname"], "192.0.2.1")
    write("/var/dns-A", "9.9.9.9\n")
    write("/var/dns-AAAA", "2620:fe::fe\n")
    for _ in range(4):
        again("issuing_certificate")
        with worker() as run:
            saved = run.until(failed)
        # On a busy machine the proxy may not even get to ask within the minute that it has.
        if saved["error_code"] != "https_unreachable":
            break
    with worker() as run:
        assert saved["step"] == "issuing_certificate" and saved["phase"] == "staging", saved
        assert saved["error_code"] in ("address_unreachable", "address_wrong_host"), (saved, Path("/var/caddy.log").read_text())
        assert saved["managed"]["retry_at_ms"] > now() + 10 * 60 * 1000, saved
        # Nothing keeps asking the CA in the meantime.
        assert listening().count(443) == 0, listening()
        assert run.ask(v2(proof_request(prep))) == {"Err": "busy"}
def signing_key(name):
    """A P-256 private key without its public half, which openssl works out itself."""
    scalar = hashlib.sha256(f"paperplanes fixture {name}".encode()).digest()
    key = bytes.fromhex("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420") + scalar
    pem = openssl("pkey", "-inform", "DER", data=key)
    point = openssl("pkey", "-pubout", "-outform", "DER", data=pem)[-64:]
    return pem.decode(), {"kty": "EC", "crv": "P-256", "x": b64(point[:32]), "y": b64(point[32:])}


def signed(kind, kid, name, claims):
    write("/tmp/signer.pem", signing_key(name)[0])
    text = ".".join(b64(json.dumps(part).encode()) for part in ({"alg": "ES256", "kid": kid, "typ": kind}, claims))
    der = openssl("dgst", "-sha256", "-sign", "/tmp/signer.pem", data=text.encode())
    size = der[3]
    numbers = der[4:4 + size], der[6 + size:]
    return f"{text}.{b64(b''.join(number[-32:].rjust(32, bytes(1)) for number in numbers))}"


def finished_install():
    """A finished setup that waits for the Console, and the Console's signed answer to it."""
    plan = json.loads((FIXTURES / "install-plan.json").read_text())
    completion = (FIXTURES / "local-completion.json").read_text()
    trust = json.loads((FIXTURES / "hosted-trust.json").read_text())
    signers = signed("pp-signers+jwt", trust["trust_root_id"], "trust root", {
        "account_id": trust["account_id"], "root_id": trust["trust_root_id"], "version": 1,
        "signers": [{"kid": "fixture-signer", "public_jwk": signing_key("hosted signer")[1]}]})
    trust |= {
        "root_public_jwk": signing_key("trust root")[1], "initial_signer_set": signers,
        "placement": {"region": "data-center", "zone": "data-center", "labels": {}},
        "customer_delete_keys": {"fixture-delete": signing_key("customer delete")[1]},
        "profiles": [{
            "profile_id": "agent", "profile_revision": "sha256-" + "a" * 64,
            "lease_policy": {"default_seconds": 1800, "maximum_seconds": 86400},
            "resources": {"slots": 1, "cpu_millis": 1000, "memory_bytes": 1 << 30, "disk_bytes": 1 << 30},
            "warm_slots": 0, "binding_tier": "hosted", "data_operations": ["exec", "files:read", "files:write"]}]}
    session = {"session_epoch": 1, "session_nonce": "nonce"}
    proof = str(uuid.uuid4())
    digest = hashlib.sha256((FIXTURES / "install-plan.json").read_bytes()).hexdigest()
    seconds = int(time.time())
    claims = {name: plan[name] for name in ("account_id", "host_id", "managed_pilot_id", "operation_id")} | session | {
        "plan_sha256": digest, "proof_request_id": proof, "iat": seconds, "exp": seconds + 30,
        "completion_sha256": hashlib.sha256(completion.encode()).hexdigest()}
    stand_in("findmnt", f'#!/bin/bash\necho "xfs {plan["disk"]["filesystem_uuid"]} /"\n')
    write("/var/mounted-at", "ActiveEnterTimestampMonotonic=5\n")
    write("/var/print-sandboxes", "0")
    write("/usr/local/sbin/paperplanes-datacenter-guard", GUARD, 0o755)
    bound = {"proof_request_id": proof} | session
    operation(
        phase="local_complete", step="activate", local_removal=False, cutover_done=False, activation=None,
        plan=plan, plan_sha256=digest, operation_id=plan["operation_id"], completion=completion, challenge=bound,
        enrollment={"hosted_trust_bytes": b64(json.dumps(trust).encode())})
    return bound, session | {
        "verb": "managed", "action": "activate", "signed_set": signers,
        "authorization": signed("pp-datacenter-activate+jwt", "fixture-signer", "hosted signer", claims)}


# The regular check gets its answer while the one for the activation still runs.
GUARD = """#!/bin/bash
echo "guard $*" >>/var/calls
if [[ $(grep -c ^guard /var/calls) == 1 ]]; then sleep 2; else sleep "$(cat /var/guard-takes 2>/dev/null || echo 0)"; fi
"""


def wait_for(reached, what):
    deadline = time.time() + 60
    while not reached():
        assert time.time() < deadline, f"{what}: {journal()} {CALLS.read_text()}"
        time.sleep(0.02)


def install_lock_is_free():
    try:
        with open("/run/pilot-assess-install.lock", "rb+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except FileNotFoundError:
        # Whoever lets go of the lock deletes its file.
        return True
    except BlockingIOError:
        return False
    return True


def case_an_activation_and_the_regular_check_never_wait_for_each_other():
    bound, activate = finished_install()
    ready = Path("/run/pilot-datacenter-ready")
    write("/var/guard-takes", "6")
    with worker() as run:
        wait_for(lambda: calls("guard"), "the regular check never ran")
        try:
            answer = run.ask(activate)
        except TimeoutError:
            raise AssertionError(f"no answer to the activation: {journal()} {CALLS.read_text()}") from None
        assert answer["Ok"]["phase"] == "ready" and ready.read_text() == journal()["operation_id"], answer
        run.until(lambda saved: saved["cutover_done"])
    assert journal()["activation"] == bound


def case_nobody_waits_for_the_lock_while_an_activation_is_checked():
    _, activate = finished_install()
    write("/var/guard-takes", "4")
    with worker() as run:
        wait_for(lambda: calls("guard"), "the regular check never ran")
        with ThreadPoolExecutor() as pool:
            answer = pool.submit(run.ask, activate)
            wait_for(lambda: len(calls("guard")) > 1, "the activation never checked the guard")
            assert journal()["phase"] == "ready" and install_lock_is_free()
            # A removal that is accepted right now wins. Creates stay closed.
            saved = journal()
            write(JOURNAL, json.dumps(saved | {"phase": "removing", "step": "drain"}), 0o600)
            assert answer.result() == {"Err": "runtime_unavailable"}, answer.result()
        assert not Path("/run/pilot-datacenter-ready").exists()


def case_nobody_waits_for_the_lock_while_a_server_is_prepared():
    assessment()
    request = json.loads((FIXTURES / "prepare.json").read_text())

    def catalog(tag):
        body = json.dumps({
            "pilot": {"tag": tag}, "runtime": {}, "profiles_sha256": "", "profiles_off_sha256": "", "profiles_bytes": "",
            "profiles_off_bytes": "", "guard_sha256": "", "proxy_sha256": "", "runtime_reserve_bytes": "1"})
        digest = hashlib.sha256(body.encode()).hexdigest()
        write(f"/etc/paperplanes/datacenter-install-catalogs/{digest}.json", body)
        return digest

    version = subprocess.run(["/usr/local/bin/pilot", "--version"], check=True, capture_output=True, text=True).stdout.split()[-1]
    other = request | {"catalog_sha256": catalog("v0.1.0-alpha.1")}
    request["catalog_sha256"] = catalog(f"v{version}")
    key = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    write("/var/lib/pilot-assess/client.key", key.decode(), 0o600)
    # The check of this server is slow to answer.
    with socket.socket(socket.AF_UNIX) as collector, worker() as run, ThreadPoolExecutor() as pool:
        collector.bind("/run/pilot-assess-trigger.sock")
        collector.listen(1)
        collector.settimeout(30)
        # A catalog of another Pilot release is refused before anything is checked.
        assert run.ask(other) == {"Err": "runtime_unavailable"}
        for changed, expected in ((False, "result_unavailable"), (True, "busy")):
            answer = pool.submit(run.ask, request)
            connection = collector.accept()[0]
            assert install_lock_is_free()
            if changed:
                operation(phase="cancelled", step="prepare", local_removal=False)
            connection.close()
            assert answer.result() == {"Err": expected}, answer.result()


def case_a_restart_finishes_a_saved_activation():
    """The state a server is left in when it stops right after the activation was saved."""
    bound, activate = finished_install()
    saved = journal()
    write(JOURNAL, json.dumps(saved | {
        "phase": "ready", "step": "complete", "seq": saved["seq"] + 1, "activation": bound, "challenge": None}), 0o600)
    ready = Path("/run/pilot-datacenter-ready")
    with worker() as run:
        saved = run.until(lambda saved: saved["cutover_done"])
        assert ready.read_text() == journal()["operation_id"] and not failed(saved), saved
        # The Console asks again until it sees an answer.
        answer = run.ask(activate)["Ok"]
        assert (answer["phase"], answer["seq"]) == ("ready", saved["seq"]), answer


def inside(name):
    stand_in("systemctl", SYSTEMCTL)
    write(STAGE / "source/install/datacenter-host.sh", HOST)
    write(STAGE / "baseline.json", "{}")
    write(STAGE / "runtime-ownership.json", "{}")
    STAGE.chmod(0o700)
    SYSTEMD.mkdir(parents=True)
    try:
        globals()[f"case_{name}"]()
    except BaseException:
        if CA_PROGRAMS:
            print(ca_state(), file=sys.stderr)
        raise


if __name__ == "__main__":
    if sys.argv[1] == "--inside":
        inside(sys.argv[2])
    else:
        with tempfile.TemporaryDirectory() as root:
            enter = ["unshare", "-rmnp", "--fork", "--kill-child", "bash", "-c", ENTER, "bash", root]
            sys.exit(subprocess.run([*enter, *sys.argv[1:]], check=False).returncode)
