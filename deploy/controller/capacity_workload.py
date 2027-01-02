"""Exercise every advertised slot on the disposable EC2 test host."""
from concurrent.futures import ThreadPoolExecutor, wait
import hashlib
import json
import math
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import sys
from threading import Barrier
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


NODE = "paperplanes-node.service"
DISK_LIMITS = Path("/etc/systemd/system/paperplanes-node.service.d/30-disk-limits.conf")
IO_MAX = Path("/sys/fs/cgroup/paperplanes-vms/io.max")
ROOTFS = Path("/var/lib/paperplanes/assets/agent-rootfs.ext4")
WORK = Path("/opt/ppr-capacity")


class UnexpectedStatus(RuntimeError):
    def __init__(self, method, route, status, expected, code, detail):
        self.status, self.code = status, code
        super().__init__(f"{method} {route} returned {status}, expected {expected} ({code} {json.dumps(detail)})")


def call(method, route, token, status, payload=None, binary=False):
    headers = {"Authorization": "Bearer " + token}
    if payload is not None:
        headers["Content-Type"] = "application/octet-stream" if binary else "application/json"
    data = payload if binary or payload is None else json.dumps(payload).encode()
    request = Request("http://127.0.0.1:8080" + route, data=data, method=method, headers=headers)
    try:
        response = urlopen(request, timeout=90)
    except HTTPError as error:
        response = error
    with response:
        body = response.read(2 * 1024 * 1024)
        if response.headers.get_content_type() == "application/json":
            body = json.loads(body)
        if response.code != status:
            error = body.get("error", {}) if isinstance(body, dict) else {}
            detail = error.get("details")
            if not isinstance(detail, dict):
                detail = {}
            capacity = {key: detail[key] for key in ("scope", "limit", "current", "resource") if key in detail}
            raise UnexpectedStatus(method, route, response.code, status, error.get("code", "no error code"), capacity)
        return body


def delete(sandbox, admin):
    for attempt in range(10):
        try:
            return call("DELETE", "/v0/sandboxes/" + sandbox, admin, 204)
        except UnexpectedStatus as error:
            if (error.status, error.code) != (503, "lifecycle_busy") or attempt == 9:
                raise
            time.sleep(0.2)


def wait_healthy(token):
    for _ in range(40):
        try:
            return call("GET", "/v0/healthz", token, 200)
        except (OSError, UnexpectedStatus):
            time.sleep(1)
    raise RuntimeError("runtime never responded to the health check")


def exercise(limit, tokens, *, burst=False, timings=None):
    operate, admin = tokens["operate"], tokens["admin"]
    wait_healthy(operate)

    def create():
        return call("POST", "/v0/sandboxes", operate, 201, {"profile_id": "agent"})["id"]

    def verify(sandbox):
        route = "/v0/sandboxes/" + sandbox
        command = call("POST", route + "/exec", operate, 200, {"argv": ["uname", "-s"], "timeout_ms": 5000})
        if command["exit_code"] != 0 or command["stdout"].strip() != "Linux":
            raise RuntimeError("guest exec did not return Linux")
        path = route + "/files?" + urlencode({"path": "/root/paperplanes-capacity-test"})
        content = ("sandbox:" + sandbox).encode()
        call("PUT", path, operate, 204, content, binary=True)
        if call("GET", path, operate, 200) != content:
            raise RuntimeError("sandbox file round trip failed")

    with ThreadPoolExecutor(max_workers=limit if burst else min(limit, 8)) as tasks:
        try:
            if burst:
                burst_start = []
                ready = Barrier(limit + 1, action=lambda: burst_start.append(time.perf_counter()), timeout=30)

                def burst_create():
                    ready.wait()
                    return create()

                try:
                    pending = [tasks.submit(burst_create) for _ in range(limit)]
                    ready.wait()
                except BaseException:
                    ready.abort()
                    raise
                wait(pending)
                guests = [task.result() for task in pending]
                if timings is not None:
                    timings["burst_ms"] = round((time.perf_counter() - burst_start[0]) * 1000, 3)
            else:
                guests = [create() for _ in range(limit)]
            if len(set(guests)) != limit:
                raise RuntimeError("runtime did not create the expected distinct sandboxes")
            full = call("POST", "/v0/sandboxes", operate, 409, {"profile_id": "agent"})
            if full["error"]["code"] != "capacity_exceeded":
                raise RuntimeError("runtime did not enforce the sandbox limit")
            list(tasks.map(verify, guests))
        finally:
            remaining = call("GET", "/v0/sandboxes", admin, 200)["items"]
            with ThreadPoolExecutor(max_workers=min(limit, 8)) as cleanup:
                list(cleanup.map(lambda guest: delete(guest["id"], admin), remaining))
            for _ in range(30):
                if not call("GET", "/v0/sandboxes", admin, 200)["items"]:
                    break
                time.sleep(1)
            else:
                raise RuntimeError("runtime still has test sandboxes")
    return limit


def benchmark(tokens, profile, phase):
    operate, admin = tokens["operate"], tokens["admin"]
    samples = {}
    for _ in range(24):
        started = time.perf_counter()
        guest = call("POST", "/v0/sandboxes", operate, 201, {"profile_id": profile})["id"]
        samples[guest] = round((time.perf_counter() - started) * 1000, 3)
        delete(guest, admin)
        if profile == "agent":
            time.sleep(0.75)

    journal = subprocess.check_output(
        ["journalctl", "-b", "-u", "paperplanes-node.service", "-o", "cat", "--no-pager"], text=True, timeout=15)
    phases = re.findall(r'\bsandbox=([0-9a-f-]{36})\s+phase="?([a-z_]+)"?', journal)
    verified = {guest for guest, name in phases if name == phase}
    series = sorted(value for guest, value in samples.items() if guest in verified)
    if len(series) < 20:
        raise RuntimeError(f"only {len(series)} of {len(samples)} benchmark samples confirmed {phase}")
    return {"samples": len(series), "attempts": len(samples), "phase": phase,
            "median_ms": median(series), "p95_ms": series[math.ceil(0.95 * len(series)) - 1],
            "observations_ms": series}


def node_journal():
    """What the node has logged since its last start."""
    run = subprocess.check_output(["systemctl", "show", "--property", "InvocationID", "--value", NODE], text=True, timeout=15)
    return subprocess.check_output(["journalctl", "_SYSTEMD_INVOCATION_ID=" + run.strip(), "-o", "cat", "--no-pager"],
                                   text=True, timeout=15)


def template_ready():
    """Whether the node can already start sandboxes from its prepared image."""
    return "warm template prepared" in node_journal()


def wait_for_template(started):
    """Wait until the node can start sandboxes from its template. Return the seconds since the given moment."""
    while not template_ready():
        if time.monotonic() - started > 180:
            raise RuntimeError("the node did not prepare its warm template")
        time.sleep(0.5)
    return round(time.monotonic() - started, 1)


def node_settings(prefix):
    """The settings with this prefix in the environment of the running node."""
    pid = subprocess.check_output(["systemctl", "show", "--property", "MainPID", "--value", NODE], text=True).strip()
    environment = Path(f"/proc/{pid}/environ").read_bytes().decode().split("\0")
    return dict(entry.split("=", 1) for entry in environment if entry.startswith(prefix))


def verify_sleep_setting(enabled):
    settings = node_settings("PP_NODE_SLEEP_")
    if settings != ({"PP_NODE_SLEEP_ENABLED": "true"} if enabled else {}):
        raise RuntimeError(f"the running node has sleep settings {settings}, but sleep should be {'on' if enabled else 'off'}")


def verify_disk_settings(expected):
    """Compare the running node and the kernel limit on all sandboxes with the expected settings."""
    settings = node_settings("PP_NODE_DISK_")
    if settings != expected:
        raise RuntimeError(f"the running node has disk settings {settings}, expected {expected}")
    _, *fields = IO_MAX.read_text().split()
    kernel = dict(field.split("=") for field in fields)
    if expected:
        wanted = {"rbps": str(int(expected["PP_NODE_DISK_READ_MIB_PER_SEC"]) * 1024 ** 2),
                  "wbps": str(int(expected["PP_NODE_DISK_WRITE_MIB_PER_SEC"]) * 1024 ** 2),
                  "riops": "max", "wiops": expected["PP_NODE_DISK_WRITE_IOPS"]}
        if kernel != wanted:
            raise RuntimeError(f"the kernel limits sandboxes to {kernel}, expected {wanted}")
    return kernel


def measure_again(limit, tokens, expected):
    """Restart the node with the current settings and repeat the timed creates."""
    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=30)
    subprocess.run(["systemctl", "restart", NODE], check=True, timeout=120)
    started = time.monotonic()
    wait_healthy(tokens["operate"])
    kernel = verify_disk_settings(expected)
    prepared = wait_for_template(started)
    time.sleep(5)  # Let the warm pool fill.
    bursts = []
    for _ in range(3):
        timings = {}
        exercise(limit, tokens, burst=True, timings=timings)
        bursts.append(timings["burst_ms"])
        time.sleep(5)
    measured = {"kernel": kernel, "template_prepared_s": prepared, "burst_ms": median(bursts), "bursts_ms": bursts}
    for field, profile, phase in (("warm_create", "agent", "warm_pool_adopt"),
                                  ("cold_create", "agent-cold", "firecracker_boot")):
        series = benchmark(tokens, profile, phase)
        measured[field] = {key: series[key] for key in ("samples", "median_ms", "p95_ms")}
    # A burst that found no prepared sandbox, or a broken one, is slower for a reason of its own.
    measured["cold_fallbacks"] = node_journal().count("warm_cold_fallback")
    return measured


def compare_disk_limits(limit, tokens, limits):
    """Repeat the timings without the limits and then with them again, on this same server."""
    text = DISK_LIMITS.read_text()
    DISK_LIMITS.unlink()
    without = measure_again(limit, tokens, {})
    DISK_LIMITS.write_text(text)
    for name, measured in (("without_limits", without), ("with_limits", measure_again(limit, tokens, limits))):
        print(f"PAPERPLANES_CAPACITY_COMPARISON {name} " + json.dumps(measured, separators=(",", ":")), flush=True)


def repeat_disk_limits(limit, tokens, limits):
    """Repeat both rounds twice more, in the other order and then in the first. Show how far one pair can be off.

    All other measurements are done by then, and a problem here must not lose them.
    """
    text = DISK_LIMITS.read_text()
    try:
        for order in (("with_limits", "without_limits"), ("without_limits", "with_limits")):
            # A pair takes about three minutes, and the server ends itself after 18.
            if float(Path("/proc/uptime").read_text().split()[0]) > 600:
                raise RuntimeError("no time for another pair")
            for name in order:
                if name == "with_limits":
                    DISK_LIMITS.write_text(text)
                else:
                    DISK_LIMITS.unlink(missing_ok=True)
                measured = measure_again(limit, tokens, limits if name == "with_limits" else {})
                print(f"PAPERPLANES_CAPACITY_REPEAT {name} " + json.dumps(measured, separators=(",", ":")), flush=True)
    except Exception as error:
        print(f"PAPERPLANES_CAPACITY_REPEAT_STOPPED {error}", flush=True)
    finally:
        DISK_LIMITS.write_text(text)


def digest(source):
    result = hashlib.sha256()
    while block := source.read(1024 ** 2):
        result.update(block)
    return result.hexdigest()


def output_digest(*command):
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        result = digest(process.stdout)
    if process.returncode:
        raise RuntimeError(f"{command[0]} could not read the guest image")
    return result


def verify_guest_files(tag):
    """Check the installed guest image and the pp-guest in it. Runs last, because it fills the page cache."""
    sums = dict(reversed(line.split()) for line in (WORK / "SHA256SUMS").read_text().splitlines())
    archive = WORK / "rootfs.ext4.zst"
    subprocess.run(["curl", "-fsSL", "--retry", "3", "--proto", "=https", "-o", archive,
                    f"https://github.com/Lasdw6/Paperplanes/releases/download/{tag}/{archive.name}"], check=True, timeout=180)
    image = ROOTFS.resolve(strict=True)
    with archive.open("rb") as packed, image.open("rb") as installed:
        archive_digest, image_digest = digest(packed), digest(installed)
    guest_digest = output_digest("debugfs", "-R", "cat /sbin/pp-guest", image)
    print(f"PAPERPLANES_CAPACITY_FILE rootfs.ext4.zst {archive_digest}", flush=True)
    print(f"PAPERPLANES_CAPACITY_FILE pp-guest {guest_digest}", flush=True)
    if archive_digest != sums[archive.name] or image_digest != output_digest("zstd", "-dcq", archive):
        raise RuntimeError("the guest image on this server is not the released file")
    if guest_digest != sums["pp-guest"]:
        raise RuntimeError("pp-guest in the guest image is not the released file")


def run(limit, tokens, mode, module_commit, tag, limits, sleep):
    result = {"sandbox_creation": mode, "filesystem": "xfs", "filesystem_reflink": True,
              "terraform_module_commit": module_commit, "sandbox_disk_limits": bool(limits), "node_disk_settings": limits,
              "sleep_enabled": sleep}
    wait_healthy(tokens["operate"])
    result["kernel_disk_limits"] = verify_disk_settings(limits)
    verify_sleep_setting(sleep)
    if mode in ("sequential", "sequential_and_burst"):
        result["sequential_sandboxes_verified"] = exercise(limit, tokens)
        print(f"PAPERPLANES_CAPACITY_PROGRESS sequential={limit}", flush=True)
    # Timings from before the template was ready cannot be compared with an earlier release.
    # A create that needs its room stops a template that the node still prepares.
    result["template_ready"] = {}
    if mode in ("burst", "sequential_and_burst"):
        result["template_waited_s"] = wait_for_template(time.monotonic())
        result["timings_start"] = "after the template was ready"
        lines = [line for line in node_journal().splitlines() if "warm template" in line]
        result["template_gave_way"] = sum("took the room of a warm template" in line for line in lines)
        for line in lines:
            print("PAPERPLANES_CAPACITY_NODE " + line[:300], flush=True)
        result["template_ready"]["burst"] = template_ready()
        result["burst_sandboxes_verified"] = exercise(limit, tokens, burst=True, timings=result)
        print(f"PAPERPLANES_CAPACITY_PROGRESS burst={limit}", flush=True)
    if mode == "sequential_and_burst":
        result["template_ready"]["warm_create"] = template_ready()
        result["warm_create"] = benchmark(tokens, "agent", "warm_pool_adopt")
        result["cold_create"] = benchmark(tokens, "agent-cold", "firecracker_boot")
        # Keep each payload short enough for the EC2 serial console.
        for field in ("warm_create", "cold_create"):
            observations = result[field].pop("observations_ms")
            print(f"PAPERPLANES_CAPACITY_OBSERVATIONS {field} " + json.dumps(observations, separators=(",", ":")), flush=True)
        if limits:
            compare_disk_limits(limit, tokens, limits)
            if os.environ.get("REPEAT_COMPARISON") == "true":
                repeat_disk_limits(limit, tokens, limits)
            result["compared"] = True
    verify_guest_files(tag)
    result["release_files_verified"] = True
    uptime = float(Path("/proc/uptime").read_text().split()[0])
    result.update(sandboxes_verified=limit, over_limit_refused=True, seconds_since_boot=round(uptime))
    print("PAPERPLANES_CAPACITY_RESULT " + json.dumps(result, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    run(int(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()), sys.argv[3], sys.argv[4], os.environ["RUNTIME_TAG"],
        dict(entry.split("=", 1) for entry in os.environ["DISK_LIMITS"].split()), os.environ["SLEEP_ENABLED"] == "true")
