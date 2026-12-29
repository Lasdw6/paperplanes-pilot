"""Exercise every advertised slot on the disposable EC2 test host."""
from concurrent.futures import ThreadPoolExecutor, wait
import json
import math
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


def exercise(limit, tokens, *, burst=False, timings=None):
    operate, admin = tokens["operate"], tokens["admin"]
    for _ in range(40):
        try:
            call("GET", "/v0/healthz", operate, 200)
            break
        except OSError:
            time.sleep(1)
    else:
        raise RuntimeError("runtime never responded to the health check")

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


def run(limit, tokens, mode, module_commit):
    result = {"sandbox_creation": mode, "filesystem": "xfs", "filesystem_reflink": True,
              "terraform_module_commit": module_commit}
    if mode in ("sequential", "sequential_and_burst"):
        result["sequential_sandboxes_verified"] = exercise(limit, tokens)
        print(f"PAPERPLANES_CAPACITY_PROGRESS sequential={limit}", flush=True)
    if mode in ("burst", "sequential_and_burst"):
        result["burst_sandboxes_verified"] = exercise(limit, tokens, burst=True, timings=result)
        print(f"PAPERPLANES_CAPACITY_PROGRESS burst={limit}", flush=True)
    if mode == "sequential_and_burst":
        result["warm_create"] = benchmark(tokens, "agent", "warm_pool_adopt")
        result["cold_create"] = benchmark(tokens, "agent-cold", "firecracker_boot")
        # Keep each payload short enough for the EC2 serial console.
        for field in ("warm_create", "cold_create"):
            observations = result[field].pop("observations_ms")
            print(f"PAPERPLANES_CAPACITY_OBSERVATIONS {field} " + json.dumps(observations, separators=(",", ":")), flush=True)
    result.update(sandboxes_verified=limit, over_limit_refused=True)
    print("PAPERPLANES_CAPACITY_RESULT " + json.dumps(result, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    run(int(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()), sys.argv[3], sys.argv[4])
