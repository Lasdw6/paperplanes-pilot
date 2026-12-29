"""Exercise every advertised slot on the disposable EC2 test host."""
from concurrent.futures import ThreadPoolExecutor, wait
import json
from pathlib import Path
import sys
from threading import Barrier
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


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
            raise RuntimeError(f"{method} {route} returned {response.code}, expected {status} "
                               f"({error.get('code', 'no error code')} {json.dumps(capacity)})")
        return body


def exercise(limit, tokens, *, burst=False):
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

    def delete(sandbox):
        call("DELETE", "/v0/sandboxes/" + sandbox, admin, 204)

    with ThreadPoolExecutor(max_workers=limit if burst else min(limit, 8)) as tasks:
        try:
            if burst:
                ready = Barrier(limit + 1, timeout=30)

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
            list(tasks.map(delete, (guest["id"] for guest in remaining)))
            for _ in range(30):
                if not call("GET", "/v0/sandboxes", admin, 200)["items"]:
                    break
                time.sleep(1)
            else:
                raise RuntimeError("runtime still has test sandboxes")
    return limit


def run(limit, tokens, mode, module_commit):
    result = {"sandbox_creation": mode, "filesystem": "xfs", "filesystem_reflink": True,
              "terraform_module_commit": module_commit}
    if mode in ("sequential", "sequential_and_burst"):
        result["sequential_sandboxes_verified"] = exercise(limit, tokens)
    if mode in ("burst", "sequential_and_burst"):
        result["burst_sandboxes_verified"] = exercise(limit, tokens, burst=True)
    result.update(sandboxes_verified=limit, over_limit_refused=True)
    print("PAPERPLANES_CAPACITY_RESULT " + json.dumps(result), flush=True)


if __name__ == "__main__":
    run(int(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()), sys.argv[3], sys.argv[4])
