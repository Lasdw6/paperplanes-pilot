"""Read-only checks performed inside the customer's controller boundary."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.client import HTTPException
import json
import os
import socketserver
import subprocess
from threading import Lock
import time
from urllib.parse import quote
from xml.etree import ElementTree

from fleet_gate import CONFIG, NETWORK_MODE, PILOT, STATE, Gate, encoded, read, run, strict_object
from fleet_host import HOST_CONFIG, Host, protected
from managed_dns import check_delegation, zone_report
from aws_guard import remaining_request_time, request_deadline


TERRAFORM_VERSION = "1.14.3"
STATE_CHECK_REQUESTS = [("GET", "?versioning"), ("GET", "?encryption"), ("GET", "?publicAccessBlock"), ("GET", "?policy")]
STATE_CHECK_TIMEOUT = 8
state_check_pool = ThreadPoolExecutor(max_workers=len(STATE_CHECK_REQUESTS) + 1)
state_check_slot = Lock()


def check(check_id, action, detail, remediation):
    try:
        message = action()
        return {"id": check_id, "ok": True, "detail": message or detail, "remediation": ""}
    except (OSError, HTTPException, KeyError, TypeError, ValueError, ElementTree.ParseError, subprocess.SubprocessError):
        return {"id": check_id, "ok": False, "detail": detail + " check failed", "remediation": remediation}


def supported(config):
    deployment = config["deployment"]
    profile = config["starter_profile"]
    return {
        "max_hosts": deployment["host_count"],
        "network_modes": [NETWORK_MODE.replace("-", "_")],
        "purchase_options": [deployment["purchase"]],
        "instance_types": [deployment["instance_type"]],
        "starter_profiles": [{
            "profile_id": profile["profile_id"], "label": profile["label"], "resources": profile["resources"],
            "image_digest": deployment["build_digest"],
        }],
    }


def candidate_for(deployment):
    return {"instance_type": deployment["instance_type"], "purchase": deployment["purchase"],
            "availability_zones": deployment["availability_zones"]}


def terraform():
    metadata = json.loads(run("terraform", "version", "-json", timeout=5))
    if metadata["terraform_version"] != TERRAFORM_VERSION:
        raise ValueError("incorrect Terraform version")
    return "Terraform " + TERRAFORM_VERSION


def state_backend(make_host):
    deadline = time.monotonic() + STATE_CHECK_TIMEOUT
    if not state_check_slot.acquire(timeout=max(0, deadline - time.monotonic())):
        raise TimeoutError("state backend diagnostics are busy")
    pending = {}
    token = request_deadline.set(deadline)
    try:
        remaining_request_time()
        return verify_state_backend(make_host(), deadline, pending)
    finally:
        request_deadline.reset(token)
        # Keep the slot until all siblings have stopped, even when the check
        # has already returned an error from its first failed request.
        outstanding = set(pending)
        completed_lock = Lock()

        def worker_stopped(future):
            with completed_lock:
                outstanding.remove(future)
                if not outstanding:
                    state_check_slot.release()

        if not outstanding:
            state_check_slot.release()
        for future in pending:
            future.add_done_callback(worker_stopped)
            future.cancel()


def verify_state_backend(host, deadline, pending):
    remaining_request_time()
    deployment = host.deployment
    state = deployment["state"]
    block_fields = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    if host.gate.get("aws_transport"):
        transport = host.audit_guard.transport(host.config["profile"])
        path = "/" + state["bucket"]
        headers = {"x-amz-expected-bucket-owner": deployment["account_id"]}

        def s3(method, suffix):
            token = request_deadline.set(deadline)
            try:
                remaining_request_time()
                status, _, body = transport.dispatch("s3", method, path + suffix, headers, b"")
                if status != 200:
                    raise ValueError("AWS could not verify the state backend")
                return body
            finally:
                request_deadline.reset(token)

        requests = [*STATE_CHECK_REQUESTS, ("HEAD", "/" + quote(state["key"], safe="/"))]
        for pos, args in enumerate(requests):
            pending[state_check_pool.submit(s3, *args)] = pos
        documents = [None] * len(requests)
        for completed in as_completed(pending, timeout=max(0, deadline - time.monotonic())):
            documents[pending[completed]] = completed.result()
        versioning, encryption_doc, access_block, policy_doc, _ = documents
        enabled = ElementTree.fromstring(versioning).findtext("{*}Status") == "Enabled"
        encryption = ElementTree.fromstring(encryption_doc).findall("{*}Rule")
        public_access = ElementTree.fromstring(access_block)
        blocked = all(public_access.findtext("{*}" + field) == "true" for field in block_fields)
        policy = json.loads(policy_doc)
    else:
        args = ("--bucket", state["bucket"], "--expected-bucket-owner", deployment["account_id"])
        enabled = host.aws("s3api", "get-bucket-versioning", *args).get("Status") == "Enabled"
        encryption = host.aws("s3api", "get-bucket-encryption", *args)["ServerSideEncryptionConfiguration"]["Rules"]
        block = host.aws("s3api", "get-public-access-block", *args)["PublicAccessBlockConfiguration"]
        blocked = all(block.get(field) is True for field in block_fields)
        policy = json.loads(host.aws("s3api", "get-bucket-policy", *args)["Policy"])
        host.aws("s3api", "head-object", *args, "--key", state["key"])
    tls_denied = any(statement.get("Effect") == "Deny" and statement.get("Principal") == "*"
                     and statement.get("Action") == "s3:*"
                     and statement.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") == "false"
                     and set(statement["Resource"]) == {f"arn:aws:s3:::{state['bucket']}", f"arn:aws:s3:::{state['bucket']}/*"}
                     for statement in policy["Statement"])
    if not (enabled and blocked and tls_denied and state.get("use_lockfile") and encryption):
        raise ValueError("unsafe backend configuration")
    remaining_request_time()
    return "Versioned encrypted state with TLS enforcement and an S3 lockfile"


def approval_gate():
    run("systemctl", "is-active", "--quiet", "pilot-fleet-gate.service", timeout=5)
    if not CONFIG.is_file() or not (STATE / "inbox").is_dir():
        raise ValueError("fleet gate has not initialized")


def trust(gate, host):
    run(PILOT, "check-fleet-trust", "--trust", gate.config["passkeys"], timeout=5)
    host.trust()


def checks(config, host_config, candidate=None):
    if candidate is not None and candidate != candidate_for(config["deployment"]):
        return {"ready": False, "readiness": [{
            "id": "candidate", "ok": False, "detail": "Candidate differs from the locally pinned deployment",
            "remediation": "Select the instance type, purchase option and ordered availability zones reviewed for this stack.",
        }]}
    gate = Gate(config, verify_paths=False)
    def make_host():
        return Host(config, host_config)

    kind = config["deployment"]["instance_type"]
    pending = [
        ("iam_permissions", gate.check_iam, "Provisioning permissions", "Restore the roles defined by the connection stack."),
        ("state_backend", lambda: state_backend(make_host), "Terraform state backend", "Restore the state bucket policy and the exact state key."),
        ("terraform", terraform, "Terraform installation", "Restore the checksum-pinned Terraform installation."),
        ("approval_gate", approval_gate, "Local approval gate", "Check the approval gate service on the controller."),
        ("trust", lambda: trust(gate, make_host()), "Customer trust", "Verify the owner passkey and hosted data trust enrolled in this stack."),
        ("quota:" + kind, lambda: make_host().check_quota(), "EC2 regional vCPU quota", "Request the required EC2 quota or free capacity."),
    ]
    report = None
    endpoint = config["deployment"].get("endpoint", {})
    if endpoint.get("managed_public_zone"):
        try:
            report = zone_report(make_host())
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            pass

        def delegation():
            if report is None:
                raise ValueError("The AWS zone is unavailable.")
            return check_delegation(report, run)

        pending.append(("dns_delegation", delegation, "Managed runtime DNS",
                        "Wait for the console to verify and delegate the customer Route 53 zone."))
    else:
        pending.append(("dns_delegation", lambda: None, "This endpoint uses customer-managed DNS", ""))
    if candidate is not None:
        pending.append(("az_availability", lambda: make_host().check_offerings(), "EC2 availability zone offering",
                        "Use a supported zone or retry once the offering is available."))
    with ThreadPoolExecutor() as pool:
        readiness = list(pool.map(lambda args: check(*args), pending))
    denial = STATE / "private/aws-guard-denial.json"
    if candidate is None and config.get("aws_guard") and denial.exists():
        last = read(denial)
        readiness.append({"id": "aws_guard:" + last["code"], "ok": False, "detail": last["message"],
                          "remediation": "Review the stack limits and the customer CloudWatch audit log."})
    if candidate is not None:
        return {"ready": all(entry["ok"] for entry in readiness), "readiness": readiness}
    result = {"readiness": readiness, "supported": supported(config)}
    if report is not None:
        result["dns_delegation"] = report
    return result


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        try:
            data = json.loads(self.rfile.readline(4096), object_pairs_hook=strict_object)
            if set(data) != {"op", "params"}:
                return
            if data["op"] == "fleet.capabilities.v1" and data["params"] == {}:
                candidate = None
            elif data["op"] == "fleet.preflight.v1" and isinstance(data["params"], dict):
                candidate = data["params"]
            else:
                return
            config = read(CONFIG)
            host = json.loads(protected(str(HOST_CONFIG)))
            self.wfile.write(encoded(checks(config, host, candidate)).encode())
        except (OSError, ValueError, KeyError, TypeError):
            return


def serve():
    path = STATE / "diagnostics.sock"
    path.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(path), Handler) as server:
        os.chown(path, 0, (STATE / "inbox").stat().st_gid)
        path.chmod(0o660)
        server.serve_forever()


if __name__ == "__main__":
    serve()

