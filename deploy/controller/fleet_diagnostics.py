"""Read-only checks performed inside the customer's controller boundary."""
from concurrent.futures import ThreadPoolExecutor, as_completed, wait
from http.client import HTTPException
import json
import os
import re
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
from aws_transport import aws_error_code


TERRAFORM_VERSION = "1.14.3"
STATE_CHECK_REQUESTS = [("GET", "?versioning"), ("GET", "?encryption"), ("GET", "?publicAccessBlock"), ("GET", "?policy")]
STATE_CHECK_TIMEOUT = 8
state_check_pool = ThreadPoolExecutor(max_workers=len(STATE_CHECK_REQUESTS) + 1)
state_check_slot = Lock()
NETWORK_QUOTAS = (
    ("vpcs", "VPCs", "vpc", "L-F678F1CE"),
    ("internet-gateways", "Internet gateways", "vpc", "L-A4707A72"),
    ("elastic-ips", "Elastic IPs", "ec2", "L-0263D0A3"),
    ("nat-gateways", "NAT gateways", "vpc", "L-FE5A380F"),
)
NETWORK_CHECK_TIMEOUT = 8
network_check_pool = ThreadPoolExecutor(max_workers=2 * len(NETWORK_QUOTAS) + 2)
NETWORK_CHECK_ERRORS = (OSError, HTTPException, KeyError, TypeError, ValueError, AttributeError, StopIteration,
                        ElementTree.ParseError, subprocess.SubprocessError)
NETWORK_RESOURCES = {
    "vpcs": ("aws_vpc", "host", "VpcId"),
    "internet-gateways": ("aws_internet_gateway", "host", "InternetGatewayId"),
    "elastic-ips": ("aws_eip", "nat", "AllocationId"),
    "nat-gateways": ("aws_nat_gateway", "host", "NatGatewayId"),
}
NETWORK_ADDRESSES = {spec[:2] for spec in NETWORK_RESOURCES.values()}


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


def elastic_ip_inventory(transport):
    # Older AWS CLI models omit serviceManaged from DescribeAddresses output.
    status, response = transport.query("ec2", "DescribeAddresses", "2016-11-15")
    if status != 200:
        raise ValueError("Elastic IP inventory failed")
    customer, uncertain = [], 0
    for item in response.findall("{*}addressesSet/{*}item"):
        manager = item.findtext("{*}serviceManaged", "").lower()
        allocation = item.findtext("{*}allocationId")
        if (manager in {"alb", "nlb"} or not allocation or item.findtext("{*}publicIpv4Pool", "amazon") != "amazon"
                or item.findtext("{*}customerOwnedIpv4Pool") or item.findtext("{*}carrierIp")):
            continue
        if manager:
            uncertain += 1
        else:
            customer.append({"AllocationId": allocation, "Tags": [
                {"Key": tag.findtext("{*}key"), "Value": tag.findtext("{*}value")}
                for tag in item.findall("{*}tagSet/{*}item")]})
    return customer, uncertain


def network_inventory(host, resource, zone):
    owner = "Name=owner-id,Values=" + host.account
    if resource == "vpcs":
        rows = host.aws("ec2", "describe-vpcs", "--filters", owner)["Vpcs"]
        return [row for row in rows if row.get("OwnerId", host.account) == host.account], 0
    if resource == "internet-gateways":
        rows = host.aws("ec2", "describe-internet-gateways", "--filters", owner)["InternetGateways"]
        return [row for row in rows if row.get("OwnerId", host.account) == host.account], 0
    if resource == "elastic-ips":
        return elastic_ip_inventory(network_transport(host))
    subnets = {row["SubnetId"] for row in host.aws("ec2", "describe-subnets", "--filters",
               "Name=availability-zone,Values=" + zone, owner)["Subnets"] if row.get("OwnerId", host.account) == host.account}
    gateways = host.aws("ec2", "describe-nat-gateways", "--filter",
                        "Name=state,Values=pending,available,deleting")["NatGateways"]
    zonal, uncertain = [], 0
    for gateway in gateways:
        if gateway.get("State") not in {"pending", "available", "deleting"}:
            continue
        if gateway.get("AvailabilityMode") == "regional" or not gateway.get("SubnetId"):
            # Regional gateways have a separate per-VPC limit. Placement
            # is an advisory signal, since they can expand between checks.
            addresses = gateway.get("NatGatewayAddresses") or [{}]
            uncertain += any(address.get("AvailabilityZone") in {None, zone} for address in addresses)
        elif gateway["SubnetId"] in subnets:
            zonal.append(gateway)
    return zonal, uncertain


def network_transport(host):
    if not host.gate.get("aws_transport"):
        raise ValueError("guarded quota transport is unavailable")
    return host.audit_guard.transport(host.config["profile"])


def network_limit(transport, service, code):
    payload = encoded({"ServiceCode": service, "QuotaCode": code}).encode()
    for operation in ("GetServiceQuota", "GetAWSDefaultServiceQuota"):
        status, headers, body = transport.dispatch("servicequotas", "POST", "/", {
            "content-type": "application/x-amz-json-1.1",
            "x-amz-target": "ServiceQuotasV20190624." + operation,
        }, payload)
        applied = operation == "GetServiceQuota"
        if applied and status != 200 and aws_error_code("servicequotas", headers, body) == "NoSuchResourceException":
            continue
        if status != 200:
            raise ValueError("quota lookup failed")
        quota = json.loads(body).get("Quota") or {}
        limit = quota.get("Value")
        if applied and limit is None:
            continue
        if type(limit) not in {int, float} or not 0 <= limit < float("inf"):
            raise ValueError("invalid quota")
        return limit, applied
    raise ValueError("quota unavailable")


def network_state_request(transport, deployment, method, *, list_lock=False):
    state = deployment["state"]
    bucket, key = state["bucket"], state["key"]
    target = f"/{bucket}/" + ("?list-type=2&prefix=" + quote(key + ".tflock", safe="") if list_lock else quote(key, safe="/"))
    status, headers, body = transport.dispatch("s3", method, target,
                                               {"x-amz-expected-bucket-owner": deployment["account_id"]}, b"")
    if status != 200:
        raise ValueError("AWS could not read the installation state")
    if list_lock:
        listing = ElementTree.fromstring(body)
        if (listing.tag.split("}")[-1] != "ListBucketResult"
                or listing.findtext("{*}IsTruncated") != "false"
                or any(item.text == key + ".tflock" for item in listing.findall("{*}Contents/{*}Key"))):
            raise ValueError("Terraform state may be locked")
    return headers, body


def network_state(transport, deployment):
    network_state_request(transport, deployment, "GET", list_lock=True)
    headers, body = network_state_request(transport, deployment, "GET")
    version = headers.get("x-amz-version-id")
    if not version or version == "null":
        raise ValueError("AWS did not report a state object version")
    length = headers.get("content-length", "")
    if not re.fullmatch(r"[0-9]{1,16}", length) or len(body) != int(length):
        raise ValueError("AWS did not return the complete state object")
    if body == b"":
        return version, {}
    snapshot = json.loads(body)
    if not isinstance(snapshot, dict) or snapshot.get("version") != 4 or not isinstance(snapshot.get("resources"), list):
        raise ValueError("unsupported Terraform state")
    resources = {}
    for item in snapshot["resources"]:
        if item.get("module") != "module.host" or item["mode"] != "managed":
            continue
        address = (item["type"], item["name"])
        if address not in NETWORK_ADDRESSES:
            continue
        active = [instance["attributes"] for instance in item["instances"]
                  if instance.get("index_key") == 0 and not instance.get("deposed") and not instance.get("status")]
        if len(active) == 1:
            if not isinstance(active[0], dict) or not isinstance(active[0].get("id"), str):
                raise ValueError("invalid Terraform network resource")
            resources[address] = active[0]
    return version, resources


def unchanged_network_state(transport, deployment, snapshot):
    version, resources = snapshot
    network_state_request(transport, deployment, "GET", list_lock=True)
    headers, _ = network_state_request(transport, deployment, "HEAD")
    return resources if headers.get("x-amz-version-id") == version else None


def reusable_resource(resource, rows, state, deployment):
    kind, name, id_key = NETWORK_RESOURCES[resource]
    saved = state.get((kind, name), {})
    if not saved.get("id"):
        return False
    instance = next((row for row in rows if row.get(id_key) == saved["id"]), None)
    if instance is None:
        return False
    tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", [])}
    if tags.get("PaperplanesDeployment") != deployment["name"] or tags.get("ppr.owner") != deployment["owner"]:
        return False
    if resource == "vpcs":
        return instance.get("CidrBlock") == deployment["vpc_cidr"]
    if resource == "nat-gateways":
        return (instance.get("State") in {"available", "pending"} and instance.get("SubnetId") == saved.get("subnet_id")
                and instance.get("VpcId") == state.get(("aws_vpc", "host"), {}).get("id")
                and any(address.get("AllocationId") == state.get(("aws_eip", "nat"), {}).get("id")
                        for address in instance.get("NatGatewayAddresses", [])))
    if resource == "internet-gateways":
        vpc = state.get(("aws_vpc", "host"), {}).get("id")
        return all(attachment.get("VpcId") == vpc for attachment in instance.get("Attachments", []))
    return True


def network_quota(resource, label, location, inventory, measured, snapshot, deployment):
    entry = {"id": "quota:" + resource, "ok": True, "detail": f"{label} in {location}: could not check capacity.",
             "remediation": "Check AWS Service Quotas and the controller's read permissions."}
    if inventory is None or measured is None:
        return entry
    rows, uncertain = inventory
    limit, applied = measured
    needed = 0 if snapshot is not None and reusable_resource(resource, rows, snapshot, deployment) else 1
    source = f"{limit:g}" if applied else f"{limit:g} (AWS default estimate)"
    detail = f"{label} in {location}: {len(rows)} of {source} in use."
    if uncertain:
        kind = "service-managed addresses" if resource == "elastic-ips" else "regional gateways"
        detail += f" Additional usage from {kind} is uncertain."
    if snapshot is None:
        entry["detail"] = detail + " Could not check whether the runtime can reuse an existing resource."
        return entry
    shortage = needed > 0 and len(rows) + needed > limit
    possible_shortage = needed > 0 and len(rows) + uncertain + needed > limit
    return {**entry, "ok": not (applied and shortage),
            "detail": detail + f" The runtime needs {needed} more.",
            "remediation": "Verify the applied limit, free capacity, or request an increase in AWS Service Quotas."
                           if shortage else "Verify available capacity in AWS Service Quotas."
                           if possible_shortage or not applied else ""}


def network_checks(make_host, deployment):
    deadline = time.monotonic() + NETWORK_CHECK_TIMEOUT
    zone = deployment["availability_zones"][0]

    def deadline_call(call, *args):
        token = request_deadline.set(deadline)
        try:
            remaining_request_time()
            return call(*args)
        finally:
            request_deadline.reset(token)

    def submit(call, *args):
        return network_check_pool.submit(deadline_call, call, *args)

    host = submit(make_host)

    def transport():
        return network_transport(host.result(timeout=remaining_request_time()))

    state = submit(lambda: network_state(transport(), deployment))
    limits = [submit(lambda service, code: network_limit(transport(), service, code), item[2], item[3])
              for item in NETWORK_QUOTAS]

    def result(future, timeout=0):
        try:
            return future.result(timeout=timeout)
        except NETWORK_CHECK_ERRORS:
            return None

    # Leave time for the inventory and the final lock/version checks even
    # when the initial state observation takes too long.
    state_budget = NETWORK_CHECK_TIMEOUT / 4
    snapshot = result(state, state_budget)
    inventories = [submit(lambda resource: network_inventory(host.result(timeout=remaining_request_time()), resource, zone), item[0])
                   for item in NETWORK_QUOTAS]
    final_read_budget = state_budget if snapshot is not None else 0
    _, pending = wait([*inventories, *limits], timeout=max(0, deadline - time.monotonic() - final_read_budget))
    for future in pending:
        future.cancel()
    verified = None
    if snapshot is not None:
        current = submit(lambda: unchanged_network_state(transport(), deployment, snapshot))
        verified = result(current, max(0, deadline - time.monotonic()))
        current.cancel()
    return [network_quota(resource, label, zone if resource == "nat-gateways" else deployment["region"],
                          None if inventory in pending else result(inventory),
                          None if quota in pending else result(quota), verified, deployment)
            for (resource, label, _, _), inventory, quota in zip(NETWORK_QUOTAS, inventories, limits)]


def checks(config, host_config, candidate=None):
    if candidate is not None and candidate != candidate_for(config["deployment"]):
        return {"ready": False, "readiness": [{
            "id": "candidate", "ok": False, "detail": "Candidate differs from the locally pinned deployment",
            "remediation": "Select the instance type, purchase option and ordered availability zones reviewed for this stack.",
        }]}
    gate = Gate(config, verify_paths=False, caller="controller")
    def make_host():
        return Host(config, host_config, caller="controller")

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
    def managed_zone():
        try:
            return zone_report(make_host())
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            return None

    if endpoint.get("managed_public_zone"):
        if candidate is None:
            report = managed_zone()

        def delegation():
            zone = managed_zone() if candidate is not None else report
            if zone is None:
                raise ValueError("The AWS zone is unavailable.")
            return check_delegation(zone, run)

        pending.append(("dns_delegation", delegation, "Managed runtime DNS",
                        "Wait for the console to verify and delegate the customer Route 53 zone."))
    else:
        pending.append(("dns_delegation", lambda: None, "This endpoint uses customer-managed DNS", ""))
    if candidate is not None:
        pending.append(("az_availability", lambda: make_host().check_offerings(), "EC2 availability zone offering",
                        "Use a supported zone or retry once the offering is available."))
    with ThreadPoolExecutor() as pool:
        network = pool.submit(network_checks, make_host, config["deployment"]) if candidate is not None else None
        readiness = list(pool.map(lambda args: check(*args), pending))
        if network:
            readiness.extend(network.result())
    denial = STATE / "private/aws-guard-denial.json"
    if candidate is None and config.get("aws_guard") and denial.exists():
        last = read(denial)
        if gate.current and gate.current.get("phase") != "empty" and gate.current["operation_id"] == last.get("operation_id"):
            detail = f"{last['action']}: {last['message']}" if last.get("action") else last["message"]
            readiness.append({"id": "aws_guard:" + last["code"], "ok": False, "detail": detail,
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

