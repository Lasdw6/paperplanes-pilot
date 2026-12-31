"""Read-only checks performed inside the customer's controller boundary."""
from concurrent.futures import ThreadPoolExecutor, as_completed, wait
from http.client import HTTPException
import json
import os
import re
import socketserver
import subprocess
import sys
from threading import Lock, Thread
import time
from urllib.parse import quote, urlencode
from xml.etree import ElementTree

from fleet_gate import CONFIG, NETWORK_MODE, PILOT, STATE, Gate, encoded, read, run, strict_object
from fleet_host import HOST_CONFIG, Host, VcpuQuotaExceeded, protected
from managed_dns import check_delegation, zone_report
from aws_guard import GuardDenied, remaining_request_time, request_deadline
from aws_transport import AUTHORIZATION_CODES, aws_error_code
from early_stack import CAPABILITY, CandidateError, active, scoped, select


TERRAFORM_VERSION = "1.14.3"
STATE_CHECK_REQUESTS = [("GET", "?versioning"), ("GET", "?encryption"), ("GET", "?publicAccessBlock"), ("GET", "?policy")]
STATE_CHECK_TIMEOUT = 8
STATE_CHECK_RETRY_TIMEOUT = 14
state_check_pool = ThreadPoolExecutor(max_workers=len(STATE_CHECK_REQUESTS) + 1)
state_check_slot = Lock()
NETWORK_QUOTAS = (
    ("vpcs", "VPCs", "vpc", "L-F678F1CE"),
    ("internet-gateways", "Internet gateways", "vpc", "L-A4707A72"),
    ("elastic-ips", "Elastic IPs", "ec2", "L-0263D0A3"),
    ("nat-gateways", "NAT gateways", "vpc", "L-FE5A380F"),
)
NETWORK_CHECK_TIMEOUT = 12
DIAGNOSTICS_TIMEOUT = 15
CAPABILITIES_TIMEOUT = 11
SOCKET_REPLY_RESERVE = 1
QUOTA_REPLY_RESERVE = 0.25
INSTANCE_CAPACITY_TTL = 60
instance_capacity_lock = Lock()
instance_capacity_entry = None
early_cache_lock = Lock()
early_cache = {}
EARLY_CACHE_TTL = 60
round_lock = Lock()
# Work an earlier round left running, and the checks that ran out of time in the latest round.
unfinished = set()
late_checks = set()
EARLY_BASE_CHECKS = {"iam_permissions", "state_backend", "terraform", "approval_gate", "trust", "regional_quotas"}
network_check_pool = ThreadPoolExecutor(max_workers=2 * len(NETWORK_QUOTAS) + 3)
diagnostics_pool = ThreadPoolExecutor(max_workers=11)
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
    started = time.monotonic()
    outcome = "failed"
    try:
        message = action()
        outcome = "ok"
        return {"id": check_id, "ok": True, "detail": message or detail, "remediation": ""}
    except (TimeoutError, subprocess.TimeoutExpired):
        outcome = "timeout"
        return {"id": check_id, "ok": False, "detail": detail + " check timed out", "remediation": remediation}
    except VcpuQuotaExceeded as error:
        return {"id": check_id, "ok": False, "detail": str(error), "remediation": remediation}
    except CandidateError as error:
        return {"id": "candidate", "ok": False, "detail": str(error), "remediation": remediation,
                "candidate_error": error.code}
    except GuardDenied as error:
        message = str(error) if check_id == "aws_guard:stack_status" else detail + " check failed"
        return {"id": check_id, "ok": False, "detail": message, "remediation": remediation}
    except (OSError, HTTPException, KeyError, TypeError, ValueError, ElementTree.ParseError, subprocess.SubprocessError):
        return {"id": check_id, "ok": False, "detail": detail + " check failed", "remediation": remediation}
    finally:
        print(encoded({"event": "fleet_diagnostics_check", "check": check_id,
                       "duration_ms": round((time.monotonic() - started) * 1000), "outcome": outcome}),
              file=sys.stderr, flush=True)


def within_deadline(deadline, call, *args):
    token = request_deadline.set(deadline)
    try:
        remaining_request_time()
        return call(*args)
    finally:
        request_deadline.reset(token)


def supported(config, regional_types=None):
    deployment = config["deployment"]
    profile = config["starter_profile"]
    return {
        "max_hosts": deployment["host_count"],
        "network_modes": [NETWORK_MODE.replace("-", "_")],
        **({"sandbox_internet": True} if config.get("sandbox_internet") is True else {}),
        **({"sandbox_internet_toggle": True} if config.get("sandbox_internet_toggle") is True else {}),
        "purchase_options": (sorted({market for row in config["early_stack"]["types"].values() for market in row["purchase_options"]})
                             if regional_types is not None else [deployment["purchase"]]),
        "instance_types": sorted(regional_types) if regional_types is not None else [deployment["instance_type"]],
        **({"size_in_plan": {"capability": CAPABILITY, "region": deployment["region"], "types": regional_types}}
           if regional_types is not None else {}),
        "starter_profiles": [{
            "profile_id": profile["profile_id"], "label": profile["label"], "resources": profile["resources"],
            "image_digest": deployment["build_digest"],
        }],
    }


def candidate_for(deployment):
    return {"instance_type": deployment["instance_type"], "purchase": deployment["purchase"],
            "availability_zones": deployment["availability_zones"]}


def account_types(host, qualified, *, private=False):
    available = host.aws("ec2", "describe-availability-zones", "--filters", "Name=state,Values=available")
    rows = available["AvailabilityZones"]
    if not isinstance(rows, list) or any(not isinstance(row.get("ZoneName"), str) for row in rows):
        raise ValueError("AWS returned invalid availability zones")
    zones = {row["ZoneName"] for row in rows if row.get("ZoneType", "availability-zone") == "availability-zone"}
    if not qualified:
        return {}
    offers = host.aws("ec2", "describe-instance-type-offerings", "--location-type", "availability-zone",
                      "--filters", "Name=instance-type,Values=" + ",".join(sorted(qualified)))
    offerings = offers["InstanceTypeOfferings"]
    if (offers.get("NextToken") or not isinstance(offerings, list)
            or any(not isinstance(row.get("InstanceType"), str) or not isinstance(row.get("Location"), str)
                   for row in offerings)):
        raise ValueError("AWS returned invalid or incomplete server offerings")
    result = {}
    for kind, row in sorted(qualified.items()):
        selected = sorted({entry["Location"] for entry in offerings
                           if entry["InstanceType"] == kind and entry["Location"] in zones})[:2]
        if len(selected) >= (1 if private else 2):
            result[kind] = row | {"availability_zones": selected}
    return result


def early_candidate_failure(code, detail):
    return {"ready": False, "candidate_error": code, "readiness": [{
        "id": "candidate", "ok": False, "detail": detail,
        "remediation": "Choose a server offered by this manager and refresh the available sizes if needed.",
    }]}


def regional_quotas(host):
    transport = network_transport(host)
    throttled = False
    for _, _, service, code in NETWORK_QUOTAS:
        try:
            limit, _ = service_quota_limit(transport, service, code, allow_default=True)
        except QuotaThrottled:
            throttled = True
            continue
        if limit <= 0:
            raise ValueError("a regional networking quota is unavailable")
    if throttled:
        return "AWS throttled a regional networking quota check after retrying. AWS still enforces its quotas."


def terraform():
    metadata = json.loads(run("terraform", "version", "-json", timeout=5,
                              env={**os.environ, "CHECKPOINT_DISABLE": "1"}))
    if metadata["terraform_version"] != TERRAFORM_VERSION:
        raise ValueError("incorrect Terraform version")
    return "Terraform " + TERRAFORM_VERSION


def state_backend(make_host):
    limit = STATE_CHECK_RETRY_TIMEOUT if "state_backend" in late_checks else STATE_CHECK_TIMEOUT
    deadline = min(time.monotonic() + limit, request_deadline.get() or float("inf"))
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


def network_request(transport, service, operation, method, target, headers, body):
    started = time.monotonic()
    started_at_ms = time.time_ns() // 1_000_000
    outcome = "error"
    try:
        status, response_headers, response_body = transport.dispatch(service, method, target, headers, body)
        code = aws_error_code(service, response_headers, response_body) if status >= 400 else ""
        if status == 429 or code in {"RequestLimitExceeded", "TooManyRequestsException", "SlowDown"} or (
                code and code.startswith("Throttl")):
            outcome = "throttled"
        elif status in {408, 504} or code in {"RequestTimeout", "RequestTimeoutException"}:
            outcome = "timeout"
        elif status == 403 or code in AUTHORIZATION_CODES:
            outcome = "denied"
        elif status == 200:
            outcome = "ok"
        return status, response_headers, response_body
    except TimeoutError:
        outcome = "timeout"
        raise
    except GuardDenied as error:
        outcome = "denied" if error.code not in {"audit_unavailable", "aws_unavailable"} else "error"
        raise
    finally:
        print(encoded({"event": "network_preflight_call", "operation": f"{service}:{operation}",
                       "started_at_ms": started_at_ms, "duration_ms": round((time.monotonic() - started) * 1000),
                       "outcome": outcome}), file=sys.stderr, flush=True)


def network_ec2_items(transport, operation, collection, *filters):
    parameters = {"Action": operation, "Version": "2016-11-15"}
    for index, (name, values) in enumerate(filters, 1):
        parameters[f"Filter.{index}.Name"] = name
        for number, value in enumerate(values, 1):
            parameters[f"Filter.{index}.Value.{number}"] = value
    items = []
    for _ in range(20):
        status, _, body = network_request(transport, "ec2", operation, "POST", "/",
                                           {"content-type": "application/x-www-form-urlencoded"},
                                           urlencode(parameters).encode())
        if status != 200:
            raise ValueError("EC2 inventory failed")
        document = ElementTree.fromstring(body)
        if document.tag.split("}")[-1] != operation + "Response":
            raise ValueError("Invalid EC2 inventory response")
        page = document.find("{*}" + collection)
        if page is None:
            raise ValueError("EC2 inventory response lacks its results")
        items.extend(page.findall("{*}item"))
        token = document.findtext("{*}nextToken")
        if not token:
            return items
        if token == parameters.get("NextToken"):
            break
        parameters["NextToken"] = token
    raise ValueError("EC2 inventory pagination did not complete")


def inventory_fields(item, *fields):
    return {field[0].upper() + field[1:]: item.findtext("{*}" + field) for field in fields}


def inventory_tags(item):
    return [inventory_fields(tag, "key", "value") for tag in item.findall("{*}tagSet/{*}item")]


def elastic_ip_inventory(transport):
    # Older AWS CLI models omit serviceManaged from DescribeAddresses output.
    customer, uncertain = [], 0
    for item in network_ec2_items(transport, "DescribeAddresses", "addressesSet"):
        manager = item.findtext("{*}serviceManaged", "").lower()
        allocation = item.findtext("{*}allocationId")
        if (manager in {"alb", "nlb"} or not allocation or item.findtext("{*}publicIpv4Pool", "amazon") != "amazon"
                or item.findtext("{*}customerOwnedIpv4Pool") or item.findtext("{*}carrierIp")):
            continue
        if manager:
            uncertain += 1
        else:
            customer.append({"AllocationId": allocation, "Tags": inventory_tags(item)})
    return customer, uncertain


def network_inventory(transport, resource, account):
    owner = ("owner-id", (account,))
    if resource == "vpcs":
        rows = network_ec2_items(transport, "DescribeVpcs", "vpcSet", owner)
        return [{**inventory_fields(row, "vpcId", "cidrBlock"), "Tags": inventory_tags(row)}
                for row in rows if row.findtext("{*}ownerId", account) == account], 0
    if resource == "internet-gateways":
        rows = network_ec2_items(transport, "DescribeInternetGateways", "internetGatewaySet", owner)
        return [{**inventory_fields(row, "internetGatewayId"), "Tags": inventory_tags(row), "Attachments": [
            inventory_fields(item, "vpcId") for item in row.findall("{*}attachmentSet/{*}item")]}
                for row in rows if row.findtext("{*}ownerId", account) == account], 0
    return elastic_ip_inventory(transport)


def zonal_nat_inventory(subnet_rows, gateway_rows, account, zone):
    if subnet_rows is None or gateway_rows is None:
        return None
    subnets = {row.findtext("{*}subnetId") for row in subnet_rows if row.findtext("{*}ownerId", account) == account}
    zonal, uncertain = [], 0
    for row in gateway_rows:
        gateway = inventory_fields(row, "natGatewayId", "state", "subnetId", "vpcId", "availabilityMode")
        if gateway.get("State") not in {"pending", "available", "deleting"}:
            continue
        if gateway.get("AvailabilityMode") == "regional" or not gateway.get("SubnetId"):
            # Regional gateways have a separate per-VPC limit. Placement
            # is an advisory signal, since they can expand between checks.
            addresses = row.findall("{*}natGatewayAddressSet/{*}item")
            uncertain += not addresses or any(address.findtext("{*}availabilityZone") in {None, zone} for address in addresses)
        elif gateway["SubnetId"] in subnets:
            gateway["Tags"] = inventory_tags(row)
            gateway["NatGatewayAddresses"] = [inventory_fields(item, "allocationId")
                                               for item in row.findall("{*}natGatewayAddressSet/{*}item")]
            zonal.append(gateway)
    return zonal, uncertain


def network_transport(host):
    if not host.gate.get("aws_transport"):
        raise ValueError("guarded quota transport is unavailable")
    return host.audit_guard.transport(host.config["profile"])


class QuotaThrottled(ValueError):
    pass


def service_quota_limit(transport, service, code, *, allow_default=True):
    payload = encoded({"ServiceCode": service, "QuotaCode": code}).encode()
    operations = ("GetServiceQuota", "GetAWSDefaultServiceQuota") if allow_default else ("GetServiceQuota",)
    for operation in operations:
        for attempt in range(2):
            status, headers, body = network_request(transport, "servicequotas", operation, "POST", "/", {
                "content-type": "application/x-amz-json-1.1",
                "x-amz-target": "ServiceQuotasV20190624." + operation,
            }, payload)
            error = aws_error_code("servicequotas", headers, body) if status != 200 else None
            if status != 429 and error not in {"Throttling", "ThrottlingException", "TooManyRequestsException",
                                               "RequestLimitExceeded"}:
                break
            if attempt or remaining_request_time() <= 0.2:
                raise QuotaThrottled("AWS throttled the quota lookup")
            time.sleep(0.15)
        applied = operation == "GetServiceQuota"
        if applied and error == "NoSuchResourceException":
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


def instance_type_capacity(host):
    global instance_capacity_entry
    deployment = host.deployment
    key = tuple(deployment[field] for field in ("account_id", "region", "instance_type"))
    with instance_capacity_lock:
        entry = instance_capacity_entry
        if entry and entry[0] == key and time.monotonic() < entry[1]:
            return entry[2]
    capacity = host.instance_type_capacity()
    with instance_capacity_lock:
        instance_capacity_entry = (key, time.monotonic() + INSTANCE_CAPACITY_TTL, capacity)
    return capacity


def vcpu_quota(host, *, capabilities=False):
    # Only cache per-type metadata for repeated capability polling. The applied
    # quota, current usage, permission probes, trust, and preflight stay fresh.
    options = {"instance_capacity": lambda: instance_type_capacity(host)} if capabilities else {}
    if not host.gate.get("aws_transport"):
        return host.check_quota(**options)
    transport = network_transport(host)
    try:
        return host.check_quota(lambda code: service_quota_limit(transport, "ec2", code, allow_default=False)[0], **options)
    except QuotaThrottled:
        return "AWS throttled the EC2 vCPU quota check after retrying. AWS still enforces its quotas."


def network_state_request(transport, deployment, method, *, list_lock=False):
    state = deployment["state"]
    bucket, key = state["bucket"], state["key"]
    target = f"/{bucket}/" + ("?list-type=2&prefix=" + quote(key + ".tflock", safe="") if list_lock else quote(key, safe="/"))
    operation = "ListBucket" if list_lock else "HeadObject" if method == "HEAD" else "GetObject"
    status, headers, body = network_request(transport, "s3", operation, method, target,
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
    budget = remaining_request_time(NETWORK_CHECK_TIMEOUT)
    deadline = time.monotonic() + budget
    zone = deployment["availability_zones"][0]
    account = deployment["account_id"]

    def submit(call, *args):
        return network_check_pool.submit(within_deadline, deadline, call, *args)

    host = submit(lambda: network_transport(make_host()))

    def transport():
        return host.result(timeout=remaining_request_time())

    state = submit(lambda: network_state(transport(), deployment))
    limits = [submit(lambda service, code: service_quota_limit(transport(), service, code), item[2], item[3])
              for item in NETWORK_QUOTAS]

    def result(future, timeout=0):
        try:
            return future.result(timeout=timeout)
        except NETWORK_CHECK_ERRORS:
            return None

    # Leave time for the inventory and the final lock/version checks even
    # when the initial state observation takes too long.
    state_budget = min(budget / 3, max(0, deadline - time.monotonic()))
    snapshot = result(state, state_budget)
    inventories = [submit(lambda resource: network_inventory(transport(), resource, account), item[0])
                   for item in NETWORK_QUOTAS if item[0] != "nat-gateways"]
    subnets = submit(lambda: network_ec2_items(transport(), "DescribeSubnets", "subnetSet",
                                             ("availability-zone", (zone,)), ("owner-id", (account,))))
    gateways = submit(lambda: network_ec2_items(transport(), "DescribeNatGateways", "natGatewaySet",
                                              ("state", ("pending", "available", "deleting"))))
    final_read_budget = budget / 4 if snapshot is not None else 0
    _, pending = wait([*inventories, subnets, gateways], timeout=max(0, deadline - time.monotonic() - final_read_budget))
    for future in pending:
        future.cancel()
    rows = [None if future in pending else result(future) for future in [*inventories, subnets, gateways]]
    inventory = [*rows[:-2], zonal_nat_inventory(*rows[-2:], account, zone)]
    # Quota reads do not need to finish before we can recheck the state version.
    current = submit(lambda: unchanged_network_state(transport(), deployment, snapshot)) if snapshot is not None else None
    _, pending = wait([*limits, *([current] if current else [])], timeout=max(0, deadline - time.monotonic()))
    for future in pending:
        future.cancel()
    state.cancel()
    verified = result(current) if current and current not in pending else None
    return [network_quota(resource, label, zone if resource == "nat-gateways" else deployment["region"],
                          rows, None if quota in pending else result(quota), verified, deployment)
            for (resource, label, _, _), rows, quota in zip(NETWORK_QUOTAS, inventory, limits)]


def left_without_server(finding):
    """Whether a removal's finished check lists what is left, and no server is on that list."""
    return "Still in AWS: " in finding and " server i-" not in finding and "did not finish" not in finding


def checks(config, host_config, candidate=None, *, deadline=None):
    """Run one round at a time. Rounds that overlap slow each other down until neither can finish."""
    if deadline is None:
        deadline = time.monotonic() + DIAGNOSTICS_TIMEOUT
    # A round that cannot start in time still answers. All of its checks then report a timeout.
    locked = round_lock.acquire(timeout=max(0, deadline - time.monotonic()))
    try:
        if locked:
            for future in wait(list(unfinished), timeout=max(0, deadline - time.monotonic())).done:
                unfinished.discard(future)
        return check_round(config, host_config, candidate, deadline)
    finally:
        if locked:
            round_lock.release()


def check_round(config, host_config, candidate, deadline):
    early = config.get("early_stack")
    if early:
        config = active(config, STATE / "private")
        if candidate is not None:
            try:
                config = scoped(config, select(config, candidate))
            except CandidateError as error:
                return early_candidate_failure(error.code, str(error))
            except (TypeError, ValueError):
                return early_candidate_failure("capacity_mismatch", "The endpoint does not match the early stack configuration.")
    elif candidate is not None and candidate != candidate_for(config["deployment"]):
        return {"ready": False, "readiness": [{
            "id": "candidate", "ok": False, "detail": "Candidate differs from the locally pinned deployment",
            "remediation": "Select the instance type, purchase option and ordered availability zones reviewed for this stack.",
        }]}
    gate = Gate(config, verify_paths=False, caller="controller")
    # Every Host validates the scoped role with STS. Share that verified session
    # within this report so parallel checks do not repeat the identity exchange.
    host = diagnostics_pool.submit(within_deadline, deadline, lambda: Host(config, host_config, caller="controller"))

    def make_host():
        return host.result(timeout=remaining_request_time())

    kind = config["deployment"].get("instance_type")
    pending = [
        ("iam_permissions", gate.check_iam, "Provisioning permissions", "Restore the roles defined by the manager stack."),
        ("state_backend", lambda: state_backend(make_host), "Terraform state backend", "Restore the state bucket policy and the exact state key."),
        ("terraform", terraform, "Terraform installation", "Restore the checksum-pinned Terraform installation."),
        ("approval_gate", approval_gate, "Local approval gate", "Check the approval gate service on the controller."),
        ("trust", lambda: trust(gate, make_host()), "Customer trust", "Verify the owner passkey and hosted data trust enrolled in this stack."),
    ]
    last = None
    denial = STATE / "private/aws-guard-denial.json"
    if candidate is None and config.get("aws_guard") and denial.exists():
        saved = read(denial)
        if (gate.current and gate.current.get("phase") != "empty" and gate.current["operation_id"] == saved.get("operation_id")
                and saved.get("until", float("inf")) > time.time()):
            last = saved
    if last and last["code"] == "stack_status":
        pending.append(("aws_guard:stack_status", gate.verify_launch_stack, "AWS stack status",
                        "Check the manager stack in CloudFormation before launching a server."))
    if kind and (not early or candidate is not None):
        pending.append(("quota:" + kind, lambda: vcpu_quota(make_host(), capabilities=candidate is None),
                        "EC2 regional vCPU quota", "Request the required EC2 quota or free capacity."))
    if early and candidate is None:
        pending.append(("regional_quotas", lambda: regional_quotas(make_host()), "AWS regional quotas",
                        "Review the regional networking quotas for this account."))
    endpoint = config["deployment"].get("endpoint", {})
    def managed_zone():
        try:
            return zone_report(make_host())
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            return None

    zone = None
    if endpoint.get("managed_public_zone"):
        zone = diagnostics_pool.submit(within_deadline, deadline, managed_zone)
        def delegation():
            report = zone.result(timeout=remaining_request_time())
            if report is None:
                raise ValueError("The AWS zone is unavailable.")
            return check_delegation(report, run)

        pending.append(("dns_delegation", delegation, "Managed runtime DNS",
                        "Wait for the console to verify and delegate the customer Route 53 zone."))
    elif early and candidate is not None and endpoint.get("mode") == "public" and not endpoint.get("managed_public_zone"):
        pending.append(("dns_delegation", lambda: make_host().check_public_zone(), "Customer Route 53 zone",
                        "Select the public zone that contains the runtime hostname."))
    elif not early or candidate is not None and not endpoint.get("managed_public_zone"):
        pending.append(("dns_delegation", lambda: None, "This endpoint uses customer-managed DNS", ""))
    if candidate is not None:
        pending.append(("az_availability", lambda: make_host().check_offerings(), "EC2 availability zone offering",
                        "Use a supported zone or retry once the offering is available."))
    network = (diagnostics_pool.submit(within_deadline, deadline - QUOTA_REPLY_RESERVE, network_checks, make_host, config["deployment"])
               if candidate is not None else None)
    fleet_types = None
    if early and candidate is None:
        fleet_types = diagnostics_pool.submit(within_deadline, deadline,
            lambda: account_types(make_host(), early["types"], private=bool(config.get("test_runtime_key_parameter"))))
    cached = {}
    if early and candidate is None:
        with early_cache_lock:
            cached = {check_id: row for check_id, (at, row) in early_cache.get(config["stack_arn"], {}).items()
                      if time.monotonic() < at + EARLY_CACHE_TTL}
    pending = [row for row in pending if row[0] not in cached]
    started = time.monotonic()
    required = [diagnostics_pool.submit(within_deadline, deadline, check, *args) for args in pending]
    optional = [future for future in (host, zone, network, fleet_types) if future is not None]
    # Return before Pilot's 30-second socket deadline even when a check stalls.
    # Workers share the deadline and get no fresh budget when queued.
    _, overdue = wait([*required, *optional], timeout=max(0, deadline - time.monotonic()))
    for future in overdue:
        if not future.cancel():
            unfinished.add(future)
    readiness = list(cached.values())
    for (check_id, _, detail, remediation), future in zip(pending, required):
        if future in overdue or isinstance(future.exception(), TimeoutError):
            readiness.append({"id": check_id, "ok": False, "detail": detail + " check timed out", "remediation": remediation})
        else:
            readiness.append(future.result())
    late_checks.clear()
    late_checks.update(row["id"] for row in readiness if row["detail"].endswith(" check timed out"))
    if early and candidate is None:
        # Keep each check that passed, so that the next round only repeats the late ones.
        passed = {row["id"]: (started, row) for row in readiness
                  if row["ok"] and row["id"] in EARLY_BASE_CHECKS and row["id"] not in cached}
        with early_cache_lock:
            early_cache.setdefault(config["stack_arn"], {}).update(passed)
    if network:
        if network in overdue or isinstance(network.exception(), TimeoutError):
            readiness.extend(network_quota(resource, label,
                                            config["deployment"]["availability_zones"][0] if resource == "nat-gateways"
                                            else config["deployment"]["region"], None, None, None, config["deployment"])
                             for resource, label, _, _ in NETWORK_QUOTAS)
        else:
            readiness.extend(network.result())
    server_gone = False
    if last and last["code"] != "stack_status":
        detail = f"{last['action']}: {last['message']}" if last.get("action") else last["message"]
        server_gone = last.get("removal") is True and left_without_server(detail)
        readiness.append({"id": "aws_guard:" + last["code"], "ok": False, "detail": detail,
                          "remediation": "Review the stack limits and the customer CloudWatch audit log."})
    if (candidate is None and config.get("aws_transport") and gate.current
            and gate.current.get("phase") in {"quarantined", "recovery_required", "preparing",
                                              "prepared", "waiting_for_confirmation", "destroying"}):
        from interrupted_launch import finished

        launch, detail = None, None
        try:
            launch = gate.interrupted_launch()
            if launch and finished(launch[0], launch[2]):
                launch = None
        except (OSError, ValueError, TypeError, KeyError):
            detail = "The manager could not finish its check for an interrupted launch."
        if launch:
            detail = "The approved server may be running and incurring AWS charges."
            saved = launch[0] / "apply-failure.json"
            try:
                failure = read(saved)
            except (OSError, ValueError):
                failure = None
            reason = {
                "request_timeout": "An AWS request timed out during launch.",
                "connection_error": "An AWS connection failed during launch.",
                "provider_unavailable": "The Terraform provider stopped responding during launch.",
                "quota": "An AWS quota blocked the launch.",
                "capacity": "AWS did not have the requested server capacity.",
                "permissions": "An AWS permission blocked the launch.",
                "apply_failed": "Terraform stopped before it finished the launch.",
            }.get(failure) if isinstance(failure, str) else None
            if reason:
                detail = f"{reason} {detail}"
            elif (launch[0] / "apply-complete.json").exists():
                detail = "The manager could not verify the server after Terraform finished. " + detail
        if detail:
            # Console shows only the aws_guard rows word for word.
            readiness.append({"id": "runtime_launch" if launch else "aws_guard:launch_check", "ok": False, "detail": detail,
                              "remediation": "Review and approve removal to verify no resources remain." if launch
                              else "The manager repeats this check by itself."})
    if candidate is None and gate.current and gate.current.get("phase") == "recovery_required":
        retry = STATE / "private" / gate.current["operation_id"] / "verify-empty-retry.json"
        try:
            last = read(retry)
        except FileNotFoundError:  # The gate removes it as soon as a check passes.
            last = {}
        if last.get("detail"):
            server_gone = server_gone or left_without_server(last["detail"])
            checked, following = (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(last[key])) for key in ("checked", "after"))
            advice = "The manager repeats this check by itself." + (
                " Delete what it lists as still in AWS." if last["code"] == "remaining" and "Delete" not in last["detail"] else "")
            readiness.append({"id": ":".join(filter(None, ("teardown_check", last["code"], gate.current["operation_id"], last.get("check")))), "ok": False,
                              "detail": f"{last['detail'][:880]} Last checked at {checked}. Next check after {following}.",
                              "remediation": advice})
            if config.get("aws_transport"):
                readiness.append({"id": "aws_guard:" + last["code"], "ok": False, "detail": f"{last['detail'][:880]} {advice}",
                                  "remediation": advice})
    if server_gone:
        readiness[:] = [entry for entry in readiness if entry["id"] != "runtime_launch"]  # It says the server may still run.
    if candidate is not None:
        error = next((entry.pop("candidate_error") for entry in readiness if "candidate_error" in entry), None)
        return {"ready": all(entry["ok"] for entry in readiness), "readiness": readiness,
                **({"candidate_error": error} if error else {})}
    regional_types = None
    if early:
        available = fleet_types not in overdue and fleet_types.exception() is None
        regional_types = fleet_types.result() if available else {}
        readiness.append({"id": "instance_type_offerings", "ok": available,
                          "detail": "AWS server size availability checked" if available else
                          "AWS server size availability is temporarily unavailable",
                          "remediation": "" if available else "Retry the AWS server size check."})
    result = {"readiness": readiness, "supported": supported(config, regional_types)}
    report = zone.result() if zone and zone not in overdue and zone.exception() is None else None
    if report is not None:
        result["dns_delegation"] = report
    return result


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        received_at = time.monotonic()
        self.request.settimeout(2)
        try:
            data = json.loads(self.rfile.readline(4096), object_pairs_hook=strict_object)
            if not isinstance(data, dict) or set(data) not in ({"op", "params"}, {"op", "params", "deadline_ms"}):
                return
            caller_deadline = data.get("deadline_ms")
            if "deadline_ms" in data and (type(caller_deadline) is not int or not 0 < caller_deadline < 2**53):
                return
            if data["op"] == "fleet.capabilities.v1" and data["params"] == {}:
                candidate = None
                budget = CAPABILITIES_TIMEOUT if caller_deadline is None else DIAGNOSTICS_TIMEOUT
            elif data["op"] == "fleet.preflight.v1" and isinstance(data["params"], dict):
                candidate = data["params"]
                budget = DIAGNOSTICS_TIMEOUT
            else:
                return
            deadline = received_at + budget
            if caller_deadline is not None:
                deadline = min(deadline, time.monotonic() + (caller_deadline - time.time_ns() // 1_000_000) / 1000)
            # Alpha.7 forwards no deadline on this socket. The fallback allows
            # time for one capabilities report before an older Console's preflight.
            deadline -= SOCKET_REPLY_RESERVE
            config = read(CONFIG)
            host = json.loads(protected(str(HOST_CONFIG)))
            self.wfile.write(encoded(checks(config, host, candidate, deadline=deadline)).encode())
        except (OSError, ValueError, KeyError, TypeError):
            return


def serve():
    path = STATE / "diagnostics.sock"
    path.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(path), Handler) as server:
        os.chown(path, 0, (STATE / "inbox").stat().st_gid)
        path.chmod(0o660)
        config = read(CONFIG)
        if config.get("early_stack"):
            Thread(target=checks, args=(config, json.loads(protected(str(HOST_CONFIG)))), daemon=True).start()
        server.serve_forever()


if __name__ == "__main__":
    serve()

