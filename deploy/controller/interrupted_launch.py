"""Recover a dispatched launch without trusting partial Terraform state."""
from datetime import datetime
import json
from pathlib import Path
import re
import socket
import subprocess
import time
from urllib.parse import urlencode
from uuid import UUID
from xml.etree import ElementTree

from aws_guard import GuardDenied
from fleet_gate import digest, encoded, labelled, listed, read, write


LIVE = "pending,running,stopping,stopped,shutting-down"
IDS = {
    "aws_instance": r"i-[a-f0-9]{8,17}",
    "aws_ebs_volume": r"vol-[a-f0-9]{8,17}",
    "aws_network_interface": r"eni-[a-f0-9]{8,17}",
}


# What a launch creates in its own network, in the order that AWS deletes it. Terraform saves its state
# only now and then, so a launch that stopped can have any of these without a saved record.
NETWORK = {
    "aws_nat_gateway": ("delete-nat-gateway", "--nat-gateway-id"),
    "aws_eip": ("release-address", "--allocation-id"),
    "aws_route_table_association": ("disassociate-route-table", "--association-id"),
    "aws_route_table": ("delete-route-table", "--route-table-id"),
    "aws_security_group": ("delete-security-group", "--group-id"),
    "aws_subnet": ("delete-subnet", "--subnet-id"),
    "aws_internet_gateway": ("delete-internet-gateway", "--internet-gateway-id"),
}


def boot_identity():
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    started = next(line.split()[1] for line in Path("/proc/stat").read_text().splitlines() if line.startswith("btime "))
    return str(UUID(boot)), int(started)


def record_lock(private, owner, phase, key, body, scope=None):
    """Persist the exact lock request before S3 can commit it."""
    lock = json.loads(body)
    if (str(UUID(lock["ID"])) != lock["ID"] or lock["Path"] != key
            or lock["Who"].rsplit("@", 1)[-1] != socket.gethostname()):
        raise GuardDenied("terraform_lock", "Terraform provided an unexpected lock identity.")
    boot, started = boot_identity()
    write(private / owner / ("terraform-lock-" + digest(body) + ".json"),
          {"boot": boot, "started": started, "path": key, "id": lock["ID"], "phase": phase, "scope": scope})


def owns_gate_lock(path):
    lock = path.stat()
    for descriptor in Path("/proc/self/fd").iterdir():
        try:
            opened = descriptor.stat()
            if (opened.st_dev, opened.st_ino) != (lock.st_dev, lock.st_ino):
                continue
            info = (Path("/proc/self/fdinfo") / descriptor.name).read_text()
        except FileNotFoundError:
            continue
        if any(line.startswith("lock:") and line.split()[2:5] == ["FLOCK", "ADVISORY", "WRITE"]
               for line in info.splitlines()):
            return True
    return False


def scope_gone(scope, gate_lock):
    if not isinstance(scope, str) or not re.fullmatch(r"ppr-aws-[a-f0-9]{32}\.scope", scope):
        return False
    try:
        if not owns_gate_lock(gate_lock):
            return False
        reply = subprocess.run(["systemctl", "show", "--property=LoadState,ActiveState,SubState,ControlGroup", scope],
                               capture_output=True, text=True, timeout=8)
        result = dict(line.split("=", 1) for line in reply.stdout.splitlines())
        if (reply.returncode not in (0, 1) or result.get("LoadState") not in {"loaded", "not-found"}
                or result.get("ActiveState") not in {"inactive", "failed"}
                or result.get("SubState") not in {"dead", "failed"} or result.get("ControlGroup")):
            return False
        for process in Path("/proc").glob("[0-9]*/cgroup"):
            try:
                if any(scope in line.split("/") for line in process.read_text().splitlines()):
                    return False
            except (FileNotFoundError, ProcessLookupError):
                continue
        return True
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def clear_lock(gate, env, operations=None):
    """Clear only the exact recorded lock after proving its writer is gone."""
    from email.utils import parsedate_to_datetime

    state = gate.config["deployment"]["state"]
    account = gate.config["deployment"]["account_id"]
    transport = gate.aws_transport(env)
    key = state["key"] + ".tflock"
    target = f"/{state['bucket']}/{key}"
    headers = {"x-amz-expected-bucket-owner": account}
    query = urlencode({"list-type": 2, "prefix": state["key"]})
    code, _, listing = transport.dispatch("s3", "GET", f"/{state['bucket']}/?{query}", headers, b"")
    if code != 200:
        raise GuardDenied("terraform_lock", "The manager could not list Terraform state locks.")
    try:
        listed = ElementTree.fromstring(listing)
    except ElementTree.ParseError as error:
        raise GuardDenied("terraform_lock", "AWS returned an invalid lock listing.") from error
    if listed.findtext("{*}IsTruncated") != "false":
        raise GuardDenied("terraform_lock", "The Terraform lock listing was incomplete.")
    if not any(item.findtext("{*}Key") == key for item in listed.findall("{*}Contents")):
        return
    code, response, body = transport.dispatch("s3", "GET", target, headers, b"")
    if code != 200:
        raise GuardDenied("terraform_lock", "The manager could not read the Terraform state lock.")
    try:
        lock = json.loads(body)
        identifier = str(UUID(lock["ID"]))
        lock_hostname = lock["Who"].rsplit("@", 1)[-1]
        created = datetime.fromisoformat(lock["Created"]).timestamp()
        modified = parsedate_to_datetime(response["last-modified"]).timestamp()
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise GuardDenied("terraform_lock", f"The manager could not verify the Terraform lock at "
                          f"s3://{state['bucket']}/{key}. Identify its writer in AWS and confirm Terraform has stopped "
                          "before clearing the lock.") from error
    etag = response.get("etag", "")
    boot, started = boot_identity()
    journal = "terraform-lock-" + digest(body) + ".json"
    records = (gate.private.glob(f"*/{journal}") if operations is None else
               (operation / journal for operation in operations))
    for path in records:
        if not path.is_file():
            continue
        record = read(path)
        if (record["id"] != identifier or record["path"] != f"{state['bucket']}/{state['key']}"
                or lock.get("Path") != record["path"] or lock_hostname != socket.gethostname()
                or record["started"] > min(created, modified)
                or not re.fullmatch(r'"[a-f0-9]+(?:-[0-9]+)?"', etag)):
            break
        if record["boot"] == boot and not scope_gone(record.get("scope"), path.parent.parent / "gate.lock"):
            raise GuardDenied("terraform_lock", f"Terraform lock {identifier} still has an active or unverified "
                              f"scope ({record.get('scope') or 'missing scope record'}). Wait for Terraform to stop, "
                              "then retry. If the scope cannot be verified, reboot the manager and retry.")
        if record["boot"] != boot and max(created, modified) >= started:
            break
        status, _, _ = transport.dispatch("s3", "DELETE", target, {**headers, "if-match": etag}, b"")
        if status != 204:
            raise GuardDenied("terraform_lock", f"AWS could not conditionally clear Terraform lock {identifier}. "
                              "Check the manager's S3 permissions and retry after the current Terraform operation ends.")
        return
    raise GuardDenied("terraform_lock", f"Terraform lock {identifier} could not be attributed to this manager. "
                      "In the AWS account, identify its writer and confirm Terraform has stopped before clearing "
                      f"the lock at s3://{state['bucket']}/{key}, then retry removal.")


def enrollment_may_have_started(operation, instance_id=None):
    """Use the saved pre-enrollment boundary, including legacy handoffs."""
    if (operation / "enrollment-response.json").exists():
        return True
    progress = operation / "verify-progress.json"
    if progress.exists():
        steps = read(progress)
        if any(steps.get(step) for step in ("enrollment", "install", "activation", "smoke")):
            return True
    enrolled = operation.parent / "host-enrollment.json"
    if enrolled.exists():
        context = read(enrolled)
        if context.get("operation_id") == operation.name or (
                instance_id is not None and context.get("instance_id") == instance_id):
            return True
    stage = operation / "enrollment-stage.json"
    if stage.exists():
        return read(stage) != "not_requested"
    # Legacy helpers could only start enrollment after the gate saved a handoff.
    return (operation / "handoff.json").exists()


def dispatch_record(operation):
    dispatch = operation / "dispatch.json"
    if not dispatch.exists():
        return None
    exact = read(operation / "prepared.json")
    manifest = json.loads(exact)
    approval = digest(exact)
    if manifest.get("action") != "apply":
        return None
    if manifest["operation_id"] != operation.name or read(dispatch) != approval:
        raise GuardDenied("recovery_identity", "An interrupted dispatch does not match its approved launch.")
    return operation, manifest, approval


def source(private, active):
    """Name the approved launch behind the EC2 reservation, even if this disk lost its records."""
    if active is None:
        return None
    approval, plan, identifier = active["approval_sha256"], active["plan_sha256"], active.get("operation_id")
    if identifier is not None and str(UUID(identifier)) != identifier:
        raise GuardDenied("recovery_identity", "The AWS launch reservation has an invalid operation ID.")
    # Published ledgers were keyed by the approval digest only.
    for dispatch in [private / identifier / "dispatch.json"] if identifier else private.glob("*/dispatch.json"):
        try:
            record = dispatch_record(dispatch.parent) if read(dispatch) == approval else None
        except (OSError, ValueError):
            continue
        if record and record[1]["plan_sha256"] == plan:
            return record
    return private / (identifier or approval), {"plan_sha256": plan}, approval


def finished(operation, approval):
    """Whether this launch got as far as enrolling its server."""
    complete = operation / "apply-complete.json"
    return (complete.exists() and read(complete) == approval and (operation / "handoff.json").exists()
            and enrollment_may_have_started(operation))


def required_tags(gate):
    expires = gate.config["deployment"].get("test_expires_at")
    return gate.config["aws_guard"]["required_tags"] | ({"PaperplanesTestExpiresAt": expires} if expires else {})


def launch_limits(manifest):
    """What the approved launch could create: how many of each kind, and when."""
    planned = [re.search(r"(?:^|\.)(aws_\w+)\.\w+(?:\[[^\]]*\])?$", change["address"]) for change in manifest.get("changes", [])
               if change["action"] == "create"]
    kinds = [match[1] for match in planned if match]
    expires = manifest.get("expires_at_ms", 0) / 1000  # A plan is valid for 15 minutes, and Terraform runs for 45 at most.
    return {"planned": {kind: kinds.count(kind) for kind in NETWORK}, "from": expires - 900, "to": expires + 2700}


def network_rows(gate, env, kind, name, values):
    from cleanup_inventory import EC2_INVENTORY, inventory_rows

    command, collection, key, _ = EC2_INVENTORY[kind]
    result = gate.aws(env, "ec2", command, "--filter" if kind == "aws_nat_gateway" else "--filters",
                      f"Name={name},Values={','.join(sorted(values))}", "--output", "json", timeout=30, check=True)
    return {row[key]: row for row in inventory_rows(json.loads(result.stdout), collection) if row.get("State") != "deleted"}


def scan(gate, env, vpc, *more):
    kinds = ("aws_nat_gateway", "aws_route_table", "aws_security_group", "aws_subnet", "aws_internet_gateway", *more)
    return {kind: network_rows(gate, env, kind, "attachment.vpc-id" if kind == "aws_internet_gateway" else "vpc-id", [vpc]) for kind in kinds}


def network_facts(gate, env, targets):
    """Changes when anything does that could have blocked the deletion of these targets."""
    named = lambda prefix: [target["id"] for target in targets if target["id"].startswith(prefix)]
    facts = [scan(gate, env, vpc, "aws_network_interface") for vpc in named("vpc-")]
    if addresses := named("eipalloc-"):
        facts.append(network_rows(gate, env, "aws_eip", "allocation-id", addresses))
    if hosts := named("i-"):
        reply = gate.aws(env, "ec2", "describe-instances", "--filters", "Name=instance-id,Values=" + ",".join(hosts), "--output", "json",
                         timeout=30, check=True)
        facts.append([(row["InstanceId"], row["State"]["Name"]) for group in json.loads(reply.stdout)["Reservations"] for row in group["Instances"]])
    return digest(encoded(facts))


def address_user(row):
    """What the Elastic IP is associated with, if anything."""
    return row.get("AssociationId") and (row.get("InstanceId") or row.get("NetworkInterfaceId") or row["AssociationId"])


def owned(gate, row, vpc):
    """The row carries all tags of this installation and is not in another network or account."""
    account = gate.config["deployment"]["account_id"]
    tags = {tag["Key"]: tag["Value"] for tag in row.get("Tags", [])}
    networks = [row["VpcId"]] if "VpcId" in row else [attachment["VpcId"] for attachment in row.get("Attachments", [])]
    return (row.get("OwnerId", account) == account and set(networks) <= {vpc}
            and all(tags.get(name) == value for name, value in required_tags(gate).items()))


def associations(table):
    return {row["RouteTableAssociationId"]: row for row in table.get("Associations", [])
            if row.get("AssociationState", {}).get("State") not in {"disassociating", "disassociated"}}


def owned_item(gate, env, item):
    """The current row of an approved item, or None once it is gone or no longer matches."""
    from cleanup_inventory import EC2_INVENTORY

    kind, identifier = item["kind"], item["id"]
    if kind == "aws_route_table_association":
        tables = network_rows(gate, env, "aws_route_table", "association.route-table-association-id", [identifier])
        rows = {name: row for table in tables.values() if owned(gate, table, item["vpc"]) for name, row in associations(table).items()}
        row = rows.get(identifier)
        return row if row and row.get("SubnetId") == item["subnet"] else None
    row = network_rows(gate, env, kind, EC2_INVENTORY[kind][3], [identifier]).get(identifier)
    return row if row and owned(gate, row, item["vpc"]) else None


def unsaved_network(gate, env, ids, limits, record):
    """What the launch created in the network that Terraform recorded, but never saved itself.

    Raises when AWS shows more than this launch can have created: then nothing tells which one is ours."""
    if len(ids.get("aws_vpc", [])) != 1:
        return []  # Tags alone never prove that something may be deleted.
    vpc, = ids["aws_vpc"]
    saved = {kind: set(ids.get(kind, [])) for kind in NETWORK}
    known = {kind: {item["id"] for item in record["network"] if item["kind"] == kind} for kind in NETWORK}
    live = scan(gate, env, vpc)
    found = {kind: {name: row for name, row in rows.items() if owned(gate, row, vpc)} for kind, rows in live.items()}
    strange = []
    # An address is not found through the network. The IDs on a NAT gateway stay on record, whatever this check then finds.
    in_use = {row["AllocationId"] for gateway in found["aws_nat_gateway"].values()
              for row in gateway.get("NatGatewayAddresses", []) if row.get("AllocationId")}
    record["addresses"] = sorted({*record.get("addresses", []), *in_use})
    known["aws_eip"] |= {*record["addresses"]} - saved["aws_eip"]
    for attempt in range(6):
        rows = network_rows(gate, env, "aws_eip", "tag:PaperplanesDeployment", [required_tags(gate)["PaperplanesDeployment"]])
        rows = {name: row for name, row in rows.items() if owned(gate, row, vpc)}
        if known["aws_eip"] - rows.keys():
            rows |= network_rows(gate, env, "aws_eip", "allocation-id", known["aws_eip"])
        if not (missing := in_use - saved["aws_eip"] - rows.keys()):
            break
        time.sleep(5)
    else:
        raise GuardDenied("aws_unavailable", f"AWS shows Elastic IP {listed(sorted(missing))} on the NAT gateway of this launch, but "
                          "does not show the address itself yet. Nothing more is deleted until it does. Try again in a few minutes.")
    found["aws_eip"] = {name: row for name, row in rows.items() if owned(gate, row, vpc)}
    strange += rows.keys() - found["aws_eip"].keys()
    strange += [f"{name} ({address_user(row)} uses it)" for name, row in found["aws_eip"].items()
                if address_user(row) and name not in known["aws_eip"] | saved["aws_eip"]]
    # A gateway is found through the network only until this removal detached it.
    if detached := known["aws_internet_gateway"] - found["aws_internet_gateway"].keys() - saved["aws_internet_gateway"]:
        rows = network_rows(gate, env, "aws_internet_gateway", "internet-gateway-id", detached)
        found["aws_internet_gateway"] |= {name: row for name, row in rows.items() if owned(gate, row, vpc)}
        strange += rows.keys() - found["aws_internet_gateway"].keys()
    subnets = saved["aws_subnet"] | found["aws_subnet"].keys()
    found["aws_route_table_association"] = {}
    for table in found["aws_route_table"].values():
        for name, row in associations(table).items():
            if row.get("SubnetId") in subnets:
                found["aws_route_table_association"][name] = row
            elif name not in saved["aws_route_table_association"]:
                strange.append(f"{name} ({table['RouteTableId']} " + (
                    "is the main route table)" if row.get("Main") else f"with {row.get('SubnetId') or row.get('GatewayId')})"))
    groups = saved["aws_security_group"] | found["aws_security_group"].keys()
    for name, row in live["aws_security_group"].items():
        used = {pair.get("GroupId") for rule in (*row.get("IpPermissions", []), *row.get("IpPermissionsEgress", []))
                for pair in rule.get("UserIdGroupPairs", [])} & groups
        if used and name not in groups:
            strange.append(f"{name} (its rules use {', '.join(sorted(used))})")
    items = []
    for kind in NETWORK:
        new = sorted(found[kind].keys() - saved[kind])
        ours = saved[kind] | known[kind] | set(new) | set(record["ids"].get(kind, []))
        if new and (len(ours) > limits["planned"].get(kind, 0) or kind == "aws_nat_gateway" and any(
                not limits["from"] <= datetime.fromisoformat(found[kind][name].get("CreateTime", "1970-01-01T00:00:00Z")).timestamp() <= limits["to"]
                for name in new)):
            strange += new
        items += [{"kind": kind, "id": name, "vpc": vpc} | (
            {"subnet": found[kind][name]["SubnetId"]} if kind == "aws_route_table_association" else {}) for name in new]
    if strange:
        raise GuardDenied("recovery_identity", f"Still in AWS: {listed(map(labelled, sorted(set(strange))), 8)}. Paperplanes can't confirm that "
                          "this launch created them, so it did not delete them. Delete them in AWS if you don't need them, then try again.")
    return items


def network_targets(recovery):
    return [{"address": f"recovery.{item['kind']}.{item.get('subnet', 'host')}", "id": item["id"]} for item in recovery.get("network", [])]


def discover(gate, env, approval, plan):
    """Check the union of tag, token and ledger ID matches, including changed tags."""
    transport = gate.aws_transport(env)
    ledger, _ = transport.read_control("launch")
    active = ledger["active"]
    if active is not None and (active["approval_sha256"] != approval or active["plan_sha256"] != plan
                               or active["host_count"] != 1
                               or not re.fullmatch(r"[a-f0-9]{64}", active["client_token_sha256"])):
        raise GuardDenied("recovery_identity", "The live launch reservation does not match the approved operation.")

    # Older guarded transports stored the token hash only. Read regional EC2
    # inventory so an instance with that token and altered tags is still detected.
    result = gate.aws(env, "ec2", "describe-instances", "--filters",
                      "Name=instance-state-name,Values=" + LIVE, "--output", "json", timeout=90, check=True)
    document = json.loads(result.stdout)
    if document.get("NextToken"):
        raise GuardDenied("recovery_identity", "The regional instance inventory is incomplete.")
    deployment = gate.config["deployment"]
    required = required_tags(gate)
    candidates = []
    for reservation in document["Reservations"]:
        for row in reservation["Instances"]:
            identifier = row["InstanceId"]
            tags = {tag["Key"]: tag["Value"] for tag in row.get("Tags", [])}
            token = row.get("ClientToken") or ""
            token_match = active is not None and digest(token) == active["client_token_sha256"]
            if (tags.get("PaperplanesDeployment") == deployment["name"] or token_match
                    or active and active.get("instance_id") == identifier):
                candidates.append((reservation["OwnerId"], row, tags, token_match))
    if len(candidates) > 1:
        raise GuardDenied("recovery_identity", "Multiple instances match the interrupted launch: " +
                          ", ".join(sorted(row["InstanceId"] for _, row, _, _ in candidates)))
    if not candidates:
        return active, None
    account, row, tags, token_match = candidates[0]
    identifier = row["InstanceId"]
    if (not token_match or account != deployment["account_id"]
            or not re.fullmatch(IDS["aws_instance"], identifier)
            or any(tags.get(key) != value for key, value in required.items())
            or row["InstanceType"] != deployment["instance_type"] or row["ImageId"] != deployment["ami_id"]
            or row["Placement"]["AvailabilityZone"] != deployment["availability_zones"][0]
            or active.get("instance_id", identifier) != identifier):
        raise GuardDenied("recovery_identity", f"Instance {identifier} does not match the approved launch identity.")
    return active, row


def attachments(row):
    resources = {}
    if row:
        for kind, entries, settings, field in (
            ("aws_ebs_volume", row["BlockDeviceMappings"], "Ebs", "VolumeId"),
            ("aws_network_interface", row["NetworkInterfaces"], "Attachment", "NetworkInterfaceId"),
        ):
            identifiers = [entry[settings].get(field) or entry.get(field) for entry in entries]
            if (not identifiers or len(set(identifiers)) != len(identifiers)
                    or any(entry[settings].get("DeleteOnTermination") is not True for entry in entries)
                    or any(not item or not re.fullmatch(IDS[kind], item) for item in identifiers)):
                raise GuardDenied("recovery_identity", f"Instance {row['InstanceId']} has unexpected attachments.")
            resources[kind] = sorted(identifiers)
    return resources


def reviewed_targets(recovery):
    return ([{"address": "recovery.aws_instance.host", "id": recovery["instance_id"]}] if recovery["orphan"] else []) + [
        {"address": f"recovery.{kind}.delete_on_termination", "id": identifier}
        for kind, ids in recovery["attachments"].items() for identifier in ids
    ]
