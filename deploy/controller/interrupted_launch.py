"""Recover a dispatched launch without trusting partial Terraform state."""
from collections import Counter
import json
from pathlib import Path
import re
import socket
import subprocess
from urllib.parse import urlencode
from uuid import UUID
from xml.etree import ElementTree

from aws_guard import GuardDenied
from fleet_gate import digest, read, write


LIVE = "pending,running,stopping,stopped,shutting-down"
IDS = {
    "aws_instance": r"i-[a-f0-9]{8,17}",
    "aws_ebs_volume": r"vol-[a-f0-9]{8,17}",
    "aws_network_interface": r"eni-[a-f0-9]{8,17}",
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
    from datetime import datetime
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
    """An EC2 reservation identifies exactly one approved operation."""
    if active is None:
        return None
    matches = []
    identifier = active.get("operation_id")
    if identifier is not None:
        if str(UUID(identifier)) != identifier:
            raise GuardDenied("recovery_identity", "The AWS launch reservation has an invalid operation ID.")
        indexes = [private / identifier / "dispatch.json"]
    else:
        indexes = private.glob("*/dispatch.json")  # Published ledgers were keyed by the approval digest only.
    for dispatch in indexes:
        try:
            approved = read(dispatch)
        except (OSError, ValueError):
            continue
        if approved != active["approval_sha256"]:
            continue
        record = dispatch_record(dispatch.parent)
        if record and record[1]["plan_sha256"] == active["plan_sha256"]:
            matches.append(record)
    if len(matches) != 1:
        raise GuardDenied("recovery_identity", "The current AWS launch reservation has no unique local approval.")
    record = matches[0]
    operation, _, approval = record
    complete = operation / "apply-complete.json"
    if (complete.exists() and read(complete) == approval and (operation / "handoff.json").exists()
            and enrollment_may_have_started(operation)):
        return None
    return record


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
    required = dict(gate.config["aws_guard"]["required_tags"])
    if expires := deployment.get("test_expires_at"):
        required["PaperplanesTestExpiresAt"] = expires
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
    ] + [{"address": f"recovery.{kind}.inflight", "id": identifier}
         for kind, identifier in recovery.get("infrastructure", [])]


RECOVERY_TAG = "PaperplanesOperation"
RECOVERY_CREATES = {
    ("ec2", "CreateNatGateway"): ("aws_nat_gateway", "TagSpecification.1.Tag", "natGatewayId"),
    ("elasticloadbalancing", "CreateLoadBalancer"): ("aws_lb", "Tags.member", "LoadBalancerArn"),
    ("elasticloadbalancing", "CreateTargetGroup"): ("aws_lb_target_group", "Tags.member", "TargetGroupArn"),
}
RECOVERY_DELETE = {
    "aws_lb": ("elbv2", "delete-load-balancer", "--load-balancer-arn"),
    "aws_lb_target_group": ("elbv2", "delete-target-group", "--target-group-arn"),
    "aws_nat_gateway": ("ec2", "delete-nat-gateway", "--nat-gateway-id"),
}


def operation_resource(gate, arn):
    deployment = gate.config["deployment"]
    scope = re.escape(f"{deployment['region']}:{deployment['account_id']}")
    nat = re.fullmatch(rf"arn:aws:ec2:{scope}:natgateway/(nat-[a-f0-9]{{8,17}})", arn)
    if nat:
        return "aws_nat_gateway", nat[1]
    prefix = re.escape(deployment["name"])
    if re.fullmatch(rf"arn:aws:elasticloadbalancing:{scope}:loadbalancer/app/{prefix}-data/[0-9a-f]{{16}}", arn):
        return "aws_lb", arn
    if re.fullmatch(rf"arn:aws:elasticloadbalancing:{scope}:targetgroup/{prefix}-data/[0-9a-f]{{16}}", arn):
        return "aws_lb_target_group", arn
    return None


def infrastructure(gate, env, approval, plan):
    """Return identities proven by the approved request and AWS resource tags."""
    from cleanup_inventory import inventory_rows

    ledger, _ = gate.aws_transport(env).read_control("launch")
    reservation = ledger.get("infrastructure")
    if not reservation or reservation["approval_sha256"] != approval or reservation["plan_sha256"] != plan:
        return {}, set(), set()
    requests = reservation["requests"]
    kinds = {request["kind"] for request in requests.values() if request["status"] != "refused"}
    if not kinds:
        return {}, set(), set()
    required = {**gate.config["aws_guard"]["required_tags"], RECOVERY_TAG: approval}
    deployment = gate.config["deployment"]

    def call(*args):
        return json.loads(gate.aws(env, *args, "--output", "json", timeout=45, check=True).stdout)

    found = {}
    if "aws_nat_gateway" in kinds:
        filters = [f"Name=tag:{key},Values={value}" for key, value in required.items()]
        rows = inventory_rows(call("ec2", "describe-nat-gateways", "--filter", *filters), "NatGateways")
        for row in rows:
            identifier = row["NatGatewayId"]
            tags = {tag["Key"]: tag["Value"] for tag in row.get("Tags", [])}
            if row["State"] == "deleted":
                continue
            if not re.fullmatch(r"nat-[a-f0-9]{8,17}", identifier) or any(tags.get(key) != value for key, value in required.items()):
                raise GuardDenied("recovery_identity", f"NAT gateway {identifier} lacks the approved operation tags.")
            found[identifier] = "aws_nat_gateway"
    if kinds & {"aws_lb", "aws_lb_target_group"}:
        rows = inventory_rows(call("resourcegroupstaggingapi", "get-resources", "--tag-filters",
                                   f"Key={RECOVERY_TAG},Values={approval}",
                                   f"Key=PaperplanesDeployment,Values={deployment['name']}",
                                   "--resource-type-filters", "elasticloadbalancing:loadbalancer",
                                   "elasticloadbalancing:targetgroup"), "ResourceTagMappingList")
        for row in rows:
            arn = row["ResourceARN"]
            identity = operation_resource(gate, arn)
            tags = {tag["Key"]: tag["Value"] for tag in row.get("Tags", [])}
            if identity is None or identity[0] not in kinds or any(tags.get(key) != value for key, value in required.items()):
                raise GuardDenied("recovery_identity", f"Load balancing resource {arn} lacks the approved operation identity.")
            found[arn] = identity[0]
    # A committed response identifies a resource even when the tag index is
    # behind. Keep that identity for final verification, never for deletion
    # without a matching live tag read.
    pending = Counter(request["kind"] for request in requests.values() if request["status"] == "pending")
    known = {(request["kind"], request["id"]) for request in requests.values() if request.get("id")}
    discovered = Counter(kind for identifier, kind in found.items() if (kind, identifier) not in known)
    if any(count > pending[kind] for kind, count in discovered.items()):
        unexpected = sorted(identifier for identifier, kind in found.items() if (kind, identifier) not in known)
        raise GuardDenied("recovery_identity", "Infrastructure did not match the approved creation requests: " + ", ".join(unexpected))
    return found, set(pending - discovered), known
