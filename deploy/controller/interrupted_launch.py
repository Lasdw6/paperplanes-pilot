"""Recover a dispatched launch without trusting partial Terraform state."""
import json
from pathlib import Path
import re
import socket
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


def record_lock(private, owner, phase, key, body):
    """Persist the exact lock request before S3 can commit it."""
    lock = json.loads(body)
    if (str(UUID(lock["ID"])) != lock["ID"] or lock["Path"] != key
            or lock["Who"].rsplit("@", 1)[-1] != socket.gethostname()):
        raise GuardDenied("terraform_lock", "Terraform provided an unexpected lock identity.")
    boot, started = boot_identity()
    write(private / owner / ("terraform-lock-" + digest(body) + ".json"),
          {"boot": boot, "started": started, "path": key, "id": lock["ID"], "phase": phase})


def clear_lock(gate, env, operations):
    """Clear only the exact recorded lock from a previous manager boot."""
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
    lock = json.loads(body)
    identifier = str(UUID(lock["ID"]))
    etag = response.get("etag", "")
    boot, started = boot_identity()
    created = datetime.fromisoformat(lock["Created"]).timestamp()
    modified = parsedate_to_datetime(response["last-modified"]).timestamp()
    for operation in operations:
        path = operation / ("terraform-lock-" + digest(body) + ".json")
        if path.is_file():
            record = read(path)
            if (record["id"] == identifier and record["path"] == f"{state['bucket']}/{state['key']}"
                    and lock["Path"] == record["path"] and record["boot"] != boot
                    and record["started"] <= min(created, modified) < started
                    and max(created, modified) < started and re.fullmatch(r'"[a-f0-9]+(?:-[0-9]+)?"', etag)):
                # A later boot proves the process and its systemd scope are gone.
                # If another process acquired a different lock, S3 rejects the delete.
                status, _, _ = transport.dispatch("s3", "DELETE", target, {**headers, "if-match": etag}, b"")
                if status == 204:
                    return
                break
    raise GuardDenied("terraform_lock", f"Terraform lock {identifier} is live or its ownership could not be verified.")


def enrollment_may_have_started(operation, instance_id=None):
    """Use the saved pre-enrollment boundary, including legacy handoffs."""
    if (operation / "enrollment-response.json").exists():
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


def source(private):
    pending = []
    for dispatch in private.glob("*/dispatch.json"):
        operation = dispatch.parent
        if (operation / "interrupted-launch-removed.json").exists():
            continue
        exact = read(operation / "prepared.json")
        manifest = json.loads(exact)
        if manifest.get("action") != "apply":
            continue
        if (operation / "apply-complete.json").exists() and enrollment_may_have_started(operation):
            continue
        if manifest["operation_id"] != operation.name or read(dispatch) != digest(exact):
            raise GuardDenied("recovery_identity", "An interrupted dispatch does not match its approved launch.")
        pending.append((operation, manifest, digest(exact)))
    if len(pending) > 1:
        raise GuardDenied("recovery_identity", "Multiple interrupted launch operations: " +
                          ", ".join(operation.name for operation, _, _ in pending))
    return next(iter(pending), None)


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
    aws_tags = {"aws:ec2launchtemplate:id", "aws:ec2launchtemplate:version"}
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
            or {key: value for key, value in tags.items() if key not in aws_tags} != required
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
