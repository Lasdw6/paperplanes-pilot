#!/usr/bin/env python3
"""Remove a v2 connection after its independently approved fleet teardown."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from fleet_gate import read, write
from aws_transport import CONTROL_DEFAULTS
from cleanup_inventory import (
    acm_certificates_for_hostname, ec2_named_instances, ec2_named_resources,
    missing, remaining_identities, stack_identity_candidates, state_identities,
)
from managed_dns import assert_parent_delegation_removed


INVENTORY_ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError)


def aws(profile, region, *command):
    result = subprocess.run(["aws", "--profile", profile, "--region", region, "--no-cli-pager",
                             "--output", "json", *command], check=True, capture_output=True, text=True)
    return json.loads(result.stdout or "null")


def tagged_runtime_arns(call, name):
    tags = call("resourcegroupstaggingapi", "get-resources", "--tag-filters", f"Key=PaperplanesDeployment,Values={name}")
    if tags.get("PaginationToken") or tags.get("NextToken"):
        raise ValueError("AWS did not return the complete deployment tag inventory.")
    return [row["ResourceARN"] for row in tags["ResourceTagMappingList"]]


def console_teardown_status(origin, access_key, attempt_id, installation):
    origin = origin.rstrip("/")
    query = urlencode({"attempt_id": attempt_id, "installation": installation})
    request = Request(f"{origin}/api/setup/self-hosted/aws/managed-dns/teardown?{query}",
                      headers={"Authorization": f"Bearer {access_key}"})
    try:
        with urlopen(request, timeout=30) as response:
            body = json.loads(response.read().decode() or "null")
    except HTTPError as error:
        detail = error.read().decode().strip() or error.reason
        raise ValueError(f"Console teardown status is unavailable: {detail}") from error
    if not isinstance(body, dict):
        raise ValueError("Console teardown status returned an invalid payload")
    if body.get("attempt_id") != attempt_id or body.get("installation") != installation:
        raise ValueError("Console teardown status did not match this installation")
    return body


def console_teardown(origin, access_key, attempt_id, installation):
    body = console_teardown_status(origin, access_key, attempt_id, installation)
    deadline = body.get("parent_delegation_clear_deadline")
    if not isinstance(deadline, str) or not deadline:
        raise ValueError("Console has not set a parent delegation clear deadline for this installation")
    deadline_unix = datetime.fromisoformat(deadline.replace("Z", "+00:00")).timestamp()
    if deadline_unix == float("inf") or deadline_unix != deadline_unix:
        raise ValueError("Parent delegation clear deadline is invalid")
    if datetime.now(timezone.utc).timestamp() < deadline_unix:
        raise ValueError("Parent delegation removal is still inside its safety deadline")
    if body.get("ready") is not True:
        raise ValueError("Console has not confirmed parent delegation clearance for this installation")
    hostname = body.get("hostname")
    if not isinstance(hostname, str) or not hostname:
        raise ValueError("Console teardown status is missing the managed hostname")
    return hostname, deadline_unix


def backend_keys(name):
    prefix = f"installations/{name}/"
    return prefix + "terraform.tfstate", {prefix + f"controller-{record}.json": record for record in CONTROL_DEFAULTS}


def backend_versions(call, bucket, account):
    page = call("s3api", "list-object-versions", "--bucket", bucket, "--expected-bucket-owner", account)
    if page.get("IsTruncated") or page.get("NextToken"):
        raise ValueError("S3 did not return the complete backend version inventory.")
    return page


def read_backend_version(call, bucket, account, key, version, path, state_key, records, identities):
    path.unlink(missing_ok=True)
    call("s3api", "get-object", "--bucket", bucket, "--expected-bucket-owner", account, "--key", key,
         "--version-id", version, str(path))
    raw = path.read_bytes()
    if key == state_key and not raw:
        return None  # Bootstrap's zero-byte Terraform seed.
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise ValueError("An S3 backend version does not contain an object.")
    if key == state_key:
        identities.update(state_identities(document))
    elif records[key] == "launch":
        active = document["active"]
        if active is not None:
            if not isinstance(active, dict):
                raise ValueError("The S3 launch ledger contains an invalid reservation.")
            if active.get("instance_id"):
                identities.add(("aws_instance", active["instance_id"]))
            else:
                identities.add(("launch_client_token_sha256", active["client_token_sha256"]))
    elif document["arn"]:
        identities.add(("aws_acm_certificate", document["arn"]))
    return document


def inspect_backend(call, bucket, account, name, page, identities):
    state_key, records = backend_keys(name)
    allowed = {state_key, state_key + ".tflock"} | records.keys()
    current = {}
    fingerprint = []
    errors = []
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "record.json"
        for collection in ("Versions", "DeleteMarkers"):
            for row in page.get(collection, []):
                key, version, latest = row["Key"], row["VersionId"], row["IsLatest"]
                if key not in allowed:
                    errors.append("State bucket versions include an unexpected key.")
                    continue
                fingerprint.append((collection, key, version, latest))
                if collection == "DeleteMarkers":
                    continue
                try:
                    document = True if key == state_key + ".tflock" else read_backend_version(
                        call, bucket, account, key, version, path, state_key, records, identities)
                except INVENTORY_ERRORS:
                    errors.append(f"An S3 version of {key} could not be verified.")
                    continue
                if latest:
                    current[key] = document
    if errors:
        raise ValueError(" ".join(sorted(set(errors))))
    if not ({state_key} | records.keys()) <= current.keys():
        raise ValueError("The current Terraform state or controller ledgers are missing from S3.")
    return current, sha256(json.dumps(sorted(fingerprint)).encode()).hexdigest()


def assert_terraform_empty(name, current):
    state_key, records = backend_keys(name)
    if state_key + ".tflock" in current:
        raise ValueError("The state bucket still has a lockfile.")
    if current[state_key] is not None and current[state_key]["resources"]:
        raise ValueError("Terraform still records runtime resources. Complete fleet teardown first.")
    for key, record in records.items():
        if record == "launch" and current[key]["active"] is not None:
            raise ValueError("A launch is still reserved. Complete fleet teardown or approve abandoned-fleet cleanup.")
        if record == "certificate" and current[key] != {"arn": None}:
            raise ValueError("An ACM certificate or pending request remains. Reconcile it in ACM and complete fleet teardown "
                             "or approve abandoned-fleet cleanup.")


def empty_backend(call, bucket, account, name, page):
    state_key, _ = backend_keys(name)
    options = ("--bucket", bucket, "--expected-bucket-owner", account)
    # Keep this marker until every inspected version is gone. A crash or partial
    # batch deletion cannot expose an older version as complete current evidence.
    response = call("s3api", "delete-object", *options, "--key", state_key)
    marker = {"Key": state_key, "VersionId": response.get("VersionId")}
    if not response.get("DeleteMarker") or not marker["VersionId"] or marker["VersionId"] == "null":
        raise ValueError("S3 did not create a versioned cleanup marker.")
    versions = page.get("Versions", []) + page.get("DeleteMarkers", [])
    for start in range(0, len(versions), 1000):
        objects = [{key: row[key] for key in ("Key", "VersionId")} for row in versions[start:start + 1000]]
        response = call("s3api", "delete-objects", *options, "--delete", json.dumps({"Objects": objects}))
        if response.get("Errors"):
            raise ValueError("S3 did not remove every state version.")
    remaining = backend_versions(call, bucket, account)
    if remaining.get("Versions") or [
            {key: row[key] for key in marker} for row in remaining.get("DeleteMarkers", [])
    ] != [marker]:
        raise ValueError("The backend still has unexpected object versions.")
    call("s3api", "delete-object", *options, "--key", state_key, "--version-id", marker["VersionId"])
    remaining = backend_versions(call, bucket, account)
    if remaining.get("Versions") or remaining.get("DeleteMarkers"):
        raise ValueError("The backend still has object versions.")


def byo_dns_evidence(parameters):
    mode = parameters.get("RuntimeEndpointMode")
    if mode in {"managed", "private"}:
        return None
    hostname = parameters.get("RuntimeHostname", "").lower().rstrip(".")
    zones = sorted({parameters[key] for key in ("PublicZoneId", "PrivateZoneId") if parameters.get(key)})
    if mode != "byo" or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}", hostname) or not zones or any(
            not re.fullmatch(r"Z[A-Z0-9]{1,31}", zone) for zone in zones):
        raise ValueError("Cannot verify the stack's BYO Route 53 endpoint. Review its zone and hostname before cleanup.")
    return {"hostname": hostname, "zones": zones}


def assert_runtime_empty(call, name, region, byo_dns, identities):
    remaining = remaining_identities(call, identities)
    tagged = tagged_runtime_arns(call, name)
    remaining.extend(f"{arn} (still carries the installation tag in {region})" for arn in tagged)
    runtime = name + "-runtime"
    for command, operation, flag, field in (
            ("get-role", "GetRole", "--role-name", "Role"),
            ("get-instance-profile", "GetInstanceProfile", "--instance-profile-name", "InstanceProfile")):
        try:
            answer = call("iam", command, flag, runtime)
        except subprocess.CalledProcessError as error:
            if not missing(error, "NoSuchEntity", operation):
                raise
        else:
            remaining.append(answer[field]["Arn"])
    if byo_dns:
        hostname = byo_dns["hostname"]
        for zone in byo_dns["zones"]:
            try:
                records = call("route53", "list-resource-record-sets", "--hosted-zone-id", zone)["ResourceRecordSets"]
            except subprocess.CalledProcessError as error:
                if not missing(error, "NoSuchHostedZone", "ListResourceRecordSets"):
                    raise
                continue
            for record in records:
                fqdn, kind = record["Name"].lower().rstrip("."), record["Type"]
                label, _, parent = fqdn.partition(".")
                if ((fqdn == hostname and kind in {"A", "AAAA"}) or
                        (parent == hostname and kind == "CNAME" and re.fullmatch(r"_[a-f0-9]{32}", label))):
                    remaining.append(f"Route 53 {zone} {kind} {fqdn}")
    if remaining:
        raise ValueError("Review and remove these remaining runtime resources before cleanup:\n" + "\n".join(remaining))


def stack_resources(call, arn):
    resources = call("cloudformation", "list-stack-resources", "--stack-name", arn)["StackResourceSummaries"]
    if not resources:
        raise ValueError("CloudFormation returned no tracked stack resources.")
    return resources


def resource_ids(resources):
    ids = {}
    for row in resources:
        kind, physical = row["ResourceType"], row.get("PhysicalResourceId")
        if kind == "AWS::Route53::HostedZone" and physical:
            physical = physical.split("/")[-1]
        ids[row["LogicalResourceId"]] = [kind, physical]
    return ids


def stop_controller(call, controller):
    try:
        reservations = call("ec2", "describe-instances", "--instance-ids", controller)["Reservations"]
    except subprocess.CalledProcessError as error:
        if not missing(error, "InvalidInstanceID.NotFound", "DescribeInstances"):
            raise
        return
    instances = [instance for row in reservations for instance in row["Instances"]]
    if not instances:
        return
    instance, = instances
    if instance["InstanceId"] != controller:
        raise ValueError("EC2 returned a different controller instance.")
    state = instance["State"]["Name"]
    if state == "terminated":
        return
    if state == "shutting-down":
        call("ec2", "wait", "instance-terminated", "--instance-ids", controller)
        return
    if state not in {"stopping", "stopped"}:
        call("ec2", "stop-instances", "--instance-ids", controller)
    call("ec2", "wait", "instance-stopped", "--instance-ids", controller)


def managed_dns_identity(parameters, outputs, tracked, attempt_id):
    mode = parameters.get("RuntimeEndpointMode")
    zone = tracked.get("ManagedRuntimeZone")
    output_zone = outputs.get("ManagedRuntimeZoneId")
    if mode in {"byo", "private"} and not zone and not output_zone:
        return None
    hostname = parameters.get("RuntimeHostname")
    if (mode != "managed" or not hostname or outputs.get("RuntimeHostname", hostname) != hostname
            or parameters.get("SetupAttemptId") != attempt_id or outputs.get("SetupAttemptId", attempt_id) != attempt_id
            or not output_zone or (zone and zone != ["AWS::Route53::HostedZone", output_zone])):
        raise ValueError("CloudFormation could not verify this stack's endpoint mode or managed DNS identity.")
    return hostname


def refuse_incomplete(call, name, hostname, tracked, reviewed, recorded, reason):
    # Journal records can help locate resources. Only the AWS evidence read in
    # this invocation can establish the complete set of runtime identities.
    cached = (reviewed or {}).get("runtime_identities") or []
    identities = recorded | stack_identity_candidates(tracked)
    identities.update(tuple(row) for row in cached if isinstance(row, list) and row
                      and all(isinstance(value, str) and value for value in row))
    remaining = set()
    unavailable = []

    def inspect(label, lookup, *args):
        try:
            remaining.update(lookup(call, *args))
        except INVENTORY_ERRORS:
            unavailable.append(label)

    for row in sorted(identities):
        inspect("recorded identity " + " ".join(row), remaining_identities, {row})
    inspect("deployment tags", tagged_runtime_arns, name)
    # Name is another installation tag applied to the EC2 resources. Inspect
    # each service independently so one failed lookup does not hide the others.
    inspect("EC2 instance names", ec2_named_instances, name)
    for operation, collection, id_key in (("describe-vpcs", "Vpcs", "VpcId"),
                                           ("describe-subnets", "Subnets", "SubnetId"),
                                           ("describe-security-groups", "SecurityGroups", "GroupId")):
        inspect(operation + " by Name", ec2_named_resources, name, operation, collection, id_key)
    if hostname:
        inspect("ACM hostname", acm_certificates_for_hostname, hostname)
    detail = [reason]
    if remaining:
        detail.append("Live resources found: " + ", ".join(sorted(remaining)))
    if unavailable:
        detail.append("Inventory checks unavailable: " + ", ".join(unavailable))
    raise ValueError("Cannot certify zero remaining resources without complete AWS backend evidence. " + "\n".join(detail))


def cleanup(profile, stack_arn, output, console_origin=None, access_key=None, *, abandoned_fleet=False):
    pattern = r"arn:aws:cloudformation:(us-east-[12]):([0-9]{12}):stack/(ppr-onboard-[0-9a-f-]{36})/[0-9a-f-]+"
    match = re.fullmatch(pattern, stack_arn)
    if not match:
        raise ValueError("Select the exact ARN of a v2 connection stack.")
    region, account, stack_name = match.groups()
    attempt_id = stack_name.removeprefix("ppr-onboard-")
    name = "ppr-" + attempt_id.replace("-", "")[:16]

    def call(*args):
        return aws(profile, region, *args)

    if call("sts", "get-caller-identity")["Account"] != account:
        raise ValueError("The AWS profile does not match the selected stack account.")
    journal = output.with_name(output.name + ".pending")
    reviewed = read(journal) if journal.exists() else None
    identity = {"stack_arn": stack_arn, "region": region, "account_id": account}
    if reviewed is not None and any(reviewed.get(key) != value for key, value in identity.items()):
        raise ValueError("The saved cleanup review is for a different stack.")
    if reviewed is not None and reviewed.get("abandoned_fleet", False) != abandoned_fleet:
        raise ValueError("Resume with the same fleet cleanup mode as the saved review.")
    try:
        tracked = resource_ids(stack_resources(call, stack_arn))
    except INVENTORY_ERRORS:
        tracked = {}
    try:
        stack, = call("cloudformation", "describe-stacks", "--stack-name", stack_arn)["Stacks"]
    except INVENTORY_ERRORS:
        refuse_incomplete(call, name, None, tracked, reviewed, set(), "CloudFormation stack metadata is unavailable.")
    outputs = {row["OutputKey"]: row["OutputValue"] for row in stack.get("Outputs", [])}
    parameters = {row["ParameterKey"]: row["ParameterValue"] for row in stack.get("Parameters", [])}
    if stack["StackId"] != stack_arn or outputs.get("ControllerBootstrapRevision") != "pilot-controller-v2":
        refuse_incomplete(call, name, None, tracked, reviewed, set(), "CloudFormation could not verify the v2 stack.")
    bucket, controller = outputs.get("StateBucket"), outputs.get("ControllerInstanceId")
    if outputs.get("Installation") != name or not bucket or not re.fullmatch(r"i-[a-f0-9]{8,17}", controller or ""):
        refuse_incomplete(call, name, None, tracked, reviewed, set(), "CloudFormation stack outputs are incomplete.")
    managed_hostname = managed_dns_identity(parameters, outputs, tracked, attempt_id)
    byo_dns = byo_dns_evidence(parameters)
    public_hostname = managed_hostname or (byo_dns and byo_dns["hostname"])
    origin = console_origin or os.environ.get("PPR_CONSOLE_ORIGIN")
    key = access_key or os.environ.get("PPR_ACCESS_KEY")
    if (abandoned_fleet or managed_hostname) and (not origin or not key):
        raise ValueError("Set PPR_CONSOLE_ORIGIN and PPR_ACCESS_KEY to read teardown status from the console.")
    if abandoned_fleet:
        authorization = console_teardown_status(origin, key, attempt_id, name)
        if (authorization.get("abandoned") is not True or authorization.get("abandonment_approved") is not True
                or authorization.get("stack_arn") != stack_arn):
            raise ValueError("Approve fleet abandonment for this exact stack in the console before cleanup.")

    def assert_managed_clearance():
        if managed_hostname:
            hostname, deadline = console_teardown(origin, key, attempt_id, name)
            if managed_hostname != hostname:
                raise ValueError("Console teardown hostname does not match this stack.")

            def dig(*cmd, timeout=4):
                return subprocess.check_output(list(cmd), text=True, timeout=timeout)

            assert_parent_delegation_removed(hostname, dig, deadline)

    def verified_backend(expected_fingerprint):
        recorded = set()
        try:
            page = backend_versions(call, bucket, account)
            current, fingerprint = inspect_backend(call, bucket, account, name, page, recorded)
            if expected_fingerprint is not None and fingerprint != expected_fingerprint:
                raise ValueError("The backend versions differ from those reviewed before cleanup.")
        except INVENTORY_ERRORS as error:
            reason = str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError) else (
                "AWS backend versions could not be read and verified.")
            refuse_incomplete(call, name, public_hostname, tracked, reviewed, recorded, reason)
        if not abandoned_fleet:
            assert_terraform_empty(name, current)
        assert_runtime_empty(call, name, region, byo_dns, recorded)
        return page, recorded, fingerprint

    assert_managed_clearance()
    if (tracked.get("Controller") != ["AWS::EC2::Instance", controller]
            or tracked.get("StateBucket") != ["AWS::S3::Bucket", bucket]
            or managed_hostname and not tracked.get("ManagedRuntimeZone")):
        refuse_incomplete(call, name, public_hostname, tracked, reviewed, set(),
                          "CloudFormation resources are unavailable or do not match the stack outputs.")
    # A legacy journal has no trustworthy baseline for detecting a partial purge.
    expected_fingerprint = None if reviewed is None else reviewed.get("backend_fingerprint", "")
    _, recorded, fingerprint = verified_backend(expected_fingerprint)
    if stack.get("StackStatus") in {"DELETE_IN_PROGRESS", "DELETE_COMPLETE"}:
        refuse_incomplete(call, name, public_hostname, tracked, reviewed, recorded, "Stack deletion already started.")
    if input("Enter the full reviewed stack ARN to stop and delete the controller and its state: ").strip() != stack_arn:
        raise ValueError("Stack ARN confirmation did not match.")
    assert_managed_clearance()
    stop_controller(call, controller)
    page, identities, fingerprint = verified_backend(fingerprint)
    write(journal, {**identity, "abandoned_fleet": abandoned_fleet, "backend_fingerprint": fingerprint,
                    "runtime_identities": sorted(identities)})
    empty_backend(call, bucket, account, name, page)
    if stack.get("EnableTerminationProtection"):
        call("cloudformation", "update-termination-protection", "--no-enable-termination-protection", "--stack-name", stack_arn)
    assert_managed_clearance()
    call("cloudformation", "delete-stack", "--stack-name", stack_arn)
    call("cloudformation", "wait", "stack-delete-complete", "--stack-name", stack_arn)
    resources = stack_resources(call, stack_arn)
    allowed_retained = {"ControllerAuditLog": "AWS::Logs::LogGroup", "ControllerAuditStream": "AWS::Logs::LogStream"}
    retained = [row for row in resources if row["ResourceStatus"] == "DELETE_SKIPPED"
                and allowed_retained.get(row["LogicalResourceId"]) == row["ResourceType"]]
    if resource_ids(resources) != tracked or any(
            row["ResourceStatus"] != "DELETE_COMPLETE" and row not in retained for row in resources):
        raise ValueError("CloudFormation did not verify deletion of every tracked stack resource.")
    assert_managed_clearance()
    assert_runtime_empty(call, name, region, byo_dns, identities)
    audit = {"account_id": account, "region": region, "stack_arn": stack_arn, "installation": name,
             "abandoned_fleet": abandoned_fleet,
             "verified_at": datetime.now(timezone.utc).isoformat(), "remaining_resources": 0,
             **({"verified_runtime_identities": sorted(identities)} if abandoned_fleet else {}),
             "retained_audit_resources": [row.get("PhysicalResourceId") for row in retained],
             "stack_resources": [{"type": row["ResourceType"], "id": row.get("PhysicalResourceId"),
                                  "status": row["ResourceStatus"]} for row in resources]}
    with output.open("x", encoding="utf-8") as destination:
        json.dump(audit, destination, indent=2)
        destination.write("\n")
    journal.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--stack-arn", required=True)
    parser.add_argument("--output", default=Path("aws-cleanup-audit.json"), type=Path)
    parser.add_argument("--console-origin")
    parser.add_argument("--access-key")
    parser.add_argument("--abandoned-fleet", action="store_true",
                        help="Verify recorded runtime IDs and tagged inventory after manual fleet cleanup.")
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.error("choose an unused audit file path")
    try:
        cleanup(arguments.profile, arguments.stack_arn, arguments.output,
                arguments.console_origin, arguments.access_key, abandoned_fleet=arguments.abandoned_fleet)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")

