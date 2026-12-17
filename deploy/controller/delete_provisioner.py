#!/usr/bin/env python3
"""Remove a v2 connection after its independently approved fleet teardown."""
import argparse
from datetime import datetime, timezone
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
from cleanup_inventory import missing, remaining_identities, state_identities
from managed_dns import assert_parent_delegation_removed


def aws(profile, region, *command):
    result = subprocess.run(["aws", "--profile", profile, "--region", region, "--no-cli-pager",
                             "--output", "json", *command], check=True, capture_output=True, text=True)
    return json.loads(result.stdout or "null")


def assert_empty(call, name, region, bucket, account):
    prefix = f"installations/{name}"
    key = f"{prefix}/terraform.tfstate"
    records = {f"{prefix}/controller-{record}.json": record for record in CONTROL_DEFAULTS}
    contents = call("s3api", "list-objects-v2", "--bucket", bucket, "--expected-bucket-owner", account)
    keys = {row["Key"] for row in contents.get("Contents", [])}
    if contents.get("IsTruncated") or keys - ({key} | records.keys()):
        raise ValueError("The state bucket still has a lockfile or an unexpected object.")
    with tempfile.TemporaryDirectory() as scratch:
        for object_key in sorted(keys):
            document = Path(scratch) / "state.json"
            call("s3api", "get-object", "--bucket", bucket, "--key", object_key, "--expected-bucket-owner", account, str(document))
            raw = document.read_text()
            if object_key == key:
                if raw and json.loads(raw)["resources"]:
                    raise ValueError("Terraform still records runtime resources. Complete fleet teardown first.")
            elif records[object_key] == "launch" and json.loads(raw)["active"] is not None:
                raise ValueError("A launch is still reserved. Complete fleet teardown or approve abandoned-fleet cleanup.")
            elif records[object_key] == "certificate" and json.loads(raw) != {"arn": None}:
                raise ValueError("An ACM certificate or pending request remains. Reconcile it in ACM and complete fleet teardown "
                                 "or approve abandoned-fleet cleanup.")
    assert_no_runtime_tags(call, name, region)


def assert_no_runtime_tags(call, name, region):
    tags = call("resourcegroupstaggingapi", "get-resources", "--tag-filters", f"Key=PaperplanesDeployment,Values={name}")
    if tags["ResourceTagMappingList"]:
        raise ValueError(f"Runtime resources still carry the installation tag in {region}.")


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


def backend_versions(call, bucket, account, name):
    key = f"installations/{name}/terraform.tfstate"
    page = call("s3api", "list-object-versions", "--bucket", bucket, "--expected-bucket-owner", account)
    versions = page.get("Versions", []) + page.get("DeleteMarkers", [])
    allowed = {key, key + ".tflock"} | {f"installations/{name}/controller-{record}.json" for record in CONTROL_DEFAULTS}
    if page.get("IsTruncated") or page.get("NextToken") or any(row["Key"] not in allowed for row in versions):
        raise ValueError("State bucket versions include an unexpected key.")
    return page


def recorded_runtime_identities(call, bucket, account, name, versions):
    prefix = f"installations/{name}/"
    identities = set()
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "record.json"
        for version in versions.get("Versions", []):
            key = version["Key"]
            if key == prefix + "terraform.tfstate.tflock":
                continue
            path.unlink(missing_ok=True)
            call("s3api", "get-object", "--bucket", bucket, "--expected-bucket-owner", account, "--key", key,
                 "--version-id", version["VersionId"], str(path))
            raw = path.read_bytes()
            if key == prefix + "terraform.tfstate":
                if raw:
                    identities.update(state_identities(json.loads(raw)))
            elif key == prefix + "controller-launch.json":
                active = json.loads(raw)["active"]
                if active:
                    if active.get("instance_id"):
                        identities.add(("aws_instance", active["instance_id"]))
                    else:
                        identities.add(("launch_client_token_sha256", active["client_token_sha256"]))
            elif key == prefix + "controller-certificate.json":
                certificate = json.loads(raw)["arn"]
                if certificate:
                    identities.add(("aws_acm_certificate", certificate))
    return identities


def empty_backend(call, bucket, account, name, *, verified_versions=None):
    page = verified_versions if verified_versions is not None else backend_versions(call, bucket, account, name)
    versions = page.get("Versions", []) + page.get("DeleteMarkers", [])
    for start in range(0, len(versions), 1000):
        objects = [{key: row[key] for key in ("Key", "VersionId")} for row in versions[start:start + 1000]]
        response = call("s3api", "delete-objects", "--bucket", bucket, "--expected-bucket-owner", account,
                        "--delete", json.dumps({"Objects": objects}))
        if response.get("Errors"):
            raise ValueError("S3 did not remove every state version.")
    remaining = call("s3api", "list-object-versions", "--bucket", bucket, "--expected-bucket-owner", account)
    if any(remaining.get(key) for key in ("Versions", "DeleteMarkers", "IsTruncated", "NextToken")):
        raise ValueError("The backend still has object versions.")


def byo_dns_evidence(parameters):
    mode = parameters.get("RuntimeEndpointMode")
    if mode == "managed":
        return None
    hostname = parameters.get("RuntimeHostname", "").lower().rstrip(".")
    zones = sorted({parameters[key] for key in ("PublicZoneId", "PrivateZoneId") if parameters.get(key)})
    if mode != "byo" or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}", hostname) or not zones or any(
            not re.fullmatch(r"Z[A-Z0-9]{1,31}", zone) for zone in zones):
        raise ValueError("Cannot verify the stack's BYO Route 53 endpoint. Review its zone and hostname before cleanup.")
    return {"hostname": hostname, "zones": zones}


def assert_no_abandoned_resources(call, name, region, byo_dns, identities):
    assert_no_runtime_tags(call, name, region)
    remaining = remaining_identities(call, identities)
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


def cleanup(profile, stack_arn, output, console_origin=None, access_key=None, *, abandoned_fleet=False):
    pattern = r"arn:aws:cloudformation:(us-east-[12]):([0-9]{12}):stack/(ppr-onboard-[0-9a-f-]{36})/[0-9a-f-]+"
    match = re.fullmatch(pattern, stack_arn)
    if not match:
        raise ValueError("Select the exact ARN of a v2 connection stack.")
    region, account, stack_name = match.groups()
    attempt_id = stack_name.removeprefix("ppr-onboard-")

    def call(*args):
        return aws(profile, region, *args)

    if call("sts", "get-caller-identity")["Account"] != account:
        raise ValueError("The AWS profile does not match the selected stack account.")
    journal = output.with_name(output.name + ".pending")
    resume = journal.exists()
    identity = {"stack_arn": stack_arn, "region": region, "account_id": account}
    reviewed = read(journal) if resume else None
    if reviewed and any(reviewed[key] != value for key, value in identity.items()):
        raise ValueError("The saved cleanup review is for a different stack.")
    if reviewed and reviewed.get("abandoned_fleet", False) != abandoned_fleet:
        raise ValueError("Resume with the same fleet cleanup mode as the saved review.")
    stack = None
    try:
        stack, = call("cloudformation", "describe-stacks", "--stack-name", stack_arn)["Stacks"]
    except subprocess.CalledProcessError as error:
        if not resume or not missing(error, "ValidationError", "DescribeStacks") or (
                f"Stack with id {stack_arn} does not exist" not in (error.stderr or "")):
            raise
    if stack:
        outputs = {row["OutputKey"]: row["OutputValue"] for row in stack.get("Outputs", [])}
        parameters = {row["ParameterKey"]: row["ParameterValue"] for row in stack.get("Parameters", [])}
        if stack["StackId"] != stack_arn or (not resume and outputs.get("ControllerBootstrapRevision") != "pilot-controller-v2"):
            raise ValueError("Select an exact v2 connection stack ARN.")
    status = stack.get("StackStatus") if stack else None
    if reviewed:
        name, bucket, controller, dns = (reviewed[key] for key in ("installation", "bucket", "controller", "dns"))
    else:
        bucket, name, controller = (outputs[key] for key in ("StateBucket", "Installation", "ControllerInstanceId"))
        dns = None
        if parameters.get("RuntimeEndpointMode") == "managed":
            dns = {"attempt_id": parameters.get("SetupAttemptId") or outputs.get("SetupAttemptId"),
                   "zone_id": outputs.get("ManagedRuntimeZoneId"),
                   "hostname": parameters.get("RuntimeHostname") or outputs.get("RuntimeHostname")}
            if not all(dns.values()):
                raise ValueError("Managed connection is missing its setup attempt, hostname, or hosted zone.")
        reviewed = {**identity, "installation": name, "bucket": bucket, "controller": controller, "dns": dns,
                    "abandoned_fleet": abandoned_fleet}
    if not re.fullmatch(r"ppr-[a-f0-9]{16}", name) or not re.fullmatch(r"i-[a-f0-9]{8,17}", controller):
        raise ValueError("Invalid installation or controller identity.")

    origin = console_origin or os.environ.get("PPR_CONSOLE_ORIGIN")
    key = access_key or os.environ.get("PPR_ACCESS_KEY")
    if (abandoned_fleet or dns) and (not origin or not key):
        raise ValueError("Set PPR_CONSOLE_ORIGIN and PPR_ACCESS_KEY to read teardown status from the console.")
    byo_dns = None
    if abandoned_fleet:
        authorization = console_teardown_status(origin, key, attempt_id, name)
        if (authorization.get("abandoned") is not True or authorization.get("abandonment_approved") is not True
                or authorization.get("stack_arn") != stack_arn):
            raise ValueError("Approve fleet abandonment for this exact stack in the console before cleanup.")
        if "byo_dns" not in reviewed:
            if not stack and not dns:
                raise ValueError("The cleanup review is missing BYO DNS evidence for this stack.")
            reviewed["byo_dns"] = byo_dns_evidence(parameters) if stack else None
        byo_dns = reviewed["byo_dns"]
        if stack and status not in {"DELETE_COMPLETE", "DELETE_IN_PROGRESS"} and byo_dns != byo_dns_evidence(parameters):
            raise ValueError("The stack's BYO DNS endpoint differs from the cleanup review.")

    def assert_fleet_empty():
        if abandoned_fleet:
            versions = backend_versions(call, bucket, account, name)
            identities = set(map(tuple, reviewed.get("runtime_identities", [])))
            identities.update(recorded_runtime_identities(call, bucket, account, name, versions))
            assert_no_abandoned_resources(call, name, region, byo_dns, identities)
            reviewed["runtime_identities"] = sorted(identities)
            return versions
        else:
            assert_empty(call, name, region, bucket, account)

    def assert_reviewed_runtime_empty():
        if "runtime_identities" not in reviewed:
            raise ValueError("The cleanup review is missing the recorded runtime identities. Inspect the preserved deployment evidence.")
        assert_no_abandoned_resources(call, name, region, byo_dns, map(tuple, reviewed["runtime_identities"]))

    def assert_managed_clearance():
        if not dns:
            return
        hostname, deadline = console_teardown(origin, key, dns["attempt_id"], name)
        if dns["hostname"] != hostname:
            raise ValueError("Console teardown hostname does not match this stack.")
        def dig(*cmd, timeout=4):
            return subprocess.check_output(list(cmd), text=True, timeout=timeout)
        assert_parent_delegation_removed(hostname, dns["servers"], dig, deadline)
        dns["deadline"] = deadline

    resources = stack_resources(call, stack_arn)
    tracked = resource_ids(resources)
    expected = [["AWS::S3::Bucket", bucket], ["AWS::EC2::Instance", controller]]
    if dns:
        expected.append(["AWS::Route53::HostedZone", dns["zone_id"]])
    if any(resource not in tracked.values() for resource in expected) or (resume and reviewed["resources"] != tracked):
        raise ValueError("CloudFormation resources did not match the reviewed stack.")
    reviewed["resources"] = tracked

    if status not in {"DELETE_COMPLETE", None}:
        if status != "DELETE_IN_PROGRESS":
            if dns:
                try:
                    hosted = call("route53", "get-hosted-zone", "--id", dns["zone_id"])
                except subprocess.CalledProcessError as error:
                    if not resume or not missing(error, "NoSuchHostedZone", "GetHostedZone"):
                        raise
                else:
                    zone = hosted["HostedZone"]
                    if (zone["Name"].rstrip(".") != dns["hostname"] or zone["Id"].split("/")[-1] != dns["zone_id"]
                            or zone["Config"]["PrivateZone"]):
                        raise ValueError("Route 53 returned a different hosted zone.")
                    servers = sorted(hosted["DelegationSet"]["NameServers"])
                    if resume and servers != dns["servers"]:
                        raise ValueError("Route 53 no longer matches the reviewed DNS evidence.")
                    dns["servers"] = servers
            assert_managed_clearance()
            if not resume:
                assert_fleet_empty()
            if input("Enter the full reviewed stack ARN to stop and delete the controller and its state: ").strip() != stack_arn:
                raise ValueError("Stack ARN confirmation did not match.")
            assert_managed_clearance()
            stop_controller(call, controller)
            try:
                versions = assert_fleet_empty()
                if abandoned_fleet:
                    # Persist the exact identities before deleting any of their S3 evidence.
                    write(journal, reviewed)
                empty_backend(call, bucket, account, name, verified_versions=versions)
            except subprocess.CalledProcessError as error:
                if not resume or not any(missing(error, "NoSuchBucket", op) for op in ("ListObjectsV2", "ListObjectVersions")):
                    raise
                if abandoned_fleet:
                    assert_reviewed_runtime_empty()
                else:
                    assert_no_runtime_tags(call, name, region)
            if stack.get("EnableTerminationProtection"):
                call("cloudformation", "update-termination-protection", "--no-enable-termination-protection", "--stack-name", stack_arn)
            assert_managed_clearance()
            write(journal, reviewed)
            call("cloudformation", "delete-stack", "--stack-name", stack_arn)
        call("cloudformation", "wait", "stack-delete-complete", "--stack-name", stack_arn)
        resources = stack_resources(call, stack_arn)
    elif not resume:
        raise ValueError("A reviewed cleanup record is required to verify a deleted stack.")
    allowed_retained = {"ControllerAuditLog": "AWS::Logs::LogGroup", "ControllerAuditStream": "AWS::Logs::LogStream"}
    retained = [row for row in resources if row["ResourceStatus"] == "DELETE_SKIPPED"
                and allowed_retained.get(row["LogicalResourceId"]) == row["ResourceType"]]
    if resource_ids(resources) != reviewed["resources"] or any(
            row["ResourceStatus"] != "DELETE_COMPLETE" and row not in retained for row in resources):
        raise ValueError("CloudFormation did not verify deletion of every tracked stack resource.")
    if abandoned_fleet:
        assert_reviewed_runtime_empty()
    else:
        assert_no_runtime_tags(call, name, region)
    audit = {"account_id": account, "region": region, "stack_arn": stack_arn, "installation": name,
             "abandoned_fleet": abandoned_fleet,
             "verified_at": datetime.now(timezone.utc).isoformat(), "remaining_resources": 0,
             **({"verified_runtime_identities": reviewed["runtime_identities"]} if abandoned_fleet else {}),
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

