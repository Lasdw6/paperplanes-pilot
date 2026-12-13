#!/usr/bin/env python3
"""Remove a v2 connection after its independently approved fleet teardown."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import tempfile

from managed_dns import assert_parent_delegation_removed


def aws(profile, region, *command):
    result = subprocess.run(["aws", "--profile", profile, "--region", region, "--no-cli-pager",
                             "--output", "json", *command], check=True, capture_output=True, text=True)
    return json.loads(result.stdout or "null")


def assert_empty(call, name, region, bucket, account):
    key = f"installations/{name}/terraform.tfstate"
    contents = call("s3api", "list-objects-v2", "--bucket", bucket, "--expected-bucket-owner", account)
    if any(row["Key"] != key for row in contents.get("Contents", [])):
        raise ValueError("The state bucket still has a lockfile or an unexpected object.")
    if contents.get("KeyCount"):
        with tempfile.TemporaryDirectory() as scratch:
            state = Path(scratch) / "state.json"
            call("s3api", "get-object", "--bucket", bucket, "--key", key, "--expected-bucket-owner", account, str(state))
            raw = state.read_text()
            if raw and json.loads(raw)["resources"]:
                raise ValueError("Terraform still records runtime resources. Complete fleet teardown first.")
    tags = call("resourcegroupstaggingapi", "get-resources", "--tag-filters", f"Key=PaperplanesDeployment,Values={name}")
    if tags["ResourceTagMappingList"]:
        raise ValueError(f"Runtime resources still carry the installation tag in {region}.")


def empty_backend(call, bucket, account, name):
    key = f"installations/{name}/terraform.tfstate"
    page = call("s3api", "list-object-versions", "--bucket", bucket, "--expected-bucket-owner", account)
    versions = page.get("Versions", []) + page.get("DeleteMarkers", [])
    if any(row["Key"] not in {key, key + ".tflock"} for row in versions):
        raise ValueError("State bucket versions include an unexpected key.")
    for start in range(0, len(versions), 1000):
        objects = [{key: row[key] for key in ("Key", "VersionId")} for row in versions[start:start + 1000]]
        response = call("s3api", "delete-objects", "--bucket", bucket, "--expected-bucket-owner", account,
                        "--delete", json.dumps({"Objects": objects}))
        if response.get("Errors"):
            raise ValueError("S3 did not remove every state version.")
    remaining = call("s3api", "list-object-versions", "--bucket", bucket, "--expected-bucket-owner", account)
    if remaining.get("Versions") or remaining.get("DeleteMarkers"):
        raise ValueError("The backend still has object versions.")


def cleanup(profile, stack_arn, output):
    pattern = r"arn:aws:cloudformation:(us-east-[12]):([0-9]{12}):stack/(ppr-onboard-[0-9a-f-]{36})/[0-9a-f-]+"
    match = re.fullmatch(pattern, stack_arn)
    if not match:
        raise ValueError("Select the exact ARN of a v2 connection stack.")
    region, account, _ = match.groups()
    def call(*args):
        return aws(profile, region, *args)

    if call("sts", "get-caller-identity")["Account"] != account:
        raise ValueError("The AWS profile does not match the selected stack account.")
    stack, = call("cloudformation", "describe-stacks", "--stack-name", stack_arn)["Stacks"]
    outputs = {row["OutputKey"]: row["OutputValue"] for row in stack["Outputs"]}
    if outputs.get("ControllerBootstrapRevision") != "pilot-controller-v2" or stack["StackId"] != stack_arn:
        raise ValueError("Select an exact v2 connection stack ARN.")
    bucket, name, controller = (outputs[key] for key in ("StateBucket", "Installation", "ControllerInstanceId"))
    if not re.fullmatch(r"ppr-[a-f0-9]{16}", name):
        raise ValueError("Invalid installation name.")
    parameters = {row["ParameterKey"]: row["ParameterValue"] for row in stack.get("Parameters", [])}
    if parameters.get("RuntimeEndpointMode") == "managed":
        hostname = parameters.get("RuntimeHostname") or outputs.get("RuntimeHostname")
        zone_id = outputs.get("ManagedRuntimeZoneId")
        if not hostname or not zone_id:
            raise ValueError("Managed connection is missing its runtime hostname or hosted zone.")
        zone = call("route53", "get-hosted-zone", "--id", zone_id)["DelegationSet"]["NameServers"]
        deadline = parameters.get("ParentDelegationClearDeadlineUnix")
        if not deadline:
            raise ValueError("Managed connection is missing its parent delegation clear deadline.")
        assert_parent_delegation_removed(hostname, zone, lambda *cmd, timeout=4: subprocess.check_output(
            [*cmd], text=True, timeout=timeout), float(deadline))
    assert_empty(call, name, region, bucket, account)
    if input("Enter the full reviewed stack ARN to stop and delete the controller and its state: ").strip() != stack_arn:
        raise ValueError("Stack ARN confirmation did not match.")
    # Stop the runner before deleting versions. It must have no chance to acquire another lock.
    instance = call("ec2", "describe-instances", "--instance-ids", controller)["Reservations"][0]["Instances"][0]
    if instance["State"]["Name"] not in {"stopping", "stopped", "terminated", "shutting-down"}:
        call("ec2", "stop-instances", "--instance-ids", controller)
    if instance["State"]["Name"] not in {"terminated", "shutting-down"}:
        call("ec2", "wait", "instance-stopped", "--instance-ids", controller)
    assert_empty(call, name, region, bucket, account)
    empty_backend(call, bucket, account, name)
    if stack.get("EnableTerminationProtection"):
        call("cloudformation", "update-termination-protection", "--no-enable-termination-protection", "--stack-name", stack_arn)
    call("cloudformation", "delete-stack", "--stack-name", stack_arn)
    call("cloudformation", "wait", "stack-delete-complete", "--stack-name", stack_arn)
    resources = call("cloudformation", "list-stack-resources", "--stack-name", stack_arn)["StackResourceSummaries"]
    if not resources or any(row["ResourceStatus"] != "DELETE_COMPLETE" for row in resources):
        raise ValueError("CloudFormation did not verify deletion of every tracked stack resource.")
    tags = call("resourcegroupstaggingapi", "get-resources", "--tag-filters", f"Key=PaperplanesDeployment,Values={name}")
    if tags["ResourceTagMappingList"]:
        raise ValueError("The installation still has tagged runtime resources.")
    audit = {"account_id": account, "region": region, "stack_arn": stack_arn, "installation": name,
             "verified_at": datetime.now(timezone.utc).isoformat(), "remaining_resources": 0,
             "stack_resources": [{"type": row["ResourceType"], "id": row.get("PhysicalResourceId"),
                                  "status": row["ResourceStatus"]} for row in resources]}
    with output.open("x", encoding="utf-8") as destination:
        json.dump(audit, destination, indent=2)
        destination.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--stack-arn", required=True)
    parser.add_argument("--output", default=Path("aws-cleanup-audit.json"), type=Path)
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.error("choose an unused audit file path")
    try:
        cleanup(arguments.profile, arguments.stack_arn, arguments.output)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")

