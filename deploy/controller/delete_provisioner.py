#!/usr/bin/env python3
"""Remove a v2 connection after its approved and verified fleet teardown."""
import argparse
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import shutil
import signal
import ssl
import subprocess
import sys
from threading import Event, Lock, Thread
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, Request, build_opener

if __name__ == "__main__" and sys.platform == "win32":
    raise SystemExit("Run this cleanup command in WSL with Linux Python.")

from bootstrap import NoRedirects

from fleet_gate import digest, encoded, read, write
from cleanup_inventory import (
    INVENTORY_ERRORS, RETAINED_STACK_RESOURCES, STACK_READY, RemainingResources, assert_inventory_empty,
    backend_keys, backend_versions, inspect_backend, missing, only_failed_stack_resource, resource_ids,
    stack_identity_candidates, stack_resources,
)
from managed_dns import assert_parent_delegation_removed


JOURNAL_SCHEMA_VERSION = 2
JOURNAL_LIMIT = 8 * 1024 * 1024
CONSOLE_RETRY_SECONDS = 120
CONSOLE_ATTEMPT_SECONDS = 10
CONSOLE_BACKOFF_SECONDS = 2
CONSOLE_MAX_BACKOFF_SECONDS = 10
CONSOLE_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


def subprocess_environment():
    return {key: value for key, value in os.environ.items() if key not in {"PPR_CLEANUP_TOKEN", "PPR_ACCESS_KEY"}}


def aws(profile, region, *command, cancel=None):
    argv = ["aws", "--profile", profile, "--region", region, "--no-cli-pager", "--output", "json", *command]
    env = subprocess_environment()
    if cancel is None:
        result = subprocess.run(argv, check=True, capture_output=True, text=True, env=env)
        return json.loads(result.stdout or "null")

    env.setdefault("AWS_RETRY_MODE", "standard")
    env.setdefault("AWS_MAX_ATTEMPTS", "5")
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          start_new_session=True, env=env) as process:
        try:
            while not cancel.is_set():
                try:
                    stdout, stderr = process.communicate(timeout=0.1)
                    break
                except subprocess.TimeoutExpired:
                    continue
            else:
                raise InterruptedError("AWS inventory read interrupted.")
        except BaseException:
            # Kill the whole group, including a credential helper, before joining the workers.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, argv, stdout, stderr)
    return json.loads(stdout or "null")


@contextmanager
def inventory_reads(profile, region):
    """Run and share identical read-only CLI calls for one inventory pass."""
    cancel = Event()
    lock = Lock()
    results = {}
    pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="cleanup-inventory")

    def read(*command):
        if cancel.is_set():
            raise InterruptedError("AWS inventory read interrupted.")
        with lock:
            result = results.get(command)
            first = result is None
            if first:
                result = results[command] = Future()
        if first:
            try:
                result.set_result(aws(profile, region, *command, cancel=cancel))
            except BaseException as error:
                result.set_exception(error)
        return result.result()

    try:
        yield read, lambda operation, *args: pool.submit(operation, *args).result
    finally:
        cancel.set()
        pool.shutdown(wait=True, cancel_futures=True)


def progress(message):
    print(message, file=sys.stderr, flush=True)


def retry_after(value):
    if not value:
        return 0
    try:
        value = value.strip()
        if re.fullmatch(r"[0-9]+", value):
            return int(value) if len(value) <= 10 else CONSOLE_RETRY_SECONDS
        when = parsedate_to_datetime(value)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return 0


def read_console_attempt(open_response, deadline):
    result = Future()

    def read():
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FutureTimeout()
            with open_response(remaining) as response:
                payload = response.read(8193)
            result.set_result(payload)
        except HTTPError as error:
            error.close()
            result.set_exception(error)
        except Exception as error:
            result.set_exception(error)

    # Socket timeouts measure inactivity. Bound the entire read, including DNS
    # and a response that keeps sending bytes. A stalled read cannot hold up
    # another attempt or prevent the process from exiting.
    Thread(target=read, daemon=True).start()
    payload = result.result(timeout=max(0, deadline - time.monotonic()))
    if time.monotonic() >= deadline:
        raise FutureTimeout()
    return payload


def read_console_status(open_response):
    deadline = time.monotonic() + CONSOLE_RETRY_SECONDS
    expired = "The Console teardown status retry window expired."
    backoff = CONSOLE_BACKOFF_SECONDS
    notified = False
    while True:
        minimum_wait = 0
        try:
            now = time.monotonic()
            if now >= deadline:
                raise ValueError(expired)
            return read_console_attempt(open_response, min(deadline, now + CONSOLE_ATTEMPT_SECONDS))
        except HTTPError as error:
            message = f"Console teardown status is unavailable (HTTP {error.code})."
            if error.code == 401:
                message += " Get a fresh AWS cleanup command in Servers and rerun with the same output path."
            minimum_wait = min(60, retry_after(error.headers.get("Retry-After"))) if error.headers else 0
            if error.code not in CONSOLE_RETRYABLE_STATUS:
                raise ValueError(message) from None
        except (FutureTimeout, OSError, HTTPException) as error:
            message = "Console teardown status could not be reached."
            reason = error.reason if isinstance(error, URLError) else error
            if isinstance(reason, ssl.SSLError) and not isinstance(reason, ssl.SSLEOFError):
                raise ValueError(message) from None
        wait = max(backoff, minimum_wait)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError(expired)
        if wait >= remaining:
            raise ValueError(message)
        if not notified:
            print("Console teardown status is temporarily unavailable. Retrying for up to two minutes.", file=sys.stderr, flush=True)
            notified = True
        time.sleep(wait)
        backoff = min(backoff * 2, CONSOLE_MAX_BACKOFF_SECONDS)


def console_teardown_status(origin, access_key, attempt_id, installation):
    origin = origin.rstrip("/")
    parts = urlsplit(origin)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None
            or parts.path or parts.query or parts.fragment):
        raise ValueError("Set PPR_CONSOLE_ORIGIN to the Console HTTPS origin.")
    query = urlencode({"attempt_id": attempt_id, "installation": installation})
    # Keep urllib's environment proxy handling. HTTPS sends the bearer
    # inside origin TLS after establishing the proxy's CONNECT tunnel.
    context = ssl.create_default_context()

    def open_response(timeout):
        # ProxyHandler modifies the Request while preparing a CONNECT tunnel.
        opener = build_opener(NoRedirects(), HTTPSHandler(context=context))
        request = Request(f"{origin}/api/setup/self-hosted/aws/managed-dns/teardown?{query}",
                          headers={"Authorization": f"Bearer {access_key}"})
        return opener.open(request, timeout=timeout)

    payload = read_console_status(open_response)
    if len(payload) > 8192:
        raise ValueError("Console teardown status returned an invalid payload")
    try:
        body = json.loads(payload)
    except ValueError:
        raise ValueError("Console teardown status returned an invalid payload") from None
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


def assert_terraform_empty(name, current):
    state_key, records = backend_keys(name)
    # A failed launch can leave empty entries for resources that Terraform never created.
    if current[state_key] is not None and any(row["instances"] for row in current[state_key]["resources"]):
        raise ValueError("Terraform still records runtime resources. Complete fleet teardown first.")
    for key, record in records.items():
        if record == "launch" and current[key]["active"] is not None:
            raise ValueError("A launch is still reserved. Complete fleet teardown or approve abandoned-fleet cleanup.")
        if record.endswith("certificate") and current[key] != {"arn": None}:
            raise ValueError("An ACM certificate or pending request remains. Reconcile it in ACM and complete fleet teardown "
                             "or approve abandoned-fleet cleanup.")


def version_ids(page, collection):
    return {(row["Key"], row["VersionId"]) for row in page.get(collection, [])}


def empty_backend(call, bucket, account, name, page):
    state_key, _ = backend_keys(name)
    options = ("--bucket", bucket, "--expected-bucket-owner", account)
    data = version_ids(page, "Versions")
    markers = version_ids(page, "DeleteMarkers")
    if not data and not markers:
        return
    # Keep a current state delete marker until all reviewed versions are gone
    # so a partial deletion cannot expose an older state as current evidence.
    latest = next((row["VersionId"] for row in page.get("DeleteMarkers", [])
                   if row["Key"] == state_key and row["IsLatest"] and row["VersionId"] != "null"), None)
    if latest is None:
        response = call("s3api", "delete-object", *options, "--key", state_key)
        latest = response.get("VersionId")
        if response.get("DeleteMarker") is not True or not latest or latest == "null":
            raise ValueError("S3 did not create a versioned cleanup marker.")
    marker = (state_key, latest)
    versions = sorted(data | (markers - {marker}))
    for start in range(0, len(versions), 1000):
        objects = [{"Key": key, "VersionId": version} for key, version in versions[start:start + 1000]]
        response = call("s3api", "delete-objects", *options, "--delete", json.dumps({"Objects": objects}))
        if response.get("Errors"):
            raise ValueError("S3 did not remove every state version.")
    remaining = backend_versions(call, bucket, account)
    if remaining.get("Versions") or version_ids(remaining, "DeleteMarkers") != {marker}:
        raise ValueError("The backend still has unexpected object versions.")
    call("s3api", "delete-object", *options, "--key", state_key, "--version-id", latest)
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


def controller_instance(call, controller):
    try:
        reservations = call("ec2", "describe-instances", "--instance-ids", controller)["Reservations"]
    except subprocess.CalledProcessError as error:
        if not missing(error, "InvalidInstanceID.NotFound", "DescribeInstances"):
            raise
        return None
    instances = [instance for row in reservations for instance in row["Instances"]]
    if not instances:
        return None
    instance, = instances
    if instance["InstanceId"] != controller:
        raise ValueError("EC2 returned a different controller instance.")
    return instance


def stop_controller(call, controller):
    instance = controller_instance(call, controller)
    if instance is None:
        return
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
    if outputs.get("RuntimeSelectionMode") == "plan":
        if (mode is not None or not re.fullmatch(r"Z[A-Z0-9]{1,31}", output_zone or "")
                or outputs.get("RuntimeHostname") != parameters.get("RuntimeHostname")
                or outputs.get("SetupAttemptId") != attempt_id):
            raise ValueError("CloudFormation could not verify the plan-selected endpoint settings.")
        mode = "managed"
    if mode in {"byo", "private"} and not zone and not output_zone:
        return None
    hostname = parameters.get("RuntimeHostname")
    if (mode != "managed" or not hostname or outputs.get("RuntimeHostname", hostname) != hostname
            or parameters.get("SetupAttemptId") != attempt_id or outputs.get("SetupAttemptId", attempt_id) != attempt_id
            or not output_zone or (zone and zone != ["AWS::Route53::HostedZone", output_zone])):
        raise ValueError("CloudFormation could not verify this stack's endpoint mode or managed DNS identity.")
    return hostname


def failed_stack_outputs(call, stack_arn, attempt_id, name, parameters, tracked):
    """Recover the identifiers from the exact v2 stack if CloudFormation omits outputs."""
    try:
        template = json.loads(call("cloudformation", "get-template", "--stack-name", stack_arn)["TemplateBody"])
        definitions = template["Outputs"]
        revision = definitions["ControllerBootstrapRevision"]["Value"]
        if revision != "pilot-controller-v2" or parameters.get("SetupAttemptId") != attempt_id:
            raise ValueError("the stack is not the reviewed v2 setup")
        return {
            "ControllerBootstrapRevision": revision, "SetupAttemptId": attempt_id, "Installation": name,
            "StateBucket": tracked["StateBucket"][1], "ControllerInstanceId": tracked["Controller"][1],
            "RuntimeHostname": parameters["RuntimeHostname"], "RuntimeVpcCidr": parameters["RuntimeVpcCidr"],
            "RuntimeSelectionMode": definitions.get("RuntimeSelectionMode", {}).get("Value"),
            "ManagedRuntimeZoneId": tracked.get("ManagedRuntimeZone", (None, None))[1],
            "SandboxBackups": parameters.get("SandboxBackups"), "SandboxSleepStorage": parameters.get("SandboxSleepStorage"),
            "SandboxBackupBucket": tracked.get("SandboxBackupBucket", (None, None))[1],
        }
    except INVENTORY_ERRORS as error:
        raise ValueError("Manual review required. The failed stack's v2 template or cleanup identifiers could not be verified.") from error


def keeps_sandbox_storage(outputs, parameters=None):
    """Backups and sleeping sandboxes share one bucket, which stays when the stack goes. A stack with the sleep setting always has it."""
    def chosen(name):
        return outputs.get(name) or (parameters or {}).get(name)

    return chosen("SandboxBackups") == "on" or chosen("SandboxSleepStorage") in {"on", "off"}


def journal_digest(document):
    return digest(encoded({key: value for key, value in document.items() if key != "evidence_sha256"}))


def journal_identities(reviewed, field, *, required):
    cached = reviewed.get(field)
    if isinstance(cached, list) and all(
            isinstance(row, list) and len(row) >= 2 and all(isinstance(value, str) and value for value in row)
            for row in cached):
        return {tuple(row) for row in cached}
    if required:
        raise ValueError("Manual review required. The cleanup journal has unreadable resource identities.")
    return set()


def cleanup(profile, stack_arn, output, console_origin=None, access_key=None, *, abandoned_fleet=False,
            unrelated_vpcs=frozenset()):
    pattern = r"arn:aws:cloudformation:(us-east-[12]|us-west-2|eu-west-1):([0-9]{12}):stack/(ppr-onboard-[0-9a-f-]{36})/[0-9a-f-]+"
    match = re.fullmatch(pattern, stack_arn)
    if not match:
        raise ValueError("Select the exact ARN of the v2 Paperplanes manager stack.")
    region, account, stack_name = match.groups()
    attempt_id = stack_name.removeprefix("ppr-onboard-")
    name = "ppr-" + attempt_id.replace("-", "")[:16]

    def call(*args):
        return aws(profile, region, *args)

    progress("AWS cleanup takes several minutes. You can stop and rerun the same command.")
    progress("Checking the AWS profile and stack.")
    if call("sts", "get-caller-identity")["Account"] != account:
        raise ValueError("The AWS profile does not match the selected stack account.")
    journal = output.with_name(output.name + ".pending")
    reviewed = None
    if journal.exists():
        try:
            reviewed = read(journal, limit=JOURNAL_LIMIT)
        except (OSError, ValueError) as error:
            raise ValueError("Manual review required. The saved cleanup journal is unreadable.") from error
        if not isinstance(reviewed, dict):
            raise ValueError("Manual review required. The saved cleanup journal is unreadable.")
    identity = {"stack_arn": stack_arn, "region": region, "account_id": account}
    if reviewed is not None and any(reviewed.get(key) != value for key, value in identity.items()):
        raise ValueError("The saved cleanup review is for a different stack.")
    if reviewed is not None and reviewed.get("abandoned_fleet", False) != abandoned_fleet:
        raise ValueError("Resume with the same fleet cleanup mode as the saved review.")
    version = (reviewed or {}).get("schema_version")
    unsupported = reviewed is not None and (type(version) is not int or version != JOURNAL_SCHEMA_VERSION)
    required = reviewed is not None and not unsupported
    if required and reviewed.get("evidence_sha256") != journal_digest(reviewed):
        raise ValueError("Manual review required. The cleanup journal's evidence digest does not match.")
    cached_runtime = journal_identities(reviewed or {}, "runtime_identities", required=required)
    cached_attachments = journal_identities(reviewed or {}, "attachment_identities", required=required)
    cached = cached_runtime | cached_attachments
    prior_stack_ids = journal_identities(reviewed or {}, "stack_identities", required=required)
    tracked, hostname, cidr, byo_dns = {}, None, None, None
    bucket_retry = False

    def read_session():
        return inventory_reads(profile, region)

    def check_inventory(recorded, reason=None, *, before_stack_removal=True):
        progress("Checking that no server resources remain.")
        try:
            with read_session() as (read_only, defer):
                return assert_inventory_empty(read_only, name, hostname, cidr, tracked, recorded | cached | prior_stack_ids,
                                              byo_dns, stack_arn=stack_arn, before_stack_removal=before_stack_removal and not bucket_retry,
                                              incomplete=reason, defer=defer, unrelated_vpcs=unrelated_vpcs)
        except RemainingResources as error:
            # S3 can't show whether every apply finished, so only the owner can rule out a network with the same range.
            networks = [item for item in error.unattributed if item.startswith("vpc-")]
            if not networks:
                raise
            # Never print one command that clears several networks. The owner has to decide about each.
            raise ValueError("Check these networks in AWS one at a time. Each uses this server's address range, and the records "
                             f"don't show who created it: {', '.join(networks)}\n"
                             "- If this server created the network, delete it and everything listed in it. AWS keeps and bills an "
                             "Elastic IP after its NAT gateway is deleted, so release each eipalloc ID too.\n"
                             "- If you are sure it belongs to something else, delete nothing in it. Add --unrelated-vpc and its ID "
                             f"to the same command, once for each such network.\n\n{error}") from error

    try:
        resources = stack_resources(call, stack_arn)
        tracked = resource_ids(resources)
    except INVENTORY_ERRORS:
        resources = []
    try:
        stack, = call("cloudformation", "describe-stacks", "--stack-name", stack_arn)["Stacks"]
    except INVENTORY_ERRORS:
        check_inventory(set(), "CloudFormation stack metadata is unavailable. Check the exact ARN in AWS and "
                        "keep any .pending journal for Paperplanes support.")
    outputs = {row["OutputKey"]: row["OutputValue"] for row in stack.get("Outputs", [])}
    parameters = {row["ParameterKey"]: row["ParameterValue"] for row in stack.get("Parameters", [])}
    status = stack["StackStatus"]
    if stack["StackId"] != stack_arn:
        check_inventory(set(), "CloudFormation could not verify the v2 stack.")
    retained_types = {key: kind for key, kind in RETAINED_STACK_RESOURCES.items() if key.startswith("ControllerAudit")}
    if keeps_sandbox_storage(outputs, parameters) and (
            tracked.get("SandboxBackupBucket", (None,))[0] == "AWS::S3::Bucket"):
        retained_types.update(SandboxBackupBucket="AWS::S3::Bucket", SandboxBackupBucketPolicy="AWS::S3::BucketPolicy")
    boundary_retry = False
    if status == "DELETE_FAILED":
        boundary_retry = only_failed_stack_resource(resources, "RuntimeBoundary", "AWS::IAM::ManagedPolicy",
                                                   f"arn:aws:iam::{account}:policy/{name}-runtime-boundary",
                                                   STACK_READY, retained_types)
        bucket_retry = only_failed_stack_resource(resources, "StateBucket", "AWS::S3::Bucket",
                                                 tracked.get("StateBucket", (None, None))[1], {"DELETE_COMPLETE"},
                                                 retained_types) and any(
            row["LogicalResourceId"] == "StateBucket" and "not empty" in row.get("ResourceStatusReason", "").lower()
            for row in resources
        )
        if not outputs and (boundary_retry or bucket_retry):
            outputs = failed_stack_outputs(call, stack_arn, attempt_id, name, parameters, tracked)
    if not outputs and status in {"DELETE_IN_PROGRESS", "DELETE_COMPLETE"} and required and reviewed.get("backend_purged") is True:
        # The digest-checked checkpoint was written after the v2 stack review
        # and purge. Match its identifiers before resuming a deletion already sent.
        bucket = reviewed.get("backend_bucket")
        controller = reviewed.get("controller_instance_id")
        zone = tracked.get("ManagedRuntimeZone", (None, None))[1]
        plan_selected = "RuntimeEndpointMode" not in parameters
        if (not bucket or not controller or parameters.get("SetupAttemptId") != attempt_id
                or tracked.get("Controller") != ["AWS::EC2::Instance", controller]
                or tracked.get("StateBucket") != ["AWS::S3::Bucket", bucket]
                or plan_selected and ("aws_route53_zone", zone) not in prior_stack_ids):
            raise ValueError("Manual review required. CloudFormation cannot verify the purged setup identifiers.")
        outputs = {
            "ControllerBootstrapRevision": "pilot-controller-v2", "Installation": name, "SetupAttemptId": attempt_id,
            "StateBucket": bucket, "ControllerInstanceId": controller,
            "RuntimeHostname": parameters.get("RuntimeHostname"), "RuntimeVpcCidr": parameters.get("RuntimeVpcCidr"),
            "RuntimeSelectionMode": "plan" if plan_selected else None, "ManagedRuntimeZoneId": zone,
            "SandboxBackups": parameters.get("SandboxBackups"), "SandboxSleepStorage": parameters.get("SandboxSleepStorage"),
            "SandboxBackupBucket": tracked.get("SandboxBackupBucket", (None, None))[1],
        }
    if outputs.get("ControllerBootstrapRevision") != "pilot-controller-v2":
        check_inventory(set(), "CloudFormation could not verify the v2 stack.")
    bucket, controller = outputs.get("StateBucket"), outputs.get("ControllerInstanceId")
    if outputs.get("Installation") != name or not bucket or not re.fullmatch(r"i-[a-f0-9]{8,17}", controller or ""):
        check_inventory(set(), "CloudFormation stack outputs are incomplete.")
    if reviewed is None and not bucket_retry:
        reason = "Manual review required. Cleanup has no journal"
        recovery = " Restore the original .pending journal or contact Paperplanes support."
        if not boundary_retry and (status.startswith("DELETE_") or any(row["ResourceStatus"].startswith("DELETE_") for row in resources)):
            raise ValueError(reason + " and CloudFormation shows prior deletion." + recovery)
        try:
            instance = controller_instance(call, controller)
            state = instance["State"]["Name"] if instance else None
        except INVENTORY_ERRORS as error:
            raise ValueError(reason + " and the controller's state could not be verified.") from error
        if state not in {"running", "pending"}:
            raise ValueError(reason + f" and the controller is {state or 'absent'}." + recovery)
    managed_hostname = managed_dns_identity(parameters, outputs, tracked, attempt_id)
    if managed_hostname and not shutil.which("dig"):
        raise ValueError("Install dig (dnsutils or bind-utils) before cleaning up managed DNS.")
    early = outputs.get("RuntimeSelectionMode") == "plan"
    byo_dns = None if early else byo_dns_evidence(parameters)
    if early and (reviewed or {}).get("byo_dns") is not None:
        saved_dns = reviewed["byo_dns"]
        if (not isinstance(saved_dns, dict) or set(saved_dns) != {"hostname", "zones"}
                or not isinstance(saved_dns["hostname"], str)
                or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", saved_dns["hostname"])
                or not isinstance(saved_dns["zones"], list) or len(saved_dns["zones"]) != 1
                or not isinstance(saved_dns["zones"][0], str)
                or not re.fullmatch(r"Z[A-Z0-9]{1,31}", saved_dns["zones"][0])):
            raise ValueError("The cleanup journal has an invalid customer hosted zone.")
        byo_dns = saved_dns
    hostname = parameters.get("RuntimeHostname")
    cidr = parameters.get("RuntimeVpcCidr")
    if not hostname or hostname != outputs.get("RuntimeHostname", hostname):
        check_inventory(set(), "The stack's runtime hostname is missing or inconsistent.")
    if not cidr or cidr != outputs.get("RuntimeVpcCidr", cidr):
        check_inventory(set(), "The stack's runtime VPC CIDR is missing or inconsistent.")
    origin = console_origin or os.environ.get("PPR_CONSOLE_ORIGIN")
    key = access_key or os.environ.get("PPR_CLEANUP_TOKEN") or os.environ.get("PPR_ACCESS_KEY")
    if (abandoned_fleet or managed_hostname) and (not origin or not key):
        raise ValueError("Get the AWS cleanup command in Servers, or set PPR_CONSOLE_ORIGIN and an operator PPR_ACCESS_KEY.")
    if abandoned_fleet:
        authorization = console_teardown_status(origin, key, attempt_id, name)
        if (authorization.get("abandoned") is not True or authorization.get("abandonment_approved") is not True
                or authorization.get("stack_arn") != stack_arn):
            raise ValueError("Approve fleet abandonment for this exact stack in the console before cleanup.")

    def assert_managed_clearance():
        if managed_hostname:
            progress("Checking managed DNS clearance.")
            hostname, deadline = console_teardown(origin, key, attempt_id, name)
            if managed_hostname != hostname:
                raise ValueError("Console teardown hostname does not match this stack.")

            def dig(*cmd, timeout=4):
                return subprocess.check_output(list(cmd), text=True, timeout=timeout, env=subprocess_environment())

            assert_parent_delegation_removed(hostname, dig, deadline)

    def verified_backend(expected_fingerprint, incomplete=None):
        nonlocal byo_dns
        progress("Checking saved setup state.")
        recorded = set()
        try:
            page = backend_versions(call, bucket, account)
            current, fingerprint = inspect_backend(call, bucket, account, name, page, recorded, read_session=read_session,
                                                   early=early)
            zone = current.get(f"installations/{name}/controller-zone.json", {})
            if zone.get("existing_zone"):
                verified_dns = {"hostname": zone["hostname"], "zones": [zone["existing_zone"]]}
                if byo_dns is not None and byo_dns != verified_dns:
                    raise ValueError("The customer hosted zone differs from the one reviewed before cleanup.")
                byo_dns = verified_dns
            if expected_fingerprint is not None and fingerprint != expected_fingerprint:
                raise ValueError("The backend versions differ from those reviewed before cleanup.")
        except INVENTORY_ERRORS as error:
            reason = str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError) else (
                "AWS backend versions could not be read and verified.")
            reason += (" If a previous cleanup already removed backend evidence, preserve your .pending journal "
                       "and contact Paperplanes support for manual AWS review.")
            check_inventory(recorded, f"{incomplete} {reason}" if incomplete else reason)
        if incomplete:
            check_inventory(recorded, incomplete)
        if not abandoned_fleet:
            assert_terraform_empty(name, current)
        return page, recorded, fingerprint

    assert_managed_clearance()
    if (tracked.get("Controller") != ["AWS::EC2::Instance", controller]
            or tracked.get("StateBucket") != ["AWS::S3::Bucket", bucket]
            or managed_hostname and not tracked.get("ManagedRuntimeZone")):
        check_inventory(set(), "CloudFormation resources are unavailable or do not match the stack outputs.")
    if status == "DELETE_FAILED" and required and not (boundary_retry or bucket_retry):
        raise ValueError("CloudFormation reports DELETE_FAILED. Review the failed resources in the exact stack's "
                         "Events tab and contact Paperplanes support for assisted cleanup. Keep the .pending journal.")
    if unsupported:
        reason = "Manual review required. The saved cleanup journal does not establish write-ahead attachment coverage."
        try:
            instance = controller_instance(call, controller)
        except INVENTORY_ERRORS as error:
            raise ValueError(reason + " The controller's existence could not be verified.") from error
        if instance is None or instance["State"]["Name"] == "terminated":
            raise ValueError(reason + " The controller instance no longer exists.")
        # Discover evidence for the operator while preserving the original journal.
        verified_backend(None, incomplete=reason)
    expected_fingerprint = (reviewed or {}).get("backend_fingerprint")
    if required and (not isinstance(expected_fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint)):
        check_inventory(set(), "Manual review required. The cleanup journal has no valid backend fingerprint.")
    purged = required and reviewed.get("backend_purged") is True
    purge_started = required and reviewed.get("backend_purge_started") is True
    if purge_started or purged:
        if reviewed.get("backend_bucket") != bucket or reviewed.get("controller_instance_id") != controller:
            raise ValueError("Manual review required. The stack backend or controller no longer matches the purge journal.")
        recorded, fingerprint = set(cached_runtime), expected_fingerprint
    else:
        _, recorded, fingerprint = verified_backend(expected_fingerprint)

    deletion_started = status in {"DELETE_IN_PROGRESS", "DELETE_COMPLETE"}
    if deletion_started and not purged:
        check_inventory(recorded, "Stack deletion already started without a completed purge checkpoint. "
                        "Keep the .pending journal and contact Paperplanes support.", before_stack_removal=False)

    def stopped_backend():
        try:
            instance = controller_instance(call, controller)
        except INVENTORY_ERRORS as error:
            raise ValueError("Manual review required. The stopped controller could not be verified.") from error
        if bucket_retry:
            if instance is not None and instance["State"]["Name"] != "terminated":
                raise ValueError("Manual review required. AWS has not confirmed that the previous delete removed the controller.")
        elif instance is None or instance["State"]["Name"] != "stopped":
            raise ValueError("The purged bucket must still be empty and the controller stopped before stack deletion. "
                             "Check the controller in AWS before retrying.")
        try:
            return backend_versions(call, bucket, account)
        except subprocess.CalledProcessError as error:
            if missing(error, "NoSuchBucket", "ListObjectVersions"):
                return {}
            raise ValueError("The backend could not be verified. Check S3 access for the selected profile before retrying.") from error

    def assert_purged_backend():
        progress("Checking that the controller is stopped and saved setup state is gone.")
        page = stopped_backend()
        if page.get("Versions") or page.get("DeleteMarkers"):
            raise ValueError("Manual review required. The purged bucket must still be empty and the controller stopped.")

    attachments = set(cached_attachments)
    stack_ids = prior_stack_ids | stack_identity_candidates(tracked)

    def checkpoint(identities, *, backend_purged=False, purge_versions=None, backend_purge_started=False):
        document = {**identity, "schema_version": JOURNAL_SCHEMA_VERSION,
                    "abandoned_fleet": abandoned_fleet, "backend_fingerprint": fingerprint,
                    "runtime_identities": sorted(identities), "attachment_identities": sorted(attachments),
                    "stack_identities": sorted(stack_ids)}
        if backend_purged or purge_versions is not None:
            document.update(backend_bucket=bucket, controller_instance_id=controller)
        if backend_purged:
            document["backend_purged"] = True
        if purge_versions is not None:
            document["purge_versions"] = purge_versions
            document["backend_purge_started"] = backend_purge_started
        if early and byo_dns:
            document["byo_dns"] = byo_dns
        document["evidence_sha256"] = journal_digest(document)
        if len(encoded(document).encode()) > JOURNAL_LIMIT:
            raise ValueError("Manual review required. The cleanup checkpoint exceeds the journal size limit. "
                             "Contact Paperplanes support before purging the backend.")
        write(journal, document)

    identities = recorded | cached_runtime
    if not deletion_started:
        if purged:
            assert_purged_backend()
        if bucket_retry and not purged:
            stopped_backend()
        if boundary_retry and required and not (purge_started or purged):
            instance = controller_instance(call, controller)
            if instance is None or instance["State"]["Name"] not in {"running", "pending", "stopping", "stopped"}:
                raise ValueError("Manual review required. The manager is missing after the boundary deletion failure.")
        attachments.update(check_inventory(identities))
        if input("Enter the full reviewed stack ARN to stop and delete the controller and its state: ").strip() != stack_arn:
            raise ValueError("Stack ARN confirmation did not match.")
        assert_managed_clearance()
        if purge_started:
            manifest = reviewed.get("purge_versions")
            if not isinstance(manifest, dict):
                raise ValueError("Manual review required. The purge checkpoint has no reviewed version inventory.")
            allowed_data = journal_identities(manifest, "Versions", required=True)
            allowed_markers = journal_identities(manifest, "DeleteMarkers", required=True)
            page = stopped_backend()
            state_key, ledger_keys = backend_keys(name, early=early)
            if not {state_key, *ledger_keys} <= {row[0] for row in allowed_data}:
                raise ValueError("Manual review required. The purge checkpoint has incomplete reviewed versions.")
            # Retrying DeleteObject after a lost response can leave multiple
            # guard markers on the exact state key.
            unexpected_data = version_ids(page, "Versions") - allowed_data
            unexpected_markers = {marker for marker in version_ids(page, "DeleteMarkers") - allowed_markers
                                  if marker[0] != state_key}
            if unexpected_data or unexpected_markers:
                raise ValueError("Manual review required. S3 contains versions outside the reviewed purge checkpoint. "
                                 "Keep the .pending journal and contact Paperplanes support.")
            attachments.update(check_inventory(identities | attachments))
        elif not purged:
            page, recorded, fingerprint = verified_backend(fingerprint)
            attachments.update(check_inventory(recorded | attachments))
            manifest = {collection: sorted(version_ids(page, collection))
                        for collection in ("Versions", "DeleteMarkers")}
            # Save the full manifest before stopping. Resume still requires
            # intact backend evidence until the stopped controller is reviewed.
            checkpoint(recorded | cached_runtime, purge_versions=manifest)
            if not bucket_retry:
                progress("Stopping the controller.")
                stop_controller(call, controller)
            if boundary_retry or bucket_retry:
                stopped_backend()
            page, recorded, fingerprint = verified_backend(fingerprint)
            identities = recorded | cached_runtime
            attachments.update(check_inventory(identities | attachments))
        if not purged:
            # Write the exact reviewed version set before creating the S3
            # marker. A retry may see any subset after an interrupted batch.
            checkpoint(identities, purge_versions=manifest, backend_purge_started=True)
            progress("Deleting saved setup state.")
            empty_backend(call, bucket, account, name, page)
            checkpoint(identities, backend_purged=True)
    restore_protection = stack.get("EnableTerminationProtection")
    deletion_requested = False
    final_errors = (*INVENTORY_ERRORS, KeyboardInterrupt)
    try:
        if not deletion_started:
            if restore_protection:
                call("cloudformation", "update-termination-protection", "--no-enable-termination-protection", "--stack-name", stack_arn)
            assert_managed_clearance()
            attachments.update(check_inventory(identities | attachments))
            checkpoint(identities, backend_purged=True)
            assert_purged_backend()
            progress("Requesting AWS stack deletion.")
            deletion_requested = True
            call("cloudformation", "delete-stack", "--stack-name", stack_arn)
    except final_errors as error:
        if deletion_requested:
            try:
                current, = call("cloudformation", "describe-stacks", "--stack-name", stack_arn)["Stacks"]
                status = current["StackStatus"]
                if current["StackId"] != stack_arn or not isinstance(status, str) or not status:
                    raise ValueError("Unexpected stack status response.")
            except final_errors:
                detail = "Could not verify whether stack deletion started. Check the exact stack in AWS and retain the cleanup journal."
                if restore_protection:
                    detail += " If deletion has not started, restore termination protection before retrying."
                raise ValueError(detail) from None
            if status.startswith("DELETE_"):
                raise ValueError(f"CloudFormation reports {status}. Check the stack in AWS and retain the cleanup journal.") from None
            detail = "CloudFormation did not start stack deletion."
        elif isinstance(error, KeyboardInterrupt):
            detail = "Cleanup was interrupted before stack deletion."
        else:
            detail = str(error) if isinstance(error, ValueError) else "The final AWS cleanup checks could not be completed."
        if restore_protection:
            try:
                call("cloudformation", "update-termination-protection", "--enable-termination-protection", "--stack-name", stack_arn)
            except final_errors:
                raise ValueError(f"{detail} Restore termination protection in AWS before retrying.") from None
        raise ValueError(f"{detail} Resolve the reported condition and rerun with the same output path.") from None
    if status != "DELETE_COMPLETE":
        progress("Waiting for AWS to delete the stack.")
        try:
            call("cloudformation", "wait", "stack-delete-complete", "--stack-name", stack_arn)
        except subprocess.CalledProcessError as error:
            raise ValueError("CloudFormation deletion has not been verified. Check the exact stack in AWS and rerun "
                             "with the same output path. Keep the .pending journal.") from error
    resources = stack_resources(call, stack_arn)
    allowed_retained = {key: kind for key, kind in RETAINED_STACK_RESOURCES.items() if key.startswith("ControllerAudit")}
    backup_bucket = outputs.get("SandboxBackupBucket")
    if backup_bucket and keeps_sandbox_storage(outputs) and tracked.get("SandboxBackupBucket") == ["AWS::S3::Bucket", backup_bucket]:
        allowed_retained.update(SandboxBackupBucket="AWS::S3::Bucket", SandboxBackupBucketPolicy="AWS::S3::BucketPolicy")
    retained = [row for row in resources if row["ResourceStatus"] == "DELETE_SKIPPED"
                and allowed_retained.get(row["LogicalResourceId"]) == row["ResourceType"]]
    if resource_ids(resources) != tracked or any(
            row["ResourceStatus"] != "DELETE_COMPLETE" and row not in retained for row in resources):
        raise ValueError("CloudFormation did not verify deletion of every tracked stack resource.")
    assert_managed_clearance()
    identities |= attachments
    check_inventory(identities, before_stack_removal=False)
    audit = {"account_id": account, "region": region, "stack_arn": stack_arn, "installation": name,
             "abandoned_fleet": abandoned_fleet,
             "verified_at": datetime.now(timezone.utc).isoformat(), "remaining_resources": 0,
             **({"verified_runtime_identities": sorted(identities)} if abandoned_fleet else {}),
             **({"owner_confirmed_unrelated_vpcs": sorted(unrelated_vpcs)} if unrelated_vpcs else {}),
             "retained_audit_resources": [row.get("PhysicalResourceId") for row in retained
                                          if row["LogicalResourceId"].startswith("ControllerAudit")],
             **({"retained_sandbox_backup_bucket": backup_bucket} if backup_bucket else {}),
             "stack_resources": [{"type": row["ResourceType"], "id": row.get("PhysicalResourceId"),
                                  "status": row["ResourceStatus"]} for row in resources]}
    if output.exists():
        raise ValueError(f"Check the existing cleanup audit at {output}.")
    write(output, audit)
    journal.unlink()
    progress(f"Cleanup complete. Audit saved to {output}.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--stack-arn", required=True)
    parser.add_argument("--output", default=Path("aws-cleanup-audit.json"), type=Path)
    parser.add_argument("--console-origin")
    parser.add_argument("--access-key")
    parser.add_argument("--abandoned-fleet", action="store_true",
                        help="Verify recorded runtime IDs and tagged inventory after manual fleet cleanup.")
    parser.add_argument("--unrelated-vpc", action="append", default=[], metavar="VPC_ID",
                        help="Confirm that a VPC with this server's address range belongs to something else. Repeat for more.")
    arguments = parser.parse_args(argv)
    if not all(re.fullmatch(r"vpc-[a-f0-9]{8,17}", vpc) for vpc in arguments.unrelated_vpc):
        parser.error("--unrelated-vpc needs a VPC ID such as vpc-0123456789abcdef0")
    if arguments.access_key and arguments.access_key.startswith("ppr_cleanup_"):
        parser.error("read the cleanup credential through PPR_CLEANUP_TOKEN")
    if arguments.output.exists():
        parser.error(f"check the existing cleanup audit at {arguments.output}; choose an unused path for another stack")
    try:
        cleanup(arguments.profile, arguments.stack_arn, arguments.output,
                arguments.console_origin, arguments.access_key, abandoned_fleet=arguments.abandoned_fleet,
                unrelated_vpcs=frozenset(arguments.unrelated_vpc))
    except KeyboardInterrupt:
        parser.exit(130, "Cleanup stopped. Rerun the same command to resume.\n")
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

