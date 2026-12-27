"""Run the pinned Paperplanes backup preview and apply from the fleet manager."""
import hashlib
import json
from uuid import uuid4
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

from aws_guard import AwsGuard, GuardDenied
from fleet_gate import STATE, internet_apply_source, read
from fleet_host import Host, protected
from guided_backup import PREFIX, RETENTION_DAYS

BINARY = Path("/usr/local/lib/pilot/paperplanes-backup-cleanup")
CACHE_DIRECTORY = STATE / "private" / "backup-cleanup-cache"
RUN_SECONDS = 1800
LOCK_SECONDS = 60
PREVIEW_LIMIT = 128 * 1024 * 1024
METADATA_LIMIT = 256 * 1024
TOTALS = ("snapshots", "chunks", "self_test_objects", "bytes")
STATUSES = {
    0: {"complete"}, 1: {"storage_error", "unconfirmed"}, 2: {"invalid_preview"},
    3: {"safety_stop"}, 4: {"blocked"}, 5: {"time_limit"}, 6: {"cancelled"},
}
SAFETY_REASONS = {
    "last_live_snapshot", "more_than_half_of_snapshots", "more_than_half_of_bytes", "retention_policy_changed",
}
REASONS = {
    "complete": {None},
    "safety_stop": SAFETY_REASONS,
    "blocked": {"coordination_busy"},
    "time_limit": {"deadline_reached"},
    "cancelled": {"interrupted"},
    "invalid_preview": {"invalid_preview", "preview_too_large", "preview_digest_mismatch"},
    "storage_error": {"storage_unavailable", "concurrent_object_change"},
    "unconfirmed": {"unconfirmed_lock", "unconfirmed_delete"},
}
EMPTY = dict.fromkeys(TOTALS, 0)


def totals(data):
    if not isinstance(data, dict) or set(data) != set(TOTALS) or any(
        type(value) is not int or not 0 <= value <= (1 << 53) - 1 for value in data.values()
    ):
        raise ValueError("invalid cleanup totals")
    return data


def command(args, env, output, timeout):
    with output.open("xb") as sink:
        process = subprocess.Popen(args, env=env, stdout=sink, stderr=subprocess.DEVNULL)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                return process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            raise


def preview_metadata(path):
    # The pinned CLI serializes compact JSON in field order. Read the envelope
    # around the objects array, and let the runtime parse the exact file at apply.
    with path.open("rb") as source:
        size = source.seek(0, os.SEEK_END)
        if size > PREVIEW_LIMIT:
            return None
        source.seek(0)
        head, objects, _ = source.read(METADATA_LIMIT).partition(b',"objects":[')
        source.seek(max(0, size - METADATA_LIMIT))
        _, end, tail = source.read(METADATA_LIMIT).rpartition(b'],"totals":')
    if not objects or not end:
        raise ValueError("cleanup preview metadata is missing")
    return json.loads(head + b"}") | json.loads(b'{"totals":' + tail)


def cleanup_result(path, code):
    with path.open("rb") as source:
        data = source.read(METADATA_LIMIT + 1)
    if len(data) > METADATA_LIMIT:
        raise ValueError("cleanup result exceeds the size limit")
    result = json.loads(data)
    status, reason = result["status"], result["reason"]
    if not isinstance(status, str) or status not in STATUSES.get(code, set()):
        raise ValueError("invalid cleanup status")
    if reason is not None and not isinstance(reason, str):
        raise ValueError("invalid cleanup reason")
    if reason not in REASONS[status]:
        return {"status": "unconfirmed", "reason": "unrecognized_result"}
    return {"status": status, "reason": reason,
            **{key: totals(result[key]) for key in ("deleted", "remaining", "skipped")}}


def bucket_versioning(settings, env, timeout):
    output = subprocess.run(["aws", "s3api", "get-bucket-versioning", "--bucket", settings["bucket"],
                             "--expected-bucket-owner", settings["aws_account"], "--output", "json"],
                            env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    response = json.loads(output.stdout or b"{}")
    return bool(response)


def run_cleanup(settings, preview_audit, *, command=command, versioning=bucket_versioning, clock=time.monotonic):
    deadline = clock() + RUN_SECONDS
    event = {
        "status": "storage_error", "reason": "storage_unavailable",
        "preview": EMPTY, "deleted": EMPTY, "remaining": EMPTY, "skipped": EMPTY,
    }
    with tempfile.TemporaryDirectory(prefix="pilot-backup-cleanup-") as tmp:
        scratch = Path(tmp)
        profile = scratch / "aws-config"
        profile.write_text("[default]\nrole_arn = " + settings["role"] + "\ncredential_source = Ec2InstanceMetadata\n",
                           encoding="ascii")
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": tmp, "AWS_CONFIG_FILE": str(profile),
            "AWS_REGION": settings["region"], "AWS_DEFAULT_REGION": settings["region"], "AWS_RETRY_MODE": "standard",
            "PP_BACKUP_BUCKET": settings["bucket"], "PP_BACKUP_REGION": settings["region"],
            "PP_BACKUP_HOSTED_ACCOUNT": settings["account"], "PP_BACKUP_PREFIX": PREFIX, "PP_BACKUP_SSE": "aes256",
            "PP_BACKUP_DATA_DIR": str(CACHE_DIRECTORY),
        }
        args = [str(BINARY), "backup-gc"]
        preview_path = scratch / "preview.json"
        applying = False
        try:
            CACHE_DIRECTORY.mkdir(mode=0o700, exist_ok=True)
            metadata = CACHE_DIRECTORY.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or (os.name == "posix" and (
                    metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077)):
                raise OSError("backup cleanup cache must be a private directory")
            if versioning(settings, env, min(30, max(0, deadline - clock()))):
                return {**event, "status": "storage_error", "reason": "versioned_bucket"}
            preview_args = [*args, "--retain-days", str(RETENTION_DAYS)]
            code = command(preview_args, env, preview_path, max(0, deadline - clock()))
            if code != 0:
                failure = cleanup_result(preview_path, code)
                return {**event, "status": failure["status"], "reason": failure["reason"]}
            preview = preview_metadata(preview_path)
            if preview is None:
                return {**event, "status": "invalid_preview", "reason": "preview_too_large"}
            if (preview.get("version") != 1 or preview.get("bucket") != settings["bucket"]
                    or preview.get("prefix") != f"{PREFIX}/hosted/{settings['account']}/v1/"
                    or preview.get("policy") != {"retention_days": RETENTION_DAYS, "tiered_retention": False}):
                raise ValueError("cleanup preview differs from the approved backup settings")
            event["preview"] = totals(preview["totals"])
            safety = preview["safety_stop"]
            if safety is not None:
                if safety not in SAFETY_REASONS:
                    return {**event, "status": "unconfirmed", "reason": "unrecognized_result"}
                return {**event, "status": "safety_stop", "reason": safety}
            preview_audit(event["preview"])
            remaining = math.floor(deadline - clock())
            if remaining < 1:
                return {**event, "status": "time_limit", "reason": "deadline_reached"}
            result_path = scratch / "result.json"
            applying = True
            code = command([*args, "--apply", "--host-id", settings["manager"], "--preview", str(preview_path),
                            "--lock-seconds", str(LOCK_SECONDS), "--max-run-seconds", str(remaining)],
                           env, result_path, deadline - clock())
            return {**event, **cleanup_result(result_path, code)}
        except subprocess.TimeoutExpired:
            if applying:
                return {**event, "status": "unconfirmed", "reason": "unconfirmed_delete"}
            return {**event, "status": "time_limit", "reason": "deadline_reached"}
        except subprocess.CalledProcessError:
            return event
        except GuardDenied:
            raise
        except (KeyError, ValueError, TypeError, AttributeError):
            if applying:
                return {**event, "status": "unconfirmed", "reason": "unconfirmed_delete"}
            return {**event, "status": "invalid_preview", "reason": "invalid_preview"}
        except OSError:
            return event


def cleanup_scope(gate, base=STATE):
    progress = read(base / "progress.json")
    if progress["phase"] != "verified":
        return None
    private = base / "private"
    source = internet_apply_source(private, progress)
    operation = source or progress["operation_id"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", operation):
        return None
    directory = private / operation
    exact = read(directory / "prepared.json")
    manifest = json.loads(exact)
    approval = hashlib.sha256(exact.encode()).hexdigest()
    handoff = read(directory / "handoff.json")
    if (manifest["action"] != "apply" or read(directory / "dispatch.json") != approval
            or handoff["operation_id"] != operation or handoff["manifest_sha256"] != approval
            or handoff["pilot_host_id"] != gate["host_id"]
            or handoff["account_id"] != gate["deployment"]["account_id"]
            or handoff["region"] != gate["deployment"]["region"]
            or read(directory / "verify-progress.json").get("smoke") is not True):
        return None
    return {"operation_id": operation, "manifest_sha256": approval, "instance_id": handoff["host"]["instance_id"]}


def main():
    gate = json.loads(protected("/etc/pilot/fleet-gate.json"))
    settings = gate.get("backup_cleanup")
    if not settings:
        return
    try:
        context = cleanup_scope(gate)
    except FileNotFoundError:
        return
    if not context:
        return
    host = Host(gate, json.loads(protected("/etc/pilot/fleet-host.json")))
    lease = str(uuid4())
    claim = host.console_request("backup-cleanup-claim", context, conflict_seconds=0,
                                 deadline=time.monotonic() + 90, lease_id=lease)
    if claim.get("lease_id") != lease:
        return
    audit = AwsGuard(gate, STATE / "private", caller="backup-cleanup")

    def note(action, result):
        audit.audit(action, "allow", request_id=lease, result=result)

    try:
        note("backup_cleanup_started", {"manager": settings["manager"]})
        result = run_cleanup(settings, lambda preview: note("backup_cleanup_preview", preview))
    except (GuardDenied, TimeoutError, OSError):
        result = {"status": "storage_error", "reason": "audit_unavailable",
                  "preview": EMPTY, "deleted": EMPTY, "remaining": EMPTY, "skipped": EMPTY}
    try:
        note("backup_cleanup_finished", result)
    finally:
        host.console_request("backup-cleanup-report", context, conflict_seconds=0,
                             deadline=time.monotonic() + 120, lease_id=lease, result=result)


if __name__ == "__main__":
    main()
