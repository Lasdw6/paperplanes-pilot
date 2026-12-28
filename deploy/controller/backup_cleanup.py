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
from fleet_gate import STATE, internet_apply_source, read, write
from fleet_host import Host, protected
from guided_backup import PREFIX, RETENTION_DAYS

BINARY = Path("/usr/local/lib/pilot/paperplanes-backup-cleanup")
CACHE_DIRECTORY = STATE / "private" / "backup-cleanup-cache"
BACKLOG_PATH = STATE / "private" / "backup-cleanup-backlog.json"
STOP_PATH = STATE / "private" / "backup-cleanup-stop.json"
BACKLOG_ALERT_DAYS = 3
RUN_SECONDS = 1800
LOCK_SECONDS = 60
RUNTIME_HEADROOM_SECONDS = 85
TERMINATION_GRACE_SECONDS = 25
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
    "time_limit": {"deadline_reached", "inventory_scan_timeout"},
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


def more_remaining(document):
    more = document.get("more_remaining", False)
    if type(more) is not bool:
        raise ValueError("invalid cleanup backlog flag")
    return more


def command(args, env, output, timeout):
    with output.open("xb") as sink:
        process = subprocess.Popen(args, env=env, stdout=sink, stderr=subprocess.DEVNULL)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                return process.wait(timeout=TERMINATION_GRACE_SECONDS)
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
    return {"status": status, "reason": reason, "more_remaining": more_remaining(result),
            **{key: totals(result[key]) for key in ("deleted", "remaining", "skipped")}}


def bucket_versioning(settings, env, timeout):
    output = subprocess.run(["aws", "s3api", "get-bucket-versioning", "--bucket", settings["bucket"],
                             "--expected-bucket-owner", settings["aws_account"], "--output", "json"],
                            env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    response = json.loads(output.stdout or b"{}")
    return bool(response)


def cleanup_round(settings, env, scratch, preview_audit, command, versioning, deadline, clock, *, preview_only=False):
    event = {
        "status": "storage_error", "reason": "storage_unavailable",
        "preview": EMPTY, "deleted": EMPTY, "remaining": EMPTY, "skipped": EMPTY, "more_remaining": False,
    }
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        paths = Path(directory)
        args = [str(BINARY), "backup-gc"]
        preview_path = paths / "preview.json"
        applying = False
        try:
            if deadline - clock() < 1:
                return {**event, "status": "time_limit", "reason": "deadline_reached"}
            if versioning(settings, env, min(30, max(0, deadline - clock()))):
                return {**event, "status": "storage_error", "reason": "versioned_bucket"}
            if deadline - clock() < 1:
                return {**event, "status": "time_limit", "reason": "deadline_reached"}
            preview_args = [*args, "--retain-days", str(RETENTION_DAYS), "--tiered-retention"]
            code = command(preview_args, env, preview_path, max(0, deadline - clock() - TERMINATION_GRACE_SECONDS))
            if code < 0:
                return {**event, "status": "cancelled", "reason": "interrupted"}
            if code != 0:
                failure = cleanup_result(preview_path, code)
                return {**event, "status": failure["status"], "reason": failure["reason"],
                        "more_remaining": failure.get("more_remaining", False)}
            preview = preview_metadata(preview_path)
            if preview is None:
                return {**event, "status": "invalid_preview", "reason": "preview_too_large"}
            if (preview.get("version") != 1 or preview.get("bucket") != settings["bucket"]
                    or preview.get("prefix") != f"{PREFIX}/hosted/{settings['account']}/v1/"
                    or preview.get("policy") != {"retention_days": RETENTION_DAYS, "tiered_retention": True}):
                raise ValueError("cleanup preview differs from the approved backup settings")
            event["preview"] = totals(preview["totals"])
            event["more_remaining"] = more_remaining(preview)
            safety = preview["safety_stop"]
            if safety is not None:
                if safety not in SAFETY_REASONS:
                    return {**event, "status": "unconfirmed", "reason": "unrecognized_result"}
                return {**event, "status": "safety_stop", "reason": safety}
            preview_audit(event["preview"])
            if preview_only:
                return {**event, "status": "preview_ready", "reason": None}
            remaining = math.floor(deadline - clock()) - RUNTIME_HEADROOM_SECONDS
            if remaining < 1:
                return {**event, "status": "time_limit", "reason": "deadline_reached"}
            result_path = paths / "result.json"
            applying = True
            code = command([*args, "--apply", "--host-id", settings["manager"], "--preview", str(preview_path),
                            "--lock-seconds", str(LOCK_SECONDS), "--max-run-seconds", str(remaining)],
                           env, result_path, deadline - clock() - TERMINATION_GRACE_SECONDS)
            result = cleanup_result(result_path, code)
            return {**event, "deleted": None, **result}
        except subprocess.TimeoutExpired:
            if applying:
                return {**event, "status": "unconfirmed", "reason": "unconfirmed_delete", "deleted": None}
            return {**event, "status": "time_limit", "reason": "deadline_reached"}
        except (OSError, subprocess.CalledProcessError):
            if applying:
                return {**event, "status": "unconfirmed", "reason": "unconfirmed_delete", "deleted": None}
            return event
        except GuardDenied:
            raise
        except (KeyError, ValueError, TypeError, AttributeError):
            if applying:
                return {**event, "status": "unconfirmed", "reason": "unconfirmed_delete", "deleted": None}
            return {**event, "status": "invalid_preview", "reason": "invalid_preview"}


def run_cleanup(settings, preview_audit, *, command=command, versioning=bucket_versioning, clock=time.monotonic,
                preview_only=False):
    deadline = clock() + RUN_SECONDS
    deleted = EMPTY.copy()
    last_completed = None
    with tempfile.TemporaryDirectory(prefix="pilot-backup-cleanup-") as tmp:
        scratch = Path(tmp)
        profile = scratch / "aws-config"
        profile.write_text("[default]\nrole_arn = " + settings["role"] + "\ncredential_source = Ec2InstanceMetadata\n",
                           encoding="ascii")
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp, "AWS_CONFIG_FILE": str(profile),
            "AWS_REGION": settings["region"], "AWS_DEFAULT_REGION": settings["region"], "AWS_RETRY_MODE": "standard",
            "PP_BACKUP_BUCKET": settings["bucket"], "PP_BACKUP_REGION": settings["region"],
            "PP_BACKUP_HOSTED_ACCOUNT": settings["account"], "PP_BACKUP_PREFIX": PREFIX, "PP_BACKUP_SSE": "aes256",
            "PP_BACKUP_RETENTION_DAYS": str(RETENTION_DAYS), "PP_BACKUP_TIERED_RETENTION": "1",
            "PP_BACKUP_DATA_DIR": str(CACHE_DIRECTORY),
        }
        try:
            CACHE_DIRECTORY.mkdir(mode=0o700, exist_ok=True)
            metadata = CACHE_DIRECTORY.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or (os.name == "posix" and (
                    metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077)):
                raise OSError("backup cleanup cache must be a private directory")
        except OSError:
            return {"status": "storage_error", "reason": "storage_unavailable", "preview": EMPTY, "deleted": EMPTY,
                    "remaining": EMPTY, "skipped": EMPTY, "more_remaining": False}
        while True:
            try:
                result = cleanup_round(settings, env, scratch, preview_audit, command, versioning, deadline, clock,
                                       preview_only=preview_only)
            except GuardDenied:
                if last_completed is None:
                    raise
                return {**last_completed, "status": "storage_error", "reason": "audit_unavailable", "deleted": deleted}
            progress = result["deleted"]
            if progress is None:
                return {**result, "more_remaining": last_completed is not None or result["more_remaining"]}
            for key in TOTALS:
                deleted[key] += progress[key]
            if result["status"] != "complete":
                return {**result, "deleted": deleted, "more_remaining": last_completed is not None or result["more_remaining"]}
            if not result["more_remaining"] or not any(progress.values()) or deadline - clock() < 1:
                return {**result, "deleted": deleted}
            last_completed = result


def record_backlog(path, settings, result, *, wall_clock=time.time):
    if not result.get("more_remaining") and result["status"] != "complete":
        return 0
    scope = [settings["account"], settings["bucket"], settings["region"]]
    today = int(wall_clock() // 86_400)
    try:
        saved = read(path)
    except FileNotFoundError:
        saved = {}
    if not result.get("more_remaining"):
        if saved:
            write(path, {})
        return 0
    days = 1
    if saved.get("scope") == scope and saved.get("day") in (today, today - 1):
        days = saved["days"] + (saved["day"] != today)
    write(path, {"scope": scope, "day": today, "days": days})
    return days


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
        STOP_PATH.lstat()
    except FileNotFoundError:
        pass
    else:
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
                                 deadline=time.monotonic() + 90, lease_id=lease, preview_only_supported=True)
    if claim.get("lease_id") != lease:
        return
    audit = AwsGuard(gate, STATE / "private", caller="backup-cleanup")

    def note(action, result):
        audit.audit(action, "allow", request_id=lease, result=result)

    try:
        note("backup_cleanup_started", {"manager": settings["manager"]})
        result = run_cleanup(settings, lambda preview: note("backup_cleanup_preview", preview),
                             preview_only=claim.get("preview_only") is not False)
    except (GuardDenied, TimeoutError, OSError):
        result = {"status": "storage_error", "reason": "audit_unavailable",
                  "preview": EMPTY, "deleted": EMPTY, "remaining": EMPTY, "skipped": EMPTY}
    try:
        if result["status"] == "safety_stop":
            write(STOP_PATH, {"bucket": settings["bucket"], "account": settings["account"], "reason": result["reason"]})
        try:
            days = record_backlog(BACKLOG_PATH, settings, result)
        except (OSError, TypeError, ValueError, KeyError, AttributeError):
            days = 0
        if days:
            result["backlog_days"] = days
            if days >= BACKLOG_ALERT_DAYS:
                note("backup_cleanup_backlog", {"days": days})
        note("backup_cleanup_finished", result)
    finally:
        host.console_request("backup-cleanup-report", context, conflict_seconds=0,
                             deadline=time.monotonic() + 120, lease_id=lease, result=result)


if __name__ == "__main__":
    main()
