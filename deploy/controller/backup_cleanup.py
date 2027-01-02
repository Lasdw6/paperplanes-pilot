"""Run the pinned Paperplanes backup preview and apply from the fleet manager."""
import hashlib
import json
from uuid import uuid4
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

from aws_guard import AwsGuard, GuardDenied
from backup_cleanup_review import ApprovalClockSkew, ApprovalExpired, Review, private_directory, review_lock, review_report
from early_stack import active
from fleet_gate import STATE, internet_apply_source, read, write
from fleet_host import Host, protected
from guided_backup import PREFIX, RETENTION_DAYS, cleanup_environment, namespace
from sleep_storage import missing_rights, saved_sandboxes, storage_state

BINARY = Path("/usr/local/lib/pilot/paperplanes-backup-cleanup")
SCRATCH_PREFIX = "pilot-backup-cleanup-"
CACHE_DIRECTORY = STATE / "private" / "backup-cleanup-cache"
BACKLOG_PATH = STATE / "private" / "backup-cleanup-backlog.json"
STOP_PATH = STATE / "private" / "backup-cleanup-stop.json"
BACKLOG_ALERT_DAYS = 3
REVIEW_DIRECTORY = STATE / "private" / "backup-cleanup-review"
RUN_SECONDS = 1800
LOCK_SECONDS = 60
RUNTIME_HEADROOM_SECONDS = 85
TERMINATION_GRACE_SECONDS = 25
PREVIEW_LIMIT = 128 * 1024 * 1024
METADATA_LIMIT = 256 * 1024
TOTALS = ("snapshots", "chunks", "self_test_objects", "bytes")
# The cleaner leaves this out while it has nothing to say about sleeping sandboxes.
SLEEP_TOTAL = "sleep_objects"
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
    "blocked": {"coordination_busy", "too_many_unfinished_cleanups"},
    "time_limit": {"deadline_reached", "inventory_scan_timeout"},
    "cancelled": {"interrupted"},
    "invalid_preview": {"invalid_preview", "preview_too_large", "preview_digest_mismatch"},
    "storage_error": {"storage_unavailable", "concurrent_object_change"},
    "unconfirmed": {"unconfirmed_lock", "unconfirmed_delete"},
}
EMPTY = dict.fromkeys(TOTALS, 0)


def totals(data):
    if not isinstance(data, dict) or set(data) - {SLEEP_TOTAL} != set(TOTALS) or any(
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


def capture_preview(capture, path, prefix, counts, reason, stored, *, check_only=False):
    if capture is None:
        return {}
    try:
        capture(path, prefix, counts, reason, check_only=check_only or reason == "last_live_snapshot", stored=stored)
    except (OSError, sqlite3.Error, KeyError, TypeError, ValueError):
        print("The paused cleanup preview could not be saved.", file=sys.stderr)
        return {"review_capture_failed": True}
    return {}


def cleanup_round(settings, env, scratch, preview_audit, command, versioning, deadline, clock,
                  *, capture, approved, before_launch, preview_only):
    event = {
        "status": "storage_error", "reason": "storage_unavailable",
        "preview": EMPTY, "deleted": EMPTY, "remaining": EMPTY, "skipped": EMPTY, "more_remaining": False,
    }
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        paths = Path(directory)
        args = [str(BINARY), "backup-gc"]
        preview_path = approved.preview if approved else paths / "preview.json"
        applying = False
        try:
            if deadline - clock() < 1:
                return {**event, "status": "time_limit", "reason": "deadline_reached"}
            if versioning(settings, env, min(30, max(0, deadline - clock()))):
                return {**event, "status": "storage_error", "reason": "versioned_bucket"}
            if deadline - clock() < 1:
                return {**event, "status": "time_limit", "reason": "deadline_reached"}
            if not approved:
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
            prefix = namespace(settings["account"])
            if (preview.get("version") != 1 or preview.get("bucket") != settings["bucket"]
                    or preview.get("prefix") != prefix
                    or preview.get("policy") != {"retention_days": RETENTION_DAYS, "tiered_retention": True}):
                raise ValueError("cleanup preview differs from the approved backup settings")
            event["preview"] = totals(preview["totals"])
            event["more_remaining"] = more_remaining(preview)
            stored = totals(preview["stored"]) if "stored" in preview else None
            safety = preview["safety_stop"]
            if safety is not None and not approved:
                if safety not in SAFETY_REASONS:
                    return {**event, "status": "unconfirmed", "reason": "unrecognized_result"}
                captured = capture_preview(capture, preview_path, prefix, event["preview"], safety, stored)
                return {**event, "status": "safety_stop", "reason": safety, **captured}
            preview_audit(event["preview"])
            if preview_only:
                captured = capture_preview(capture, preview_path, prefix, event["preview"], "fresh_preview", stored)
                if captured:
                    return {**event, "status": "storage_error", "reason": "review_storage_unavailable", **captured}
                return {**event, "status": "preview_ready", "reason": None}
            override = ["--override-preview-digest", before_launch()] if approved else []
            remaining = math.floor(deadline - clock()) - RUNTIME_HEADROOM_SECONDS
            if remaining < 1:
                return {**event, "status": "time_limit", "reason": "deadline_reached"}
            result_path = paths / "result.json"
            applying = True
            code = command([*args, "--apply", "--host-id", settings["manager"], "--preview", str(preview_path),
                            *override, "--lock-seconds", str(LOCK_SECONDS), "--max-run-seconds", str(remaining)],
                           env, result_path, deadline - clock() - TERMINATION_GRACE_SECONDS)
            result = {**event, "deleted": None, **cleanup_result(result_path, code)}
            if not approved and result["status"] == "safety_stop":
                result.update(capture_preview(capture, preview_path, prefix, event["preview"], result["reason"], stored,
                                              check_only=result["deleted"] != EMPTY))
            return result
        except ApprovalExpired:
            raise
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
                capture=None, approved=None, before_launch=None, preview_only=False):
    deadline = clock() + RUN_SECONDS
    deleted = EMPTY.copy()
    last_completed = None

    def capture_round(path, prefix, counts, reason, *, check_only, stored):
        capture(path, prefix, counts, reason, check_only=check_only or any(deleted.values()), stored=stored)

    with tempfile.TemporaryDirectory(prefix=SCRATCH_PREFIX) as tmp:
        scratch = Path(tmp)
        env = cleanup_environment(settings, scratch) | {
            "PP_BACKUP_BUCKET": settings["bucket"], "PP_BACKUP_REGION": settings["region"],
            "PP_BACKUP_HOSTED_ACCOUNT": settings["account"], "PP_BACKUP_PREFIX": PREFIX, "PP_BACKUP_SSE": "aes256",
            "PP_BACKUP_RETENTION_DAYS": str(RETENTION_DAYS), "PP_BACKUP_TIERED_RETENTION": "1",
            "PP_BACKUP_DATA_DIR": str(CACHE_DIRECTORY),
        }
        try:
            private_directory(CACHE_DIRECTORY)
        except OSError:
            return {"status": "storage_error", "reason": "storage_unavailable", "preview": EMPTY, "deleted": EMPTY,
                    "remaining": EMPTY, "skipped": EMPTY, "more_remaining": False}
        while True:
            try:
                result = cleanup_round(settings, env, scratch, preview_audit, command, versioning, deadline, clock,
                                       capture=capture_round if capture else None, approved=approved,
                                       before_launch=before_launch, preview_only=preview_only)
            except GuardDenied:
                if last_completed is None:
                    raise
                return {**last_completed, "status": "storage_error", "reason": "audit_unavailable", "deleted": deleted}
            if approved or preview_only:
                return result
            progress = result["deleted"]
            if progress is None:
                return {**result, "more_remaining": last_completed is not None or result["more_remaining"]}
            for key, count in progress.items():
                deleted[key] = deleted.get(key, 0) + count
            if result["status"] != "complete":
                return {**result, "deleted": deleted, "more_remaining": last_completed is not None or result["more_remaining"]}
            if not result["more_remaining"] or not any(progress.values()) or deadline - clock() < 1:
                return {**result, "deleted": deleted}
            last_completed = result


def server_makes_copies(operation, private=STATE / "private"):
    """Whether the server was made with the switch for copies to S3. None if that is not known."""
    try:
        storage = read(private / operation / "deployment.tfvars.json").get("guided_backup")
        return storage is not None and storage.get("sleep") == "on"
    except (OSError, ValueError, AttributeError):
        return None


def sleep_report(settings, result, server_copies, *, sandboxes=saved_sandboxes, missing=missing_rights):
    """Whether sleeping sandboxes are in S3, and whether a failed run only lacked rights on them."""
    if "sleep" not in settings:
        return {}
    count, report = None, {}
    try:
        with tempfile.TemporaryDirectory(prefix=SCRATCH_PREFIX) as tmp:
            env = cleanup_environment(settings, Path(tmp))
            count = sandboxes(settings, env)
            if result["status"] == "storage_error" and result["reason"] == "storage_unavailable":
                if rights := missing(settings, env):
                    report.update(reason="sleep_rights_missing", missing_rights=rights)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return {"sleep": storage_state(settings["sleep"], count, server_copies), **report}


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


class ApprovalDeferred(Exception):
    pass


def runtime_state(name):
    directory = os.environ.get("RUNTIME_DIRECTORY")
    return Path(directory) / name if directory else None


def read_optional(path):
    if path is not None:
        try:
            return read(path)
        except FileNotFoundError:
            pass
    return None


def saved_stop():
    return read_optional(STOP_PATH) or read_optional(runtime_state("stop.json"))


def save_stop(stopped):
    try:
        write(STOP_PATH, stopped)
    except OSError:
        fallback = runtime_state("stop.json")
        if fallback is None:
            raise
        write(fallback, stopped)


def preview_retry(scope, review_id, state):
    saved = read_optional(runtime_state("preview-retry.json"))
    if saved and saved["scope"] == scope and saved["review_id"] == review_id:
        return saved
    return state


def delay_preview_retry(scope, review_id, previous, now):
    retries = min(previous.get("preview_retries", 0) + 1, 5)
    delay = min(60 * 2 ** (retries - 1), 15 * 60)
    retry = {"preview_retries": retries, "preview_retry_at_ms": int((now() + delay) * 1000)}
    if path := runtime_state("preview-retry.json"):
        write(path, {"scope": scope, "review_id": review_id, **retry})
    return retry


def clear_preview_retry():
    if path := runtime_state("preview-retry.json"):
        path.unlink(missing_ok=True)


def publish_review(request, state):
    return request("backup-cleanup-review", review=review_report(state))


def settle_expired_start(review, state, response):
    if (state["phase"] == "awaiting_review" and state.get("outcome") == "approval_expired"
            and state.get("decision_id") and response.get("expired_start") == state["decision_id"]):
        return review.save({**state, "phase": "failed"})
    return state


def expire_review(review, state, decision_id, request):
    expired = set(state.get("expired_decision_ids", ()))
    if previous := state.get("expired_decision_id"):
        expired.add(previous)
    expired.add(decision_id)
    updated = {**state, "phase": "awaiting_review", "expired_decision_id": decision_id,
               "expired_decision_ids": sorted(expired), "decision_id": decision_id, "outcome": "approval_expired"}
    updated.pop("proof", None)
    saved = review.save(updated)
    settle_expired_start(review, saved, publish_review(request, saved))


def finish_review(review, state):
    if state["phase"] != "completed":
        return
    stopped = saved_stop()
    if stopped:
        if (stopped["bucket"], stopped["account"]) != (review.scope["bucket"], review.scope["account_id"]):
            raise ValueError("paused cleanup belongs to another backup bucket")
        STOP_PATH.unlink(missing_ok=True)
        if fallback := runtime_state("stop.json"):
            fallback.unlink(missing_ok=True)
    review.forget()


def process_review(review, state, request, note, settings, *, cleanup=run_cleanup, now=time.time):
    if state["phase"] == "applying":
        state = review.save({**state, "phase": "failed", "outcome": "unconfirmed_delete"})
    response = publish_review(request, state)
    state = settle_expired_start(review, state, response)
    if state["phase"] in {"approved", "failed"} and response.get("approval_expired") == state["decision_id"]:
        expire_review(review, state, state["decision_id"], request)
        return
    if state["phase"] == "approved" and response.get("start_unconfirmed") == state["decision_id"]:
        failed = review.save({**state, "phase": "failed", "outcome": "unconfirmed_delete"})
        publish_review(request, failed)
        return
    if state["phase"] == "completed":
        if response.get("recorded"):
            finish_review(review, state)
        return
    if state["phase"] in {"awaiting_review", "failed"}:
        proof = response.get("decision")
        if not proof:
            return
        try:
            decision = review.decision(state, proof, now=now)
        except ApprovalClockSkew as error:
            publish_review(request, {**state, "phase": "awaiting_review", "decision_id": str(error),
                                     "outcome": "approval_clock_skew"})
            return
        except ApprovalExpired as error:
            if state["phase"] == "awaiting_review":
                expire_review(review, state, str(error), request)
            return
        except (KeyError, TypeError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return
        if decision["action"] == "discard":
            state = review.save({**state, "phase": "discarded", "decision_id": decision["decision_id"], "outcome": "discarded"})
        else:
            state = review.save({**state, "phase": "approved", "decision_id": decision["decision_id"],
                                 "outcome": "approved", "proof": proof})
    if state["phase"] == "discarded":
        previous = preview_retry(review.scope, state["id"], state)
        if previous.get("preview_retry_at_ms", 0) > now() * 1000:
            return
        if not publish_review(request, state).get("recorded"):
            return
        retry = delay_preview_retry(review.scope, state["id"], previous, now)
        try:
            result = cleanup(settings, lambda preview: note("backup_cleanup_preview", preview),
                             preview_only=True, capture=review.capture)
        except GuardDenied:
            result = {"reason": "audit_unavailable"}
        except OSError:
            result = {"reason": "review_storage_unavailable"}
        current = review.load()
        if current["id"] != state["id"]:
            clear_preview_retry()
            publish_review(request, current)
        else:
            failed = {**state, **retry, "outcome": "review_storage_unavailable" if result.get("review_capture_failed")
                      else result["reason"] or "review_storage_unavailable"}
            try:
                review.save(failed)
            except OSError:
                failed["outcome"] = "review_storage_unavailable"
            publish_review(request, failed)
        return
    if state["phase"] != "approved":
        return

    acknowledged = False
    try:
        decision = review.decision(state, state["proof"], now=now)
        if decision["action"] != "approve" or decision["decision_id"] != state["decision_id"]:
            raise ValueError("saved decision did not approve cleanup")

        def before_launch():
            nonlocal acknowledged
            review.verify_preview(state)
            note("backup_cleanup_approved", {"decision_id": decision["decision_id"], "digest": state["digest"]})
            if decision["expires_at_ms"] <= now() * 1000:
                raise ApprovalExpired(decision["decision_id"])
            applying = review.save({**state, "phase": "applying", "outcome": "applying"})
            response = publish_review(request, applying)
            if response.get("start_deferred"):
                if decision["expires_at_ms"] <= now() * 1000:
                    raise ApprovalExpired(decision["decision_id"])
                raise ApprovalDeferred()
            if response.get("applying_decision_id") != decision["decision_id"]:
                raise ValueError("the Console did not record the approved cleanup start")
            acknowledged = True
            if decision["expires_at_ms"] <= now() * 1000:
                raise ApprovalExpired(decision["decision_id"])
            return state["digest"]

        result = cleanup(settings, lambda preview: note("backup_cleanup_preview", preview),
                         approved=review, before_launch=before_launch)
    except ApprovalDeferred:
        review.save(state)
        return
    except ApprovalClockSkew as error:
        publish_review(request, {**state, "phase": "awaiting_review", "decision_id": str(error),
                                 "outcome": "approval_clock_skew"})
        return
    except ApprovalExpired as error:
        if not acknowledged:
            expire_review(review, state, str(error), request)
            return
        result = {"status": "time_limit", "reason": "approval_expired"}
    except GuardDenied:
        result = {"status": "storage_error", "reason": "audit_unavailable"}
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        result = {"status": "unconfirmed", "reason": "unconfirmed_delete"}
    phase = "completed" if result["status"] == "complete" else "failed"
    complete = {**state, "phase": phase, "outcome": result["reason"] or "complete"}
    if phase == "completed":
        complete["freed_bytes"] = result["deleted"]["bytes"]
    review.save(complete)
    if publish_review(request, complete).get("recorded") and phase == "completed":
        finish_review(review, complete)


def remove_stale_scratch(root, *, stages=False):
    # Both cleanup units hold the review lock while creating these temporary paths.
    prefix = "tmp" if stages else SCRATCH_PREFIX
    try:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if not (entry.name.startswith(prefix)
                        and re.fullmatch(r"[a-z0-9_]{8}", entry.name[len(prefix):])):
                    continue
                if stages and entry.is_file(follow_symlinks=False):
                    try:
                        os.unlink(entry.name, dir_fd=directory)
                    except OSError:
                        pass
                elif not stages and entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(entry.name, dir_fd=directory, ignore_errors=True)
    finally:
        os.close(directory)


def main(*, review_only=False):
    gate = active(json.loads(protected("/etc/pilot/fleet-gate.json")), STATE / "private")
    settings = gate.get("backup_cleanup")
    if not settings:
        return
    try:
        context = cleanup_scope(gate)
    except FileNotFoundError:
        return
    if not context:
        return
    fallback = runtime_state("stop.json")
    if review_only and not ((REVIEW_DIRECTORY / "state.json").is_file() or STOP_PATH.is_file()
                            or fallback is not None and fallback.is_file()):
        return
    scope = {"account_id": gate["account_id"], "installation_id": settings["manager"], "host_id": gate["host_id"],
             "bucket": settings["bucket"], **context}
    with review_lock(REVIEW_DIRECTORY) as locked:
        if not locked:
            return
        remove_stale_scratch(REVIEW_DIRECTORY.parent)
        remove_stale_scratch(REVIEW_DIRECTORY, stages=True)
        review = Review(REVIEW_DIRECTORY, scope, gate["passkeys"])
        stopped = saved_stop()
        if stopped and (stopped["account"], stopped["bucket"]) != (scope["account_id"], scope["bucket"]):
            raise ValueError("paused cleanup belongs to another backup bucket")
        state = review.stored()
        if state and (state["scope"] != scope or state["phase"] == "refreshed"):
            if any(state["scope"][key] != scope[key] for key in ("account_id", "bucket")):
                raise ValueError("cleanup review belongs to another backup bucket")
            if not stopped:
                stopped = {"bucket": settings["bucket"], "account": settings["account"], "reason": state["reason"]}
                save_stop(stopped)
            review.retire(state)
            state = None
        if review_only and not state and not stopped:
            return
        host = Host(gate, json.loads(protected("/etc/pilot/fleet-host.json")))
        lease = str(uuid4())
        audit = AwsGuard(gate, STATE / "private", caller="backup-cleanup")

        def note(action, result):
            audit.audit(action, "allow", request_id=lease, result=result)

        def request(action, **fields):
            seconds = {"backup-cleanup-claim": 90, "backup-cleanup-report": 120}.get(action, 45)
            return host.console_request(action, context, conflict_seconds=0, deadline=time.monotonic() + seconds, **fields)

        if review_only and state:
            process_review(review, state, request, note, settings)
            return
        if state:
            publish_review(request, state)
            note("backup_cleanup_review_pending", {"review_id": state["id"], "reason": state["reason"], "phase": state["phase"]})
            return
        previous = preview_retry(scope, None, {})
        if stopped and previous.get("preview_retry_at_ms", 0) > time.time() * 1000:
            return
        claim = request("backup-cleanup-claim", lease_id=lease, preview_only_supported=True,
                        review_recovery_supported=True, recover_review=bool(stopped))
        if claim.get("lease_id") != lease:
            return
        preview_only = claim.get("preview_only") is not False
        if stopped and not preview_only:
            return
        try:
            if preview_only:
                delay_preview_retry(scope, None, previous, time.time)
                if not stopped:
                    save_stop({"bucket": settings["bucket"], "account": settings["account"], "reason": "fresh_preview"})
            note("backup_cleanup_started", {"manager": settings["manager"]})
            result = run_cleanup(settings, lambda preview: note("backup_cleanup_preview", preview), capture=review.capture,
                                 preview_only=preview_only)
        except (GuardDenied, OSError) as error:
            reason = "audit_unavailable" if isinstance(error, GuardDenied) or not preview_only else "review_storage_unavailable"
            result = {"status": "storage_error", "reason": reason,
                      "preview": EMPTY, "deleted": EMPTY, "remaining": EMPTY, "skipped": EMPTY}
            if reason == "review_storage_unavailable":
                result["review_capture_failed"] = True
        try:
            if result["status"] == "safety_stop":
                save_stop({"bucket": settings["bucket"], "account": settings["account"], "reason": result["reason"]})
            if state := review.load():
                clear_preview_retry()
                publish_review(request, state)
            try:
                days = record_backlog(BACKLOG_PATH, settings, result)
            except (OSError, TypeError, ValueError, KeyError, AttributeError):
                days = 0
            if days:
                result["backlog_days"] = days
                if days >= BACKLOG_ALERT_DAYS:
                    note("backup_cleanup_backlog", {"days": days})
            result.update(sleep_report(settings, result, server_makes_copies(context["operation_id"])))
            note("backup_cleanup_finished", result)
        finally:
            request("backup-cleanup-report", lease_id=lease, result=result)


if __name__ == "__main__":
    main(review_only=sys.argv[1:] == ["--review"])
