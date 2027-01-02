"""Keep the exact cleanup preview and its owner decision on the manager."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
import time
from uuid import UUID, uuid4

from fleet_gate import PILOT, encoded, read, run, strict_object, write

OVERRIDABLE = {"more_than_half_of_snapshots", "more_than_half_of_bytes", "retention_policy_changed"}
APPROVABLE = OVERRIDABLE | {"fresh_preview"}
PURPOSE = "paperplanes.backup-cleanup-approval.v1"
APPROVAL_MS = 5 * 60_000
CLOCK_SKEW_MS = 5_000
BUFFER = 64 * 1024
ASSERTION_FIELDS = {"credential_id", "authenticator_data", "client_data_json", "signature"}
OBJECT_KINDS = {"snapshot": "snapshots", "chunk": "chunks", "self_test": "self_test_objects", "sleep": "sleep_objects"}


class ApprovalClockSkew(ValueError):
    pass


class ApprovalExpired(ValueError):
    pass


def private_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        raise OSError("backup cleanup state must be private")


def file_digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def preview_entries(path):
    decoder = json.JSONDecoder(object_pairs_hook=strict_object)
    with path.open(encoding="utf-8") as source:
        _, marker, data = source.read(BUFFER).partition(',"objects":[')
        if not marker:
            raise ValueError("cleanup objects are missing")
        first = True
        while True:
            if len(data) < BUFFER:
                data += source.read(BUFFER)
            if data.startswith("]"):
                if first:
                    return
                raise ValueError("trailing comma in cleanup objects")
            entry, end = decoder.raw_decode(data)
            if (end > BUFFER or not isinstance(entry, dict) or set(entry) != {"object", "reason"} or end == len(data)
                    or entry["reason"] not in {"retention_schedule", "deleted", "expired"}
                    or set(entry["object"]) != {"key", "etag", "bytes", "modified_at_ms", "kind"}):
                raise ValueError("invalid cleanup object")
            yield entry["object"]
            if data[end] == "]":
                return
            if data[end] != ",":
                raise ValueError("invalid cleanup objects")
            data = data[end + 1:]
            first = False


def uuid_text(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("invalid cleanup identity")
    return value


def summarize(path, prefix, expected):
    counts = dict.fromkeys((*OBJECT_KINDS.values(), "bytes"), 0)
    first = last = None
    asleep, asleep_bytes = set(), 0
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        db = sqlite3.connect(Path(tmp) / "sandboxes")
        try:
            db.execute("CREATE TABLE sandboxes (id BLOB PRIMARY KEY) WITHOUT ROWID")
            for obj in preview_entries(path):
                key, kind, amount = obj["key"], obj["kind"], obj["bytes"]
                if not key.startswith(prefix) or type(amount) is not int or amount < 0:
                    raise ValueError("cleanup object differs from the reviewed scope")
                counts[OBJECT_KINDS[kind]] += 1
                counts["bytes"] += amount
                if kind == "sleep":
                    source, slash, _ = key.removeprefix(prefix + "sleep/").partition("/")
                    if not slash:
                        raise ValueError("invalid sleeping sandbox reference")
                    asleep.add(uuid_text(source))
                    asleep_bytes += amount
                if kind == "snapshot":
                    suffix = key.removeprefix(prefix + "manifests/")
                    source, slash, snapshot = suffix.partition("/")
                    modified = obj["modified_at_ms"]
                    if not slash or not snapshot.endswith(".json") or type(modified) is not int or not 0 <= modified < 253402300800000:
                        raise ValueError("invalid hosted backup reference")
                    uuid_text(snapshot.removesuffix(".json"))
                    db.execute("INSERT OR IGNORE INTO sandboxes VALUES (?)", (UUID(uuid_text(source)).bytes,))
                    first = modified if first is None else min(first, modified)
                    last = modified if last is None else max(last, modified)
            affected = db.execute("SELECT count(*) FROM sandboxes").fetchone()[0]
        except sqlite3.Error as error:
            raise OSError("backup cleanup summary storage is unavailable") from error
        finally:
            db.close()
    if counts != {"sleep_objects": 0, **expected}:
        raise ValueError("cleanup preview totals did not match")
    return {"backups": counts["snapshots"], "bytes": counts["bytes"], "sandboxes": affected,
            "oldest_at_ms": first, "newest_at_ms": last,
            **({"sleeping": {"objects": counts["sleep_objects"], "bytes": asleep_bytes, "sandboxes": len(asleep)}} if asleep else {})}


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def review_lock(path):
    private_directory(path)
    with (path / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True


class Review:
    def __init__(self, directory, scope, trust):
        self.directory = directory
        self.scope = scope
        self.trust = trust
        self.state_path = directory / "state.json"
        self.preview = directory / "preview.json"

    def stored(self):
        try:
            return read(self.state_path)
        except FileNotFoundError:
            return None

    def load(self):
        state = self.stored()
        if state is None:
            return None
        if state["scope"] != self.scope:
            raise ValueError("cleanup review belongs to another installation")
        return state

    def save(self, state):
        write(self.state_path, state)
        return state

    def retire(self, state):
        retired = {key: value for key, value in state.items() if key != "proof"}
        write(self.directory / "retired.json", {**retired, "phase": "retired", "outcome": "deployment_retired"})
        self.forget()

    def capture(self, path, prefix, totals, reason, *, check_only=False, stored=None):
        previous = self.load()
        if not (reason in APPROVABLE or reason == "last_live_snapshot" and check_only) or (
                previous and previous["phase"] != "discarded"):
            raise ValueError("cleanup review is already pending or cannot be approved")
        summary = summarize(path, prefix, totals)
        if stored is not None:
            summary["stored"] = stored
            summary["thresholds"] = [
                threshold for threshold, key in (
                    ("more_than_half_of_snapshots", "snapshots"), ("more_than_half_of_bytes", "bytes"),
                )
                if reason == threshold or totals[key] > stored[key] // 2
            ]
            if reason in {"last_live_snapshot", "retention_policy_changed"}:
                summary["thresholds"].append(reason)
        with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as stage:
            try:
                with path.open("rb") as source:
                    shutil.copyfileobj(source, stage, BUFFER)
                stage.flush()
                os.fchmod(stage.fileno(), 0o400)
                os.fsync(stage.fileno())
                digest = file_digest(Path(stage.name))
                os.replace(stage.name, self.preview)
                sync_directory(self.directory)
                state = {"scope": self.scope, "id": str(uuid4()), "digest": digest,
                         "phase": "awaiting_review", "reason": reason, "summary": summary}
                if check_only:
                    state["check_only"] = True
                return self.save(state)
            finally:
                Path(stage.name).unlink(missing_ok=True)

    def decision(self, state, proof, *, verify=run, now=time.time):
        if not isinstance(proof, dict) or set(proof) != {"manifest", "assertion"}:
            raise ValueError("invalid cleanup approval")
        manifest = proof["manifest"]
        assertion = proof["assertion"]
        if (not isinstance(manifest, str) or len(manifest.encode()) > 4096 or not isinstance(assertion, dict)
                or set(assertion) != ASSERTION_FIELDS or not all(isinstance(value, str) for value in assertion.values())):
            raise ValueError("invalid cleanup approval")
        document = json.loads(manifest, object_pairs_hook=strict_object)
        action = document["action"]
        decision_id = uuid_text(document["decision_id"])
        issued, expires = document["issued_at_ms"], document["expires_at_ms"]
        expected = {**self.scope, "format": PURPOSE, "action": action, "decision_id": decision_id,
                    "review_id": state["id"], "preview_sha256": state["digest"], "reason": state["reason"],
                    "issued_at_ms": issued, "expires_at_ms": expires}
        allowed_reason = state["reason"] in APPROVABLE or state["reason"] == "last_live_snapshot" and state.get("check_only")
        if (document != expected or not allowed_reason or action not in ("approve", "discard") or
                action == "approve" and (state["reason"] not in APPROVABLE or
                                         state.get("check_only") or state["phase"] == "failed") or
                decision_id == state.get("expired_decision_id") or decision_id in state.get("expired_decision_ids", ()) or
                type(issued) is not int or type(expires) is not int or
                not 0 < expires - issued <= APPROVAL_MS):
            raise ValueError("cleanup approval did not match the stored review")
        verify(PILOT, "verify-fleet-approval", "--trust", self.trust, data=encoded(proof), timeout=5)
        if issued > now() * 1000 + CLOCK_SKEW_MS:
            raise ApprovalClockSkew(decision_id)
        if expires <= now() * 1000:
            raise ApprovalExpired(decision_id)
        return document

    def verify_preview(self, state):
        if file_digest(self.preview) != state["digest"]:
            raise ValueError("cleanup preview changed")

    def forget(self):
        self.state_path.unlink()
        sync_directory(self.directory)
        self.preview.unlink(missing_ok=True)


def review_report(state):
    fields = ("id", "digest", "reason", "summary", "phase", "decision_id", "outcome", "freed_bytes", "check_only")
    return {key: state[key] for key in fields if key in state}
