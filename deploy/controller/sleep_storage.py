"""Sleeping sandboxes in the S3 bucket: what has to be true before servers keep them there."""
import json
import re
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

from aws_guard import GuardDenied
from guided_backup import cleanup_environment, namespace

# The cleaner has to know this layout of sleeping sandboxes. An older one could delete disk blocks that they need.
LAYOUT = 1
DENIED = ("AccessDenied", "Forbidden", "(403)")
# For a missing object, S3 answers 403 instead of 404 if the role may not list the bucket. AWS doesn't say what it does for a
# role that may list only one folder. Then only the named right tells this apart from a refused read.
HIDES_MISSING = r"not authorized to perform:? s3:ListBucket\b"


def s3(settings, env, operation, *args, run=subprocess.run):
    """Returns S3's answer, or None if the role may not do this. Any other failure is raised."""
    answer = run(["aws", "s3api", operation, "--bucket", settings["bucket"],
                  "--expected-bucket-owner", settings["aws_account"], *args],
                 env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    if answer.returncode == 0:
        return json.loads(answer.stdout or "{}")
    if operation == "get-object" and ("NoSuchKey" in answer.stderr or "InvalidRange" in answer.stderr
                                      or re.search(HIDES_MISSING, answer.stderr)):
        return {}  # The read itself was allowed, but there is nothing to read.
    if any(code in answer.stderr for code in DENIED):
        return None
    raise OSError("S3 did not answer the check of sleeping sandbox storage")


def saved_sandboxes(settings, env, *, run=subprocess.run):
    """How many sandboxes have sleeping state in the bucket. None if the role may not list it."""
    folder = namespace(settings["account"]) + "sleep/"
    answer = s3(settings, env, "list-objects-v2", "--prefix", folder, "--delimiter", "/", "--output", "json", run=run)
    if answer is None:
        return None
    # Nobody writes files next to the folders. If there are some, something is in the bucket that we don't know.
    # The S3 console makes an empty object with the name of the folder itself. That one is no sandbox.
    files = [file for file in answer.get("Contents") or () if file.get("Key") != folder]
    return len(answer.get("CommonPrefixes") or ()) + len(files)


def unused(settings, *, run=subprocess.run):
    """True only if S3 itself says that no sandbox sleeps in the bucket. Not knowing counts as used."""
    try:
        with tempfile.TemporaryDirectory() as tmp:
            return saved_sandboxes(settings, cleanup_environment(settings, Path(tmp)), run=run) == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def storage_state(setting, sandboxes, server_copies):
    """Off is never just a setting: it needs proof that nothing is in S3 and that no server can still put something there."""
    state = {} if sandboxes is None else {"sandboxes": sandboxes}
    if setting == "on":
        return {"state": "on", **state}
    reason = ("sandboxes_left" if sandboxes else "unknown" if sandboxes is None or server_copies is None
              else "server_makes_copies" if server_copies else None)
    return {"state": "emptying", "reason": reason, **state} if reason else {"state": "off", **state}


def missing_rights(settings, env, *, run=subprocess.run):
    """Asks S3 itself. It reads one byte of a real file if there is one. Deleting uses a name that no server writes."""
    folder = namespace(settings["account"]) + "sleep/"
    files = s3(settings, env, "list-objects-v2", "--prefix", folder, "--max-keys", "1", "--no-paginate", "--output", "json", run=run)
    missing = [] if files is not None else ["list"]
    key = f"{folder}rights-check-{uuid4()}"
    existing = ((files or {}).get("Contents") or [{}])[0].get("Key", key)
    with tempfile.TemporaryDirectory() as tmp:
        if s3(settings, env, "get-object", "--key", existing, "--range", "bytes=0-0", str(Path(tmp) / "object"), run=run) is None:
            missing.append("read")
    if s3(settings, env, "delete-object", "--key", key, run=run) is None:
        missing.append("delete")
    return missing


def cleaner_layout(binary, *, run=subprocess.run):
    """The newest layout that this cleaner knows, or 0 for one that knows none."""
    answer = run([str(binary), "version", "--sleep-storage"], env={"PATH": "/usr/bin:/bin"},
                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10)
    text = answer.stdout.strip()
    return int(text) if answer.returncode == 0 and text.isascii() and text.isdigit() else 0


def require_cleanup(settings, binary, *, run=subprocess.run):
    """Before a server may copy its first sleeping sandbox: the right cleaner is here and can do its work."""
    try:
        if cleaner_layout(binary, run=run) < LAYOUT:
            raise GuardDenied("sleep_storage", "The cleanup program on the manager is too old for sleeping sandboxes in S3.")
        with tempfile.TemporaryDirectory() as tmp:
            env = cleanup_environment(settings, Path(tmp))
            # An object that is deleted in a bucket with versions stays there, so cleanup does not run on one.
            versioning = s3(settings, env, "get-bucket-versioning", "--output", "json", run=run)
            missing = missing_rights(settings, env, run=run) if versioning == {} else []
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        if isinstance(error, GuardDenied):
            raise
        raise GuardDenied("sleep_storage", "The manager could not check the cleanup of sleeping sandboxes in S3. Try again.") from error
    if versioning is None:
        raise GuardDenied("sleep_storage", "The cleanup role may not read the settings of the S3 bucket.")
    if versioning:
        raise GuardDenied("sleep_storage", "Turn off versions on the S3 bucket or choose another one. Cleanup can't free its space.")
    if missing:
        raise GuardDenied("sleep_storage", "S3 did not let the cleanup role " + ", ".join(missing) + " sleeping sandboxes in the bucket.")
