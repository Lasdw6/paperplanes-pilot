"""Customer-side gate for the pinned Paperplanes Terraform contract."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import configparser
from contextlib import nullcontext
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid

from cleanup_inventory import (
    INVENTORY_ERRORS, STACK_READY, RemainingResources, assert_inventory_empty, backend_versions, in_aws, inspect_backend,
    only_failed_stack_resource, resource_ids, stack_resources,
)

STATE = Path("/var/lib/paperplanes-fleet-ops")
CONFIG = Path("/etc/pilot/fleet-gate.json")
EXTRA_CONFIG = Path("/etc/pilot/automatic-capacity.json")
EXTRA_JOURNAL, EXTRA_SLOT = "automatic-capacity.sqlite3", "extra-server.json"
PILOT = "/usr/local/bin/pilot"
LIMIT = 256 * 1024
FORMAT = "paperplanes.fleet.execution.v1"
NETWORK_MODE = "new-vpc"
SANDBOX_INTERNET_MAX_SLOTS = 100
ACTIVE = {"preparing", "prepared", "waiting_for_confirmation", "applying", "destroying"}


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


def listed(items, limit=5):
    items = [str(item)[:140] for item in items]
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


# What an owner deletes by hand, in the order that AWS accepts.
REMOVAL_ORDER = [(label, re.compile(pattern if ":" in pattern else rf"(?:arn:aws[\w-]*:ec2:\S*/)?({pattern}-\w+)")) for label, pattern in (
    ("server", "i"), ("load balancer", r"arn:\S+:loadbalancer/\w+/([^/\s]+)"), ("target group", r"arn:\S+:targetgroup/([^/\s]+)"),
    ("NAT gateway", "nat"), ("VPC endpoint", "vpce"), ("network interface", "eni"), ("VPC", "vpc"),
    ("subnet", "subnet"), ("route table association", "rtbassoc"), ("route table", "rtb"), ("security group", "sg"), ("internet gateway", "igw"),
    ("Elastic IP", "eipalloc"), ("volume", "vol"), ("instance profile", r"arn:\S+:instance-profile/(\S+)"),
    ("role", r"arn:\S+:role/(\S+)"), ("certificate", r"arn:\S+:certificate/(\S+)"), ("launch template", "lt"), ("key pair", "key"))]
# https://docs.aws.amazon.com/vpc/latest/userguide/delete-vpc.html
DELETED_WITH_VPC = re.compile(r"(?:arn:aws[\w-]*:ec2:\S*/)?(?:subnet|rtb|rtbassoc|sg|sgr|igw|acl)-")


def still_in_aws(items, owners=None, limit=870):
    """A short to-do for the owner: what is left, in the order to delete it, without what goes away with the rest."""
    found = {}
    for item in sorted(map(str, items)):
        rank, label, name = next(((rank, label + " ", match[1]) for rank, (label, pattern) in enumerate(REMOVAL_ORDER)
                                  if (match := pattern.match(item))), (len(REMOVAL_ORDER), "", item.split(" (")[0]))
        found.setdefault((rank, label, name[:140]), item)
    labels, names = {label.strip() for _, label, _ in found}, {name for _, label, name in found if label}
    rows = []
    for (_, label, name), item in sorted(found.items()):
        owner = (owners or {}).get(name)
        if not (owner in names or owner == "AWS" and len(found) > 1
                or "VPC" in labels and DELETED_WITH_VPC.match(item)
                or "load balancer" in labels and re.match(r"arn:\S+:listener(?:-rule)?/", item)
                or not label and name.split(" ")[0] in names):  # Terraform records a role or its policy by name only.
            rows.append(label + name)
    step = "" if rows and all(row.startswith("VPC ") for row in rows) else (
        " Delete it." if len(rows) == 1 else " Delete them in this order, and wait for each to finish.")
    if "VPC" in labels:
        step += (" Delete the VPC on the Your VPCs page of the Amazon VPC console, which also deletes its subnets, route tables, "
                 "security groups and internet gateway.")
    count = len(rows)
    while count > 1 and len(listed(rows, count)) > limit - len(step) - 16:
        count -= 1
    return f"Still in AWS: {listed(rows, count)}.{step}"


def labelled(item):
    return next((label + " " for label, pattern in REMOVAL_ORDER if pattern.match(item)), "") + item


def aws_refusal(stderr):
    """The code of an AWS CLI error, and its text unless that can name a role or account."""
    match = re.search(r"\((\w+)\) when calling the \w+ operation(?: \([^)]*\))?: ([^\n]*)", stderr or "")
    if not match:
        return ""
    return f" ({match[1]})" if "nauthorized" in match[1] or "Denied" in match[1] else f" ({match[1]}: {match[2].strip().rstrip('.')[:200]})"


class UncheckedKinds(ValueError):
    """The packaged runtime has no check for a kind of resource. Another try ends the same way."""

    REPORT = re.compile(r"No exact inventory check for resource kinds: ([a-z0-9_]{1,60}(?:, [a-z0-9_]{1,60}){0,30})\.")
    FINDING = "This manager version cannot check whether AWS deleted: "

    @classmethod
    def find(cls, stderr):
        match = cls.REPORT.fullmatch((stderr or "").strip())
        return match and cls(match[1].split(", "))

    def __init__(self, kinds):
        names = {"aws_vpc_endpoint": "VPC endpoint"}
        super().__init__(f"{self.FINDING}{listed(names.get(kind, kind) for kind in kinds)}.")


def teardown_finding(error, deleted):
    """Say what a teardown check found, for the diagnostics that Console shows the owner."""
    if isinstance(error, UncheckedKinds):
        return "unverified", str(error)
    if not deleted and not isinstance(error, RemainingResources):
        return "unverified", "The check that AWS deleted every resource in the plan did not finish."
    detail = "AWS deleted every resource in the plan." if deleted else "The removal in AWS is not complete."
    remaining, unavailable = (error.remaining, error.unavailable) if isinstance(error, RemainingResources) else ((), ())
    unfinished = f" Some checks for anything left behind did not finish: {listed(unavailable)}." if unavailable else ""
    if remaining:
        detail += " " + still_in_aws(remaining, error.owners, max(400, 870 - len(detail) - len(unfinished)))
    detail += unfinished
    if not remaining and not unavailable:
        detail += " The check for anything left behind did not finish."
    return "remaining" if remaining else "unverified", detail


def digest(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def strict_object(items):
    result = dict(items)
    if len(items) != len(result):
        raise ValueError("duplicate document field")
    return result


def read(path, *, limit=LIMIT):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError("expected a regular file")
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("document too large")
    return json.loads(data.decode("utf-8"), object_pairs_hook=strict_object)


def write(path, value, mode=0o600, group=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stage:
        try:
            if group is not None:
                os.fchown(stage.fileno(), -1, group)
            os.fchmod(stage.fileno(), mode)
            stage.write(encoded(value).encode())
            stage.flush()
            os.fsync(stage.fileno())
            os.replace(stage.name, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(stage.name).unlink(missing_ok=True)


def publish_progress_attachment(path, value, group):
    # The reader only opens the final name. A failed directory sync on the staged
    # name must leave that final name untouched.
    staged = path.with_suffix(".pending")
    write(staged, value, mode=0o640, group=group)
    os.replace(staged, path)


class SandboxInternetCheckError(ValueError):
    code = "sandbox_internet_check_failed"


class SandboxInternetOffNotPersistedError(ValueError):
    code = "sandbox_internet_off_not_persisted"


class SandboxInternetOffNotSavedError(ValueError):
    code = "sandbox_internet_off_not_saved"


class HostOperationsSetupError(ValueError):
    code = "host_operations_setup_failed"


def run(*args, cwd=None, env=None, data=None, timeout=1800, stderr=subprocess.DEVNULL):
    return subprocess.run(args, cwd=cwd, env=env, input=data, text=True, timeout=timeout,
                          stdout=subprocess.PIPE, stderr=stderr, check=True).stdout


def terraform_apply_failure(stderr):
    # Terraform can include resource data in its diagnostics. Retain only known failure categories.
    diagnostic = (stderr or "").lower()
    if any(text in diagnostic for text in ("context deadline exceeded", "i/o timeout", "timeout awaiting response headers")):
        return "request_timeout"
    if any(text in diagnostic for text in ("connection refused", "connection reset by peer", "unexpected eof", "broken pipe")):
        return "connection_error"
    if "plugin did not respond" in diagnostic or "plugin crashed" in diagnostic:
        return "provider_unavailable"
    if any(code in diagnostic for code in ("vcpulimitexceeded", "instancelimitexceeded", "natgatewaylimitexceeded",
                                           "addresslimitexceeded", "servicequotaexceeded", "limitexceeded")):
        return "quota"
    if any(code in diagnostic for code in ("insufficientinstancecapacity", "insufficientcapacity")):
        return "capacity"
    if any(code in diagnostic for code in ("unauthorizedoperation", "accessdenied", "access denied")):
        return "permissions"
    return "apply_failed"


def read_request(path, config):
    return validate_request(path, config, read(path))


def validate_request(path, config, frame):
    if not isinstance(frame, dict) or not isinstance(frame.get("operation_id"), str):
        raise ValueError("invalid fleet request")
    operation = str(uuid.UUID(frame["operation_id"]))
    command = frame["command"]
    if not isinstance(command, dict) or command.get("kind") not in ("prepare", "execute", "reconcile"):
        raise ValueError("invalid fleet command")
    suffix = command["kind"]
    if suffix == "prepare":
        revision = command.get("revision_json")
        if (command.get("action") not in ("apply", "teardown") or type(command.get("revision")) is not int
                or command["revision"] <= 0 or type(command.get("recovery", False)) is not bool
                or not isinstance(revision, str) or digest(revision) != frame["revision_sha256"]
                or not isinstance(json.loads(revision), dict)):
            raise ValueError("invalid fleet preparation request")
    elif suffix == "execute":
        if (not isinstance(command.get("assertion"), dict) or not isinstance(command.get("manifest"), str)
                or not isinstance(json.loads(command["manifest"]), dict)):
            raise ValueError("invalid fleet execution request")
    else:
        check = command.get("check_id")
        if not isinstance(check, str) or any(type(command.get(field, False)) is not bool
                                             for field in ("durable_result", "backup_recheck")):
            raise ValueError("invalid fleet reconciliation request")
        suffix += "-" + str(uuid.UUID(check))
    if (frame["type"] != "fleet.operation.request" or frame["account_id"] != config["account_id"]
            or frame["operation_id"] != operation
            or frame["pilot_id"] != config["pilot_id"]
            or path.name != f"{operation}.{suffix}.json"
            or not re.fullmatch(r"[a-f0-9]{64}", frame["revision_sha256"])):
        raise ValueError("request does not match the local installation")
    return frame


def deployment_for(revision, config, *, removing=False):
    from guided_backup import review_backup, review_sleep_storage
    from early_stack import CAPACITY, plan_candidate, select

    storage = config.get("sandbox_backup")
    # A server can be removed also after its storage settings have changed. Without any storage, the manager may not remove
    # the server's S3 endpoint, so it refuses before it deletes anything.
    settings_apply = not (removing and storage)
    backup = review_backup(storage)
    if (settings_apply and revision.get("sandbox_backups") != backup
            and (backup is not None or revision.get("sandbox_backups") is not False)):
        raise ValueError("reviewed backup storage differs from the locally pinned deployment")
    if settings_apply and (revision.get("sandbox_sleep_storage") or None) != review_sleep_storage(storage):
        raise ValueError("reviewed storage for sleeping sandboxes differs from the locally pinned deployment")
    host, endpoint, network = (revision[key] for key in ("host", "endpoint", "network"))
    local = config["deployment"]
    if config.get("early_stack"):
        if type(host["count"]) is not int or host["count"] != 1:
            raise ValueError("an early stack approves exactly one runtime host")
        if any(type(mapping["peak"]) is not int or mapping["peak"] <= 0 for mapping in revision["mappings"]):
            raise ValueError("requested sandbox slots must be positive integers")
        candidate = plan_candidate(host, endpoint)
        for field in CAPACITY:
            if field in host:
                candidate[field] = host[field]
            if field in revision and revision[field] != config["early_stack"]["types"].get(host["instance"], {}).get(field):
                raise ValueError("reviewed capacity differs from the manager's pinned hardware table")
        selected = select(config, candidate)
        if config.get("early_active") and any(
                selected[key] != local[key] for key in ("instance_type", "purchase", "availability_zones", "endpoint")):
            raise ValueError("this manager has already bound an approved deployment")
        local = selected
    aws = revision["aws"]
    purchase = {"on-demand": "on-demand", "spot": "spot"}.get(host["market"])
    expected = (aws["aws_account_id"], host["region"], host["instance"], purchase, host["count"],
                host["zones"], endpoint["mode"])
    actual = (local["account_id"], local["region"], local["instance_type"], local["purchase"],
              local["host_count"], local["availability_zones"], local["endpoint"]["mode"])
    if (expected != actual or aws["stack_arn"] != config["stack_arn"] or revision["blockers"]
            or not revision["awsChecksConfirmed"] or not endpoint["clientReachable"]
            or any(mapping["imageDigest"] != local["build_digest"] or mapping["profile"] != config["profile_ref"]
                   for mapping in revision["mappings"])
            or sum(mapping["peak"] for mapping in revision["mappings"]) > local["max_sandboxes"]
            or not revision["mappings"]):
        raise ValueError("reviewed revision and locally pinned deployment differ")
    if host["type"] != {"metal": "bare-metal", "nested": "nested"}.get(local["virtualization"]):
        raise ValueError("virtualization mode differs")
    egress = network["egress"]
    if (network["mode"] != NETWORK_MODE or egress not in {"nat", "nat-with-sandbox-internet"}
            or network["vpcCidr"] != local.get("vpc_cidr") or local.get("existing_network")):
        raise ValueError("this gate supports a new VPC with NAT")
    internet_size_allowed = local["max_sandboxes"] <= SANDBOX_INTERNET_MAX_SLOTS
    if egress == "nat-with-sandbox-internet":
        if not internet_size_allowed:
            raise ValueError("Sandbox internet is available on servers with up to 100 sandbox slots.")
        if config.get("sandbox_internet") is not True:
            raise ValueError("Sandbox internet requires a controller with compatible runtime and Terraform releases.")
        local = local | {"guest_egress": "internet"}
    elif local.get("guest_egress", "runtime-profile") != "runtime-profile":
        raise ValueError("Sandbox internet must be explicitly selected in the reviewed plan.")
    if (endpoint["mode"] == "public" or config.get("test_runtime_key_parameter")) and (
            endpoint["domain"] != local["endpoint"]["hostname"]
            or endpoint.get("certificateArn") != local["endpoint"].get("public_certificate_arn")):
        raise ValueError("endpoint differs")
    if internet_size_allowed and config.get("sandbox_internet_toggle") is True:
        local = local | {"managed_guest_egress": True}
    return {"deployment": local}


def backup_progress_fields(status, reason):
    if status not in ("passed", "failed", "not_checked"):
        return {}
    fields = {"backup_check": status}
    if status == "failed" and reason in ("not_configured", "busy", "storage_unreachable", "access_denied",
                                         "local_io", "restore_mismatch", "timeout"):
        fields["backup_reason"] = reason
    return fields


def sleep_storage_progress_fields(result):
    """The server's own check of the folder of sleeping sandboxes. It never counts as a backup check."""
    status, reason = result.get("sleep_storage_check"), result.get("sleep_storage_reason")
    if status not in ("passed", "failed", "not_checked"):
        return {}
    return {"sleep_storage_check": status,
            **({"sleep_storage_reason": reason} if status == "failed" and reason in ("access_denied", "storage_unreachable") else {})}


def internet_apply_source(private, progress):
    if not progress:
        return None
    try:
        exact = read(private / progress["operation_id"] / "prepared.json")
        manifest = json.loads(exact)
        if (manifest.get("format") == "paperplanes.sandbox-internet.v1"
                and manifest["operation_id"] == progress["operation_id"]
                and manifest["revision_sha256"] == progress["revision_sha256"]):
            return str(uuid.UUID(manifest["source_operation"]))
    except (OSError, KeyError, TypeError, ValueError):
        pass
    return None


class Gate:
    def __init__(self, config, base=STATE, *, verify_paths=True, caller=None):
        from early_stack import active

        self.installed = config
        self.config = active(config, base / "private")
        self.caller = caller
        self.base = base
        self.private = base / "private"
        self.inbox = base / "inbox"
        self.results = base / "reconcile-results"
        self.progress = base / "progress.json"
        self.group = self.inbox.stat().st_gid
        self.results.mkdir(mode=0o750, exist_ok=True)
        os.chown(self.results, -1, self.group)
        self.results.chmod(0o750)
        self.root = self.private / "release/deploy/terraform/aws/root"
        self.current = read(self.progress) if self.progress.exists() else None
        self.module_commit = config["module_commit"]
        if not re.fullmatch(r"[a-f0-9]{40}", self.module_commit):
            raise ValueError("a full runtime commit pin is required")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", config["host_id"]):
            raise ValueError("a pinned host identity is required")
        for field in ("passkeys", "host_helper") if verify_paths else ():
            path = Path(config[field])
            mode = path.stat()
            if not path.is_absolute() or mode.st_uid != 0 or mode.st_mode & 0o022:
                raise ValueError("the local gate trust and helper must be protected by the customer")
        # Other reconciliation results may commit before the shared snapshot.
        # An empty result must already have a matching, durable snapshot.
        for path in self.results.glob("*.json"):
            result = read(path)
            if result["phase"] == "empty":
                if not self.empty_result_snapshotted(path, result):
                    path.unlink(missing_ok=True)
                continue
            if (self.current and result["operation_id"] == self.current["operation_id"]
                    and result["revision_sha256"] == self.current["revision_sha256"]
                    and result["sequence"] > self.current["sequence"]):
                self.save_progress({key: value for key, value in result.items() if key != "check_id"})
        self.onboarding_timing = self.restore_onboarding_timing()

    def empty_result_snapshotted(self, path, result):
        if result.get("check_id") != path.stem:
            return False
        if self.current == result:
            return True
        try:
            return read(path.with_suffix(".snapshot")) == result
        except (OSError, ValueError):
            return False

    def save_progress(self, progress):
        write(self.progress, progress, mode=0o640, group=self.group)
        self.current = progress

    def restore_onboarding_timing(self):
        try:
            saved = read(self.base / "onboarding-timing.json")
            if (self.current and isinstance(saved, dict) and isinstance(saved.get("timings"), dict)
                    and type(saved.get("generation")) is int and 0 < saved["generation"] <= self.current["sequence"]
                    and all(saved.get(key) == self.current[key] for key in ("operation_id", "revision_sha256", "sequence"))):
                return saved
        except Exception:
            # Timing is optional, including after an interrupted write.
            pass
        return None

    def onboarding_time(self, frame, milestone, *, generation=None):
        # Scope timing to the active preparation and the exact durable snapshot.
        try:
            identity = {key: frame[key] for key in ("operation_id", "revision_sha256")}
            saved = self.onboarding_timing
            matches = saved and all(saved.get(key) == value for key, value in identity.items())
            if generation is not None:
                if matches and saved["generation"] == generation:
                    return
                self.onboarding_timing = None
                saved = {**identity, "generation": generation, "timings": {}}
            elif not matches:
                return
            if not self.current or any(self.current.get(key) != value for key, value in identity.items()):
                return
            sequence = self.current["sequence"]
            timings = saved["timings"]
            stamp = int(time.time() * 1000)
            milestone_changed = milestone not in timings or milestone == "failed"
            if milestone_changed:
                timings = {**timings, milestone: stamp}
            if milestone_changed or saved.get("sequence") != sequence:
                snapshot = {**saved, "sequence": sequence, "timings": timings}
                publish_progress_attachment(self.base / "onboarding-timing.json", snapshot, self.group)
                self.onboarding_timing = snapshot
            if milestone_changed:
                print(encoded({"operation_id": frame["operation_id"], "milestone": milestone, "time_ms": stamp}), flush=True)
        except Exception:
            # Even a failed write or log sink must leave deployment and recovery running.
            return

    def emit(self, frame, phase, manifest=None, *, reason=None, reconcile_manifest=None, inventory_verified=False,
             backup_check=None, backup_reason=None, sleep_storage=None):
        if phase == "empty" and not inventory_verified:
            raise ValueError("A fleet can report empty only after live inventory verification.")
        prior = self.current
        seq = prior["sequence"] + 1 if prior and prior["operation_id"] == frame["operation_id"] else 1
        progress = {"operation_id": frame["operation_id"], "revision_sha256": frame["revision_sha256"],
                    "sequence": seq, "phase": phase}
        if manifest is not None:
            progress["manifest"] = manifest
        if reason is not None:
            progress["reason"] = reason
        if phase == "verified":
            progress.update(backup_progress_fields(backup_check, backup_reason) | sleep_storage_progress_fields(sleep_storage or {}))
        if reconcile_manifest is not None:
            progress["reconcile_id"] = frame["command"]["check_id"]
            progress["manifest_sha256"] = digest(reconcile_manifest)
        command = frame.get("command", {})
        pending = None
        if command.get("kind") == "reconcile" and command.get("durable_result") is True and phase != "verifying":
            check = str(uuid.UUID(command["check_id"]))
            pending = self.results / f"{check}.json"
            if phase == "empty":
                progress["check_id"] = check
            else:
                write(pending, {**progress, "check_id": check}, mode=0o640, group=self.group)
        if phase in {"applying", "destroying", "verifying"}:
            write(self.base / f"{phase}.json", progress, mode=0o640, group=self.group)
        if phase == "preparing" and command.get("action") == "apply":
            # The following progress write syncs the checkpoint's final name too.
            publish_progress_attachment(self.base / "preparing.json", progress, self.group)
        self.remember_verified_apply(progress)
        self.remember_extra_slot(progress)
        if prior and prior["operation_id"] != frame["operation_id"] and (self.private / prior["operation_id"]).is_dir():
            write(self.private / prior["operation_id"] / "superseded.json", frame["operation_id"])
        self.save_progress(progress)
        if pending and phase == "empty":
            # Preserve per-check proof even when a later check advances progress.
            write(pending.with_suffix(".snapshot"), progress, mode=0o640, group=self.group)
            write(pending, progress, mode=0o640, group=self.group)
        if phase in {"prepared", "applying", "verifying", "verified", "quarantined", "recovery_required"}:
            milestone = "failed" if phase in {"quarantined", "recovery_required"} else phase
            self.onboarding_time(frame, milestone)
        print(encoded({"operation_id": progress["operation_id"], "phase": phase, "time_ms": int(time.time() * 1000)}), flush=True)

    def environment(self, phase):
        role = self.config["authority"][phase]
        aws_files = Path(self.config["aws_home"]) / ".aws"
        env = {"HOME": str(aws_files.parent), "AWS_MAX_ATTEMPTS": "2", "PATH": "/usr/local/bin:/usr/bin:/bin", "AWS_CONFIG_FILE": str(aws_files / "config"),
               "AWS_SHARED_CREDENTIALS_FILE": str(aws_files / "credentials"), "AWS_PROFILE": role["profile"],
               "AWS_PAGER": "", "TF_IN_AUTOMATION": "1"}
        if self.config.get("bundled_module"):
            env["PYTHONPATH"] = str(aws_files.parent / "python")
        identity = self.runner_identity(env)
        if identity["Account"] != self.config["deployment"]["account_id"] or not identity["Arn"].startswith(role["session_arn_prefix"] + "/"):
            raise ValueError("incorrect customer runner role")
        return env

    def approved_apply_environment(self, env, operation, exact):
        # Terraform and its AWS CLI helpers must use the same manifest-named STS session.
        session = digest(exact)
        if self.config.get("aws_transport"):
            bound = {**env, "PPR_AWS_SESSION": session}
            prefix = self.config["authority"]["apply"]["session_arn_prefix"]
            if self.runner_identity(bound)["Arn"] != f"{prefix}/{session}":
                raise ValueError("apply credentials did not use the approved manifest session")
            return bound
        profile = env["AWS_PROFILE"]
        settings = configparser.ConfigParser(interpolation=None)
        with open(env["AWS_CONFIG_FILE"], encoding="utf-8") as source:
            settings.read_file(source)
        settings[f"profile {profile}"]["role_session_name"] = session
        config = operation / "apply-aws-config"
        with config.open("w", encoding="utf-8") as destination:
            settings.write(destination)
        bound = {**env, "AWS_CONFIG_FILE": str(config)}
        region = self.config["deployment"]["region"]
        identity = json.loads(run("aws", "--profile", profile, "--region", region,
                                  "sts", "get-caller-identity", env=bound, timeout=8))
        prefix = self.config["authority"]["apply"]["session_arn_prefix"]
        if identity["Arn"] != f"{prefix}/{session}":
            raise ValueError("apply credentials did not use the approved manifest session")
        return bound

    def guarded_env(self, env):
        if not self.config.get("aws_transport"):
            if self.config.get("aws_guard"):
                from aws_guard import GuardDenied

                raise GuardDenied("operation", "The guarded AWS transport is required.")
            return nullcontext(env)
        from aws_transport import guarded_environment

        return guarded_environment(self.config, self.private, env, self.aws_caller())

    def aws_caller(self):
        return self.caller or (self.current["operation_id"] if self.current else "controller")

    def aws(self, env, *args, **options):
        with self.guarded_env(env) as scoped:
            return subprocess.run(self.scoped_command("aws", "--profile", env["AWS_PROFILE"], "--region",
                                  self.config["deployment"]["region"], *args), env=scoped, capture_output=True, text=True, **options)

    def scoped_command(self, *command, scope=None):
        if not self.config.get("aws_transport"):
            return list(command)
        from aws_transport import isolated_command

        return isolated_command(command, scope)

    def runner_identity(self, env):
        if self.config.get("aws_transport"):
            return self.aws_transport(env).identity()
        return json.loads(run("aws", "--profile", env["AWS_PROFILE"], "--region", self.config["deployment"]["region"],
                              "sts", "get-caller-identity", env=env, timeout=8))

    def aws_transport(self, env):
        from aws_transport import GuardedTransport

        return GuardedTransport(self.config, self.private, env["AWS_PROFILE"], self.aws_caller(),
                                env.get("PPR_AWS_SESSION", "ppr-controller"))

    def check_iam(self):
        self.environment("plan")
        env = self.environment("apply")
        deployment = self.config["deployment"]
        if self.config.get("aws_transport"):
            status, document = self.aws_transport(env).query("ec2", "CreateVpc", "2016-11-15", **{
                "DryRun": "true", "CidrBlock": deployment["vpc_cidr"], "TagSpecification.1.ResourceType": "vpc",
                "TagSpecification.1.Tag.1.Key": "PaperplanesDeployment", "TagSpecification.1.Tag.1.Value": deployment["name"],
            })
            authorized = status >= 400 and document.findtext(".//{*}Code") == "DryRunOperation"
        else:
            tags = [{"ResourceType": "vpc", "Tags": [{"Key": "PaperplanesDeployment", "Value": deployment["name"]}]}]
            answer = self.aws(env, "ec2", "create-vpc", "--cidr-block", deployment["vpc_cidr"],
                              "--tag-specifications", json.dumps(tags), "--dry-run", timeout=30, check=False)
            authorized = answer.returncode != 0 and "(DryRunOperation)" in answer.stderr
        if not authorized:
            raise ValueError("IAM did not authorize the deployment-tagged EC2 dry run")
        return "Scoped runner roles and EC2 VPC creation authorization verified"

    def check_sleep_storage(self):
        """The cleaner works before a server gets the switch that copies sleeping sandboxes to S3."""
        if (self.config.get("sandbox_backup") or {}).get("sleep") == "on":
            from backup_cleanup import BINARY
            from sleep_storage import require_cleanup

            require_cleanup(self.config["backup_cleanup"], BINARY)

    def server_storage(self):
        """The storage that a new server can reach. It gets none only if nothing uses it and no sandbox sleeps there."""
        backup = self.config.get("sandbox_backup")
        if backup and backup.get("backups") is False and backup.get("sleep") != "on":
            from sleep_storage import unused

            return None if unused(self.config["backup_cleanup"]) else backup
        return backup

    def run_terraform_command(self, env, *args, **options):
        scope = f"ppr-aws-{uuid.uuid4().hex}.scope" if env.get("PPR_TF_LOCK_OWNER") else None
        if scope:
            env = {**env, "PPR_TF_LOCK_SCOPE": scope}
        with self.guarded_env(env) as scoped:
            command = self.scoped_command(*args, scope=scope) if scope else self.scoped_command(*args)
            try:
                return run(*command, cwd=self.root, env=scoped, **options)
            except subprocess.TimeoutExpired:
                if scope:
                    # subprocess only kills the systemd-run client on timeout.
                    try:
                        subprocess.run(["systemctl", "stop", scope], timeout=30, check=False,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    except (OSError, subprocess.SubprocessError):
                        pass
                raise

    def runtime(self, env, *args):
        output = {"stderr": subprocess.PIPE} if args[0] in {"apply-approved", "verify-empty"} else {}
        metal_apply = args[0] == "apply-approved" and self.config["deployment"]["virtualization"] == "metal"
        script = Path(__file__).with_name("provisioner_summary.py") if (
            self.config.get("aws_guard") and args[0] == "summary") else "../deployment.py"
        try:
            return self.run_terraform_command(env, self.config.get("python", "python3"), script,
                                              "--profile", env["AWS_PROFILE"], *map(str, args),
                                              timeout=2700 if metal_apply else 1800, **output)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            if args[0] == "apply-approved":
                failure = "request_timeout" if isinstance(error, subprocess.TimeoutExpired) else terraform_apply_failure(error.stderr)
                identifier = self.current["operation_id"]
                if self.config.get("aws_transport"):
                    try:
                        write(self.private / identifier / "apply-failure.json", failure)
                    except OSError:
                        pass  # Preserve the original failure if its diagnostic cannot be saved.
                print(encoded({"operation_id": identifier, "terraform_failure": failure}), flush=True)
            raise

    def terraform(self, env, *args):
        return self.run_terraform_command(env, "terraform", *args)

    def state_version(self, env):
        raw = self.terraform(env, "state", "pull").strip()
        if not raw:
            return None, 0
        state = json.loads(raw)
        if state["lineage"] == "" and state["serial"] == 0 and not state["resources"]:
            return None, 0
        return state["lineage"], state["serial"]

    def terraform_init_inputs(self, env, backend, tfvars):
        # Match the executable and CLI configuration used by guarded_env.
        executable = shutil.which("terraform", path=env.get("PATH", os.defpath))
        cli_config = (self.private / "terraform.rc" if self.config.get("aws_transport") else
                      Path(env.get("TF_CLI_CONFIG_FILE") or Path(env.get("HOME", str(Path.home()))) / ".terraformrc"))
        if not executable or not cli_config.is_file() or any(
                key == "TF_DATA_DIR" or key == "TF_PLUGIN_CACHE_DIR" or key.startswith("TF_CLI_ARGS") for key in env):
            return None
        lockfile = self.root / ".terraform.lock.hcl"
        binary_digest = hashlib.sha256()
        with Path(executable).open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                binary_digest.update(chunk)
        return [self.module_commit, str(Path(executable).resolve()), binary_digest.hexdigest(), str(cli_config.resolve()),
                *[digest(path.read_bytes()) for path in (backend, tfvars, lockfile, cli_config)]]

    def terraform_backend_metadata(self, path):
        metadata = read(path)
        if not isinstance(metadata, dict) or type(metadata.get("version")) is not int or metadata["version"] <= 0:
            raise ValueError("invalid Terraform backend metadata")
        # Terraform's working-directory metadata has no state snapshot serial or lineage.
        # Preserve other recognized document shapes for Terraform to interpret.
        if metadata["version"] != 3 or metadata.get("backend") is None or metadata.get("state_store") is not None:
            return None
        backend = metadata["backend"]
        if (not isinstance(backend, dict) or not isinstance(backend.get("type"), str) or not backend["type"]
                or not isinstance(backend.get("config"), dict)
                or type(backend.get("hash")) is not int or not 0 <= backend["hash"] <= 2**64 - 1):
            raise ValueError("invalid Terraform backend metadata")
        if backend["type"] == "s3" and any(not isinstance(backend["config"].get(key), str) or not backend["config"][key]
                                           for key in ("bucket", "key")):
            raise ValueError("invalid Terraform S3 backend metadata")
        return digest(encoded(metadata))

    def terraform_init_artifacts(self, initialized):
        backend = self.terraform_backend_metadata(initialized / "terraform.tfstate")
        if backend is None:
            raise ValueError("unsupported Terraform backend cache")
        modules = initialized / "modules/modules.json"
        index = read(modules)
        if not isinstance(index, dict) or not isinstance(index.get("Modules"), list) or not index["Modules"]:
            raise ValueError("invalid Terraform module index")
        if any(not isinstance(module, dict) or not isinstance(module.get("Dir"), str)
               or not (self.root / module["Dir"]).is_dir() for module in index["Modules"]):
            raise ValueError("Terraform module directory is missing")
        providers = []
        for platform in sorted((initialized / "providers").glob("*/*/*/*/*")):
            executables = sorted(platform.glob("terraform-provider-*"))
            if not executables:
                raise ValueError("Terraform provider is missing")
            for binary in executables:
                info = binary.stat()
                if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111 or not info.st_size:
                    raise ValueError("invalid Terraform provider")
                providers.append([str(binary.relative_to(initialized)), str(binary.resolve()), info.st_dev,
                                  info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns])
        if not providers:
            raise ValueError("Terraform providers are missing")
        return {"backend": backend, "modules": digest(modules.read_bytes()), "providers": providers}

    def init_backend(self, env, backend, tfvars, *, reuse=True):
        initialized = self.root / ".terraform"
        metadata = initialized / "terraform.tfstate"
        try:
            self.terraform_backend_metadata(metadata)
        except FileNotFoundError:
            pass
        except ValueError:
            # Keep corrupt local metadata for diagnosis. Prepare already verified the
            # pinned backend independently, and guarded init reopens that exact backend.
            metadata.replace(self.private / f"terraform-backend-corrupt-{uuid.uuid4().hex}.json")
        args = ("init", "-input=false", "-lockfile=readonly", "-backend-config=" + str(backend))
        if not reuse:
            self.terraform(env, *args)
            return
        marker = self.private / "terraform-initialized.json"
        inputs = saved = artifacts = None
        try:
            inputs = self.terraform_init_inputs(env, backend, tfvars)
            saved = read(marker)
        except (OSError, ValueError):
            pass
        try:
            artifacts = self.terraform_init_artifacts(initialized)
        except (OSError, ValueError):
            pass
        if inputs is not None and artifacts is not None and saved == {"inputs": inputs, "artifacts": artifacts}:
            return
        if marker.is_file() and (artifacts is None or
                                 isinstance(saved, dict) and saved.get("artifacts") != artifacts):
            # Retain valid backend metadata so Terraform still detects backend changes.
            for name in ("providers", "modules"):
                directory = initialized / name
                if directory.is_symlink() or directory.is_file():
                    directory.unlink()
                elif directory.is_dir():
                    shutil.rmtree(directory)
        self.terraform(env, *args)
        try:
            if inputs is not None:
                write(marker, {"inputs": inputs, "artifacts": self.terraform_init_artifacts(initialized)})
            else:
                marker.unlink(missing_ok=True)
        except (OSError, ValueError):
            # Cache bookkeeping must never fail an otherwise successful init.
            pass

    def pin_module(self):
        if self.config.get("bundled_module"):
            if read(self.private / "release.json") != self.module_commit or not self.root.is_dir():
                raise ValueError("bundled module does not match the release pin")
            return
        pin = self.private / "release.json"
        if pin.exists():
            if read(pin) != self.module_commit:
                raise ValueError("local release changed; reconcile before accepting new requests")
            return
        if (self.private / "release").exists():
            raise ValueError("incomplete local release setup")
        with tempfile.TemporaryDirectory(dir=self.private) as scratch:
            archive = Path(scratch) / "module.tar"
            run("git", "-C", self.config["module_repository"], "archive", "--output", str(archive),
                self.module_commit, "deploy/terraform/aws")
            target = Path(scratch) / "release"
            target.mkdir()
            with tarfile.open(archive) as package:
                package.extractall(target, filter="data")
            os.rename(target, self.private / "release")
        write(pin, self.module_commit)

    def release_teardown_fence(self, operation):
        fence = operation / "teardown-fence.json"
        if fence.exists() and read(fence).get("destroy_started") is not True:
            run(*self.host_helper_command("teardown-fence-release", fence), timeout=120)

    def runtime_with_fence_renew(self, operation, *args, host_gone=False, **kwargs):
        if host_gone:
            return self.runtime(*args, **kwargs)
        stop = threading.Event()
        fence = operation / "teardown-fence.json"

        def renew():
            while not stop.wait(45):
                try:
                    run(*self.host_helper_command("teardown-fence-renew", fence), timeout=120)
                except subprocess.SubprocessError:
                    pass

        worker = threading.Thread(target=renew, daemon=True)
        worker.start()
        try:
            return self.runtime(*args, **kwargs)
        finally:
            stop.set()
            worker.join(timeout=5)

    def host_helper_command(self, action, path):
        command = [self.config["host_helper"], action, str(path)]
        if self.config.get("bundled_module"):
            command.insert(0, self.config["python"])
        return command

    def hook(self, action, path):
        """The independently installed helper owns private host access and protection checks."""
        environment = None
        if self.config.get("aws_guard"):
            caller = path.parent.name if action == "internet-close" else self.aws_caller()
            environment = {**os.environ, "PPR_FLEET_CALLER": caller}
        command = self.host_helper_command(action, path)
        timeout = {"internet-apply": 600, "internet-close": 10}.get(action, 900)
        if action in {"enroll-and-verify", "verify-enrollment"}:
            timeout = 3600 if self.config["deployment"]["virtualization"] == "metal" else 1800
        result = json.loads(run(*command, **({"env": environment} if environment else {}), timeout=timeout))
        if action == "internet-close" and result.get("superseded") is True:
            return result
        if result.get("verified") is not True:
            if action == "drain-check":
                from aws_guard import GuardDenied

                status = result.get("http_status")
                if result.get("code") == "drain_console" and type(status) is int and 300 <= status < 600:
                    raise GuardDenied("teardown_drain", f"The Console refused the server removal check (HTTP {status}). "
                                      "Try again. If it keeps happening, contact support.")
                if result.get("code") == "drain_blocked":
                    raise GuardDenied("teardown_drain", "The server still has sandboxes or retained files. "
                                      "Remove them before preparing the server removal again.")
            if result.get("code") == HostOperationsSetupError.code:
                raise HostOperationsSetupError("guided host operations setup failed")
            if result.get("code") == SandboxInternetCheckError.code:
                raise SandboxInternetCheckError("Sandbox networking did not match the approved setting.")
            if result.get("code") == SandboxInternetOffNotPersistedError.code:
                raise SandboxInternetOffNotPersistedError("Sandbox internet is off but could not be saved.")
            if result.get("code") == SandboxInternetOffNotSavedError.code:
                raise SandboxInternetOffNotSavedError("Sandbox internet is off but the setting was not saved.")
            raise ValueError("host verification did not succeed")
        if action == "enroll-and-verify":
            timings = result.get("timings", {})
            names = {"handoff_seconds", "first_sandbox_seconds"}
            if timings.keys() != names or any(type(value) not in {int, float} or not 0 <= value <= timeout for value in timings.values()):
                raise ValueError("host verification timings were missing or invalid")
            print(encoded({"operation_id": self.current["operation_id"], **timings}), flush=True)
        return result

    def verify_host(self, frame, handoff, action):
        from guided_backup import backups_on
        result = self.hook(action, handoff)
        if backups_on(self.config.get("sandbox_backup")):
            self.emit(frame, "verified", backup_check=result.get("backup_check"), backup_reason=result.get("backup_reason"))
        elif self.config.get("sandbox_backup"):
            self.emit(frame, "verified", sleep_storage=result)
        else:
            self.emit(frame, "verified")

    def controller_instance_gone(self, receipt):
        if not receipt.exists():
            return False
        instance_id = read(receipt)["instance_id"]
        if instance_id is None:
            # The pinned receipt tracks the network resources even if RunInstances never succeeded.
            return True
        if not isinstance(instance_id, str) or not instance_id:
            return False
        env = self.environment("plan")
        profile = env.get("AWS_PROFILE")
        region = self.config.get("deployment", {}).get("region")
        if not profile or not region:
            return False
        try:
            response = self.aws(env, "ec2", "describe-instances", "--instance-ids", instance_id, "--output", "json", timeout=30)
        except subprocess.SubprocessError:
            return False
        if response.returncode != 0:
            return "(InvalidInstanceID.NotFound)" in response.stderr
        reservations = json.loads(response.stdout)["Reservations"]
        instances = [instance for row in reservations for instance in row["Instances"]]
        return not instances or (len(instances) == 1 and instances[0]["InstanceId"] == instance_id
                                 and instances[0]["State"]["Name"] == "terminated")

    def approved_teardown(self, operation):
        saved = operation / "original-teardown.json"
        if not saved.exists():
            # Operations dispatched by earlier versions have the original approval in prepared.json.
            fence = operation / "teardown-fence.json"
            if not fence.exists() or not any(read(fence).get(key) is True
                                             for key in ("destroy_started", "destroy_started_pending")):
                return None
            exact = read(operation / "prepared.json")
            if read(operation / "dispatch.json") != digest(exact):
                raise ValueError("original teardown dispatch did not match its approval")
            write(saved, exact)
        original = json.loads(read(saved))
        if digest((operation / "receipt.json").read_bytes()) != original["receipt_sha256"]:
            raise ValueError("original teardown receipt did not match its approval")
        return original

    def assert_residual_teardown(self, original, candidate):
        if original == candidate:
            return
        fields = ("operation_id", "revision_sha256", "aws_account_id", "region", "stack_arn", "installation",
                  "host_id", "module_commit", "deployment_sha256", "state_lineage")
        from interrupted_launch import NETWORK

        # The owner signs this list too. It can add what the launch created, if AWS showed it only later.
        allowed = {(target["address"], target["id"]) for target in original["delete_targets"]} | {
            (target["address"], target["id"]) for target in candidate["delete_targets"]
            if target["address"].startswith("recovery.") and target["address"].split(".")[1] in NETWORK}
        if (any(original[key] != candidate[key] for key in fields)
                or ("host_instance_id" in original and ("host_instance_id" not in candidate or
                                                        original["host_instance_id"] != candidate["host_instance_id"]))
                or candidate["state_serial"] < original["state_serial"]
                or any((target["address"], target["id"]) not in allowed for target in candidate["delete_targets"])):
            raise ValueError("residual plan did not match the original approved teardown")

    def internet_plan(self, frame, operation, revision):
        settings = revision["sandbox_internet_change"]
        source = str(uuid.UUID(settings["source_operation"]))
        expires = settings["expires_at_ms"]
        original = self.private / source
        handoff = read(original / "handoff.json")
        if (self.config.get("sandbox_internet_toggle") is not True
                or self.config["deployment"]["max_sandboxes"] > SANDBOX_INTERNET_MAX_SLOTS
                or set(revision) != {"sandbox_internet_change"}
                or type(settings["enabled"]) is not bool or type(expires) is not int
                or not time.time() * 1000 < expires <= time.time() * 1000 + 300_000
                or handoff["pilot_host_id"] != self.config["host_id"]
                or handoff["network"].get("managed_guest_egress") is not True
                or read(original / "verify-progress.json").get("smoke") is not True):
            raise ValueError("settings require a verified compatible installation")
        exact = encoded({
            "format": "paperplanes.sandbox-internet.v1", "action": "apply",
            "account_id": frame["account_id"], "pilot_id": frame["pilot_id"],
            "operation_id": frame["operation_id"], "revision_sha256": frame["revision_sha256"],
            "host_id": self.config["host_id"], "source_operation": source,
            "enabled": settings["enabled"], "expires_at_ms": expires,
        })
        write(operation / "prepared.json", exact)
        self.emit(frame, "prepared", exact)
        return True

    def internet_work(self, frame, operation, exact, *, replace=True):
        manifest = json.loads(exact)
        if (self.config.get("sandbox_internet_toggle") is not True
                or manifest["revision_sha256"] != frame["revision_sha256"]
                or manifest["operation_id"] != operation.name
                or manifest["host_id"] != self.config["host_id"]
                or read(operation / "internet-dispatch.json") != digest(exact)):
            raise ValueError("settings execution did not match its approval")
        journal = self.private / str(uuid.UUID(manifest["source_operation"])) / "internet-work.json"
        previous = read(journal) if journal.exists() else None
        if previous and (previous["operation_id"] == operation.name or not replace):
            return journal, previous
        generation = previous["generation"] + 1 if previous else 1
        work = {"operation_id": operation.name, "revision_sha256": manifest["revision_sha256"],
                "enabled": manifest["enabled"], "generation": generation, "attempts": 0, "after": 0}
        write(operation / "internet-request.json", {**manifest, "manifest_sha256": digest(exact), "generation": generation})
        write(journal, work)
        return journal, work

    def publish_internet_work(self, work):
        current = self.current
        phase, reason = work.get("phase"), work.get("reason")
        if (phase and current and current["operation_id"] == work["operation_id"]
                and (current["phase"], current.get("reason")) != (phase, reason)):
            self.emit(work, phase, reason=reason)

    def apply_internet(self, frame, operation, exact):
        journal, work = self.internet_work(frame, operation, exact)
        self.emit(frame, "verifying")
        try:
            self.hook("internet-apply", operation / "internet-request.json")
            work.update(phase="verified", done=True)
        except SandboxInternetCheckError as error:
            work.update(phase="recovery_required", reason=error.code, done=True)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            work.update(phase="recovery_required")
            self.log_internet_failure(work, "internet-apply", error)
            if isinstance(error, (SandboxInternetOffNotPersistedError, SandboxInternetOffNotSavedError)):
                work["reason"] = error.code
        write(journal, work)
        self.emit(frame, work["phase"], reason=work.get("reason"))
        return True

    @staticmethod
    def log_internet_failure(work, action, error):
        print(encoded({"operation_id": work["operation_id"], "action": action,
                       "failure": type(error).__name__}), flush=True)

    def stop_internet_recovery(self):
        # One manager owns one runtime host. An empty teardown has already
        # verified that this host and its resources are gone.
        for journal in self.private.glob("*/internet-work.json"):
            work = read(journal)
            if not work.get("done"):
                write(journal, {**work, "done": True})

    def recover_internet(self):
        if self.config.get("sandbox_internet_toggle") is not True:
            return
        if getattr(self, "current", None) and self.current["phase"] == "empty":
            self.stop_internet_recovery()
            return
        for journal in self.private.glob("*/internet-work.json"):
            if hasattr(self, "inbox") and next(self.inbox.glob("*.json"), None) is not None:
                return
            work = read(journal)
            if work.get("done") or work["after"] > time.time():
                self.publish_internet_work(work)
                continue
            operation = self.private / work["operation_id"]
            attempts = work["attempts"] + 1
            work.update(attempts=attempts, after=time.time() + min(5 * 2 ** min(attempts - 1, 5), 120))
            write(journal, work)
            try:
                result = self.hook("internet-close", operation / "internet-request.json")
                if result.get("superseded") is True:
                    work.update(phase="recovery_required", done=True)
                    work.pop("reason", None)
                elif work["enabled"] and result.get("confirmed_on") is True:
                    work.update(phase="verified", done=True)
                    work.pop("reason", None)
                else:
                    work.update(phase="recovery_required", reason="sandbox_internet_closed", done=True)
            except (SandboxInternetOffNotPersistedError, SandboxInternetOffNotSavedError) as error:
                self.log_internet_failure(work, "internet-close", error)
                work.update(phase="recovery_required", reason=error.code)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                self.log_internet_failure(work, "internet-close", error)
                # The previous kernel-Off warning still applies without a new receipt.
                work["phase"] = "recovery_required"
            write(journal, work)
            self.publish_internet_work(work)

    def prepare(self, frame, operation):
        from early_stack import active

        if not getattr(self, "config", {}).get("early_stack"):
            return self.prepare_plan(frame, operation)
        try:
            return self.prepare_plan(frame, operation)
        finally:
            self.config = active(self.installed, self.private)

    def launch_ledger(self, env=None):
        ledger, _ = self.aws_transport(env or {"AWS_PROFILE": "plan"}).read_control("launch")
        return ledger

    def latest_unfinished_apply(self):
        from interrupted_launch import dispatch_record

        checkpoint = self.base / "applying.json"
        if checkpoint.exists():
            operation = self.private / read(checkpoint)["operation_id"]
            record = dispatch_record(operation)
            if record and not ((operation / "apply-complete.json").exists() and (operation / "handoff.json").exists()
                               or (operation / "interrupted-launch-removed.json").exists()):
                return record
        return None

    def interrupted_launch(self):
        if not getattr(self, "config", {}).get("aws_transport"):
            return None
        from interrupted_launch import source

        return source(self.private, self.launch_ledger()["active"]) or self.latest_unfinished_apply()

    def clear_terraform_lock(self, env):
        if self.config.get("aws_transport"):
            from interrupted_launch import clear_lock

            clear_lock(self, env)

    def verify_nothing_left(self, bound=None, *, for_removal=False):
        from aws_guard import GuardDenied

        selected = self.config
        try:
            # Look for the earlier server under its own hostname and zone.
            self.config = bound or selected
            self.verify_teardown_inventory(self.environment("teardown"), {"instance_id": None}, for_removal=for_removal)
        except INVENTORY_ERRORS as error:
            left = getattr(error, "remaining", None)
            message = "The check for anything left behind did not finish. Retry."
            if left:
                message = still_in_aws(left, error.owners) + (
                    " Some checks for anything left behind did not finish." if error.unavailable else "") + " Then retry."
            raise GuardDenied("recovery_identity", message) from error
        finally:
            self.config = selected

    def ordinary_receipt(self, env, tfvars, approved):
        """The receipt for this plan. `approved` is the receipt file of a removal that the owner already approved."""
        if self.config.get("aws_transport") and not self.managed_state(env)[1]:
            if approved:
                # The runtime can't describe a state without AWS resources. The approved receipt still names them all.
                return read(approved)
            self.report_empty()  # For example, the manager stopped between the approval and Terraform.
        return json.loads(self.runtime(env, "receipt", tfvars))

    def report_empty(self):
        from aws_guard import GuardDenied

        self.verify_nothing_left(for_removal=True)
        raise GuardDenied("recovery_identity", "AWS inventory is empty. Prepare a new launch.")

    def verify_launch_stack(self):
        from aws_guard import GuardDenied, remaining_request_time

        stack_arn = self.config["stack_arn"]
        try:
            env = self.environment("teardown")
            result = self.aws(env, "cloudformation", "describe-stacks",
                              "--stack-name", stack_arn, "--output", "json", check=True, timeout=remaining_request_time(45))
            answer = json.loads(result.stdout)
            stack, = answer["Stacks"]
            if stack["StackId"] != stack_arn or answer.get("NextToken"):
                raise ValueError("AWS returned a different stack")
            status = stack["StackStatus"]
        except INVENTORY_ERRORS as error:
            raise GuardDenied("stack_status", "The manager could not verify the AWS stack. Check its status in AWS before launching a server.") from error
        if status in {"DELETE_IN_PROGRESS", "DELETE_FAILED"}:
            raise GuardDenied("stack_status", "AWS is deleting this stack or its deletion failed. Remove any remaining server here, then finish deleting the stack in AWS.")
        if status not in STACK_READY:
            raise GuardDenied("stack_status", "The AWS stack is not ready. Check its status in AWS before launching a server.")

    def verify_relaunch(self, env, *, version, planning=False, bound=None):
        """Refuse a launch over an earlier one. Planning leaves the full AWS check to dispatch unless a launch
        stopped partway or the customer chose another server than the `bound` one."""
        if not getattr(self, "config", {}).get("aws_transport"):
            return
        from aws_guard import GuardDenied

        if self.config.get("stack_arn"):
            self.verify_launch_stack()
        ledger, unfinished = self.launch_ledger(env), self.latest_unfinished_apply()
        if ledger["active"] or version != (None, 0) and self.managed_state(env)[1]:
            raise GuardDenied("recovery_identity", "The approved server may be running and incurring AWS charges. "
                              "Review removal before launching again.")
        if unfinished or bound or not planning and (version != (None, 0) or ledger.get("approvals")):
            self.verify_nothing_left(bound)

    def managed_state(self, env):
        raw = self.terraform(env, "state", "pull").strip()
        state = json.loads(raw) if raw else {"lineage": None, "serial": 0, "resources": []}
        return state, any(in_aws(row) and row["instances"] for row in state["resources"])

    def recovery_receipt(self, env, tfvars, version, source, original):
        from interrupted_launch import attachments, discover, enrollment_may_have_started, launch_limits
        from aws_guard import GuardDenied

        launch, manifest, approval = source
        current = read(tfvars)["deployment"]
        lineage, serial = version
        state, managed = self.managed_state(env)
        active = self.launch_ledger(env)["active"]
        if managed:
            receipt = json.loads(self.runtime(env, "receipt", tfvars))
        elif active is None and not original:
            self.report_empty()
        else:
            receipt = {key: current[key] for key in ("account_id", "region", "name")}
            receipt.update(instance_id=None, lineage=lineage, serial=serial, ids={})
        tracked = receipt["instance_id"]
        reserved = (active or {}).get("instance_id")
        # S3 records enrollment before it starts. Older reservations don't. For those, only the
        # matching local record of an apply that never finished proves that enrollment never started.
        stage = (active or {}).get("enrollment")
        unfinished = ("operation_id" in manifest and not (launch / "apply-complete.json").exists()
                      and "handoff" not in state.get("outputs", {}))
        drain = (active is None or stage == "requested" or stage is None and not unfinished
                 or enrollment_may_have_started(launch, tracked or reserved))
        if original and "interrupted_launch" not in original or not original and drain and tracked and (
                active is None or tracked == reserved):
            return receipt  # Terraform tracks this server, so the ordinary drained removal covers it.
        if (launch / "deployment.json").exists():
            pinned = read(launch / "deployment.json")["deployment"]
            if any(pinned.get(key) != current.get(key) for key in
                   ("name", "owner", "account_id", "region", "state", "endpoint", "instance_type", "purchase", "availability_zones")):
                raise ValueError("removal does not match the interrupted launch deployment")
        active, live = discover(self, env, approval, manifest["plan_sha256"])
        if original:
            recovery = original["interrupted_launch"]
            self.check_interrupted_instance(recovery, active, live)
            if tracked and (tracked != recovery["instance_id"] or recovery["orphan"]):
                raise ValueError("Terraform's tracked instance changed after removal approval")
        else:
            identifier = live["InstanceId"] if live else reserved or tracked
            if tracked and tracked != identifier:
                raise ValueError("Terraform's tracked instance does not match the interrupted launch")
            recovery = {"operation_id": launch.name, "approval": approval, "plan": manifest["plan_sha256"],
                        "reservation": active, "instance_id": identifier, "orphan": bool(identifier and not tracked),
                        "attachments": attachments(live), "drain_required": bool(identifier and (
                            drain or enrollment_may_have_started(launch, identifier)))}
        recovery = {**recovery, "limits": launch_limits(manifest)}
        recovery["network"] = self.recovered_network(env, recovery, receipt["ids"])
        return {**receipt, "instance_id": recovery["instance_id"], "interrupted_launch": recovery}

    def check_interrupted_instance(self, recovery, active, live, *, released=False):
        from interrupted_launch import attachments
        from aws_guard import GuardDenied

        identifier = live["InstanceId"] if live else None
        if ((active != recovery["reservation"] and not (released and active is None))
                or identifier and identifier != recovery["instance_id"]
                or live and live["State"]["Name"] != "shutting-down" and attachments(live) != recovery["attachments"]):
            raise GuardDenied("recovery_identity", f"The interrupted launch inventory changed after review ({identifier or 'reservation'}).")

    def terminate_interrupted_instance(self, env, recovery, live):
        from interrupted_launch import LIVE
        from aws_guard import GuardDenied

        if not recovery["orphan"] or live is None:
            return
        identifier = recovery["instance_id"]
        if live["State"]["Name"] != "shutting-down":
            self.aws(env, "ec2", "terminate-instances", "--instance-ids", identifier, timeout=45, check=True)
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            result = self.aws(env, "ec2", "describe-instances", "--filters", f"Name=instance-id,Values={identifier}",
                              "Name=instance-state-name,Values=" + LIVE, "--output", "json", timeout=30, check=True)
            inventory = json.loads(result.stdout)
            if not inventory.get("NextToken") and not any(row["Instances"] for row in inventory["Reservations"]):
                return
            time.sleep(5)
        raise GuardDenied("recovery_identity", f"AWS has not confirmed termination of {identifier}.")

    def network_record(self, recovery=None):
        """Every unsaved item that a removal of this launch found, kept until AWS is empty."""
        path = getattr(self, "private", STATE / "private") / "recovered-network.json"
        record = read(path) if path.exists() else {}
        if recovery and record.get("approval") != recovery["approval"]:
            record = {"approval": recovery["approval"], "ids": {}, "network": []}
        return path, record

    def recovered_network(self, env, recovery, ids):
        from interrupted_launch import unsaved_network

        path, record = self.network_record(recovery)
        found = []
        try:
            found = unsaved_network(self, env, ids, recovery.get("limits", {"planned": {}, "from": 0, "to": 0}), record)
            return found
        finally:
            # Saved before anything is deleted: nothing else still names an address or gateway once it is detached.
            write(path, record | {"ids": record["ids"] or ids, "network": record["network"] + [item for item in found if item not in record["network"]]})

    def check_unsaved_network(self, env, receipt, manifest):
        """Nothing is deleted while AWS shows more of this launch than the approved list."""
        from aws_guard import GuardDenied
        from interrupted_launch import network_targets

        document = read(receipt)
        now = {"network": self.recovered_network(env, document["interrupted_launch"], document["ids"])}
        if late := [target["id"] for target in network_targets(now) if target not in manifest["delete_targets"]]:
            raise GuardDenied("recovery_identity", f"AWS now also shows {listed(late)} from this launch. "
                              "Approve the new list, which includes it.")

    def note_refusal(self, env, manifest, recovery, message, hold=3600):
        """Remember what AWS did not delete, and what the network looked like."""
        from interrupted_launch import network_facts

        path, record = self.network_record(recovery)
        try:
            facts = network_facts(self, env, manifest["delete_targets"])
        except INVENTORY_ERRORS:
            facts, hold = None, min(hold, 600)
        write(path, record | {"refused": {"targets": manifest["delete_targets"], "facts": facts, "message": message, "until": time.time() + hold}})

    def check_refusal(self, env, recovery, targets):
        """Don't ask the owner to approve again what AWS just refused, while nothing in the network changed."""
        from aws_guard import GuardDenied
        from interrupted_launch import network_facts

        refused = self.network_record(recovery)[1].get("refused")
        # The hold ends by itself: a cause outside this network does not show here.
        if not refused or time.time() >= refused["until"] or any(target not in refused["targets"] for target in targets):
            return
        if refused["facts"] is None:
            raise GuardDenied("recovery_identity", refused["message"] + " Try again in a few minutes.")
        if network_facts(self, env, refused["targets"]) == refused["facts"]:
            raise GuardDenied("recovery_identity", refused["message"] + " Nothing in this network has changed since. "
                              "Resolve this in AWS, or try again later.")

    def release_security_groups(self, env, manifest, saved):
        """Two groups that refer to each other can't be deleted. Drop such rules between approved groups that Terraform never saved."""
        groups = {target["id"] for target in manifest["delete_targets"] if target["id"].startswith("sg-")}
        if len(groups) < 2:
            return
        reply = self.aws(env, "ec2", "describe-security-group-rules", "--filters", "Name=group-id,Values=" + ",".join(sorted(groups)),
                         "--output", "json", timeout=30, check=True)
        for rule in json.loads(reply.stdout)["SecurityGroupRules"]:
            if (rule["SecurityGroupRuleId"] not in saved
                    and rule.get("ReferencedGroupInfo", {}).get("GroupId") in groups - {rule["GroupId"]}):
                self.aws(env, "ec2", "revoke-security-group-" + ("egress" if rule["IsEgress"] else "ingress"), "--group-id", rule["GroupId"],
                         "--security-group-rule-ids", rule["SecurityGroupRuleId"], timeout=30)

    def send_delete(self, env, *args):
        """Why AWS did not accept a deletion, or None."""
        try:
            reply = self.aws(env, "ec2", *args, timeout=30)
        except subprocess.TimeoutExpired:
            return " (no answer in 30 seconds)"
        return None if reply.returncode == 0 else aws_refusal(reply.stderr)

    def delete_unsaved_network(self, env, recovery):
        """Delete the approved resources that Terraform never saved, checking the tags and network again each time."""
        from aws_guard import GuardDenied
        from interrupted_launch import NETWORK, address_user, associations, owned_item

        for item in recovery.get("network", []):
            identifier, started, accepted = item["id"], time.monotonic(), False
            command, flag = NETWORK[item["kind"]]
            left = still_in_aws([identifier]).removesuffix(" Delete it.")
            while row := owned_item(self, env, item):
                deleting = accepted or row.get("State") == "deleting"
                if not deleting:
                    if item["kind"] == "aws_route_table" and (late := associations(row)):
                        raise GuardDenied("recovery_identity", left + f" It now also has {listed(sorted(late))}. Nothing more was deleted. "
                                          "Review the new list.")
                    if item["kind"] == "aws_internet_gateway" and row["Attachments"]:
                        self.send_delete(env, "detach-internet-gateway", flag, identifier, "--vpc-id", item["vpc"])
                    if user := address_user(row):
                        # AWS can release an address that a customer's server uses by now.
                        refusal, reason = "", f" {user} uses it, so it was not released."
                    else:
                        refusal = self.send_delete(env, command, flag, identifier)
                        deleting = accepted = refusal is None
                        reason = f" AWS refused to delete it{refusal}."
                # AWS can refuse while it still creates a NAT gateway. A deletion that it accepted takes a minute or two.
                waited = time.monotonic() - started
                if waited > (240 if deleting else 60):
                    raise GuardDenied("aws_unavailable" if not deleting and "no answer" in refusal else "recovery_identity",
                                      left + (" AWS has not finished deleting it." if deleting else reason))
                if waited > 60:
                    write(self.private / "aws-guard-denial.json", {"code": "remaining", "operation_id": self.current["operation_id"],
                                                                   "message": left + " AWS is still deleting it."})
                time.sleep(5)
            self.forget_blockers()

    def prepare_plan(self, frame, operation):
        from early_stack import ACTIVE as BOUND, scoped
        from aws_guard import GuardDenied

        command = frame["command"]
        recovery = command.get("recovery") is True
        revision_json = command["revision_json"]
        if command["revision"] <= 0 or digest(revision_json) != frame["revision_sha256"]:
            raise ValueError("reviewed revision did not match")
        if (operation / "dispatch.json").exists():
            dispatched = json.loads(read(operation / "prepared.json"))
            if dispatched["action"] == "apply":
                return True  # Only read-only reconciliation can resolve a dispatched apply.
        action = command["action"]
        if action not in {"apply", "teardown"}:
            raise ValueError("unknown fleet action")
        if action == "apply":
            if recovery and (not self.current or self.current["phase"] != "preparing"
                             or self.current["operation_id"] != frame["operation_id"]):
                self.emit(frame, "preparing")
            generation = self.current["sequence"] if self.current else 1
            self.onboarding_time(frame, "preparing", generation=generation)
        revision = json.loads(revision_json)
        if "sandbox_internet_change" in revision:
            if action != "apply" or recovery:
                raise ValueError("settings require a fresh apply plan")
            return self.internet_plan(frame, operation, revision)
        early, bound = self.config.get("early_stack"), None
        try:
            deployment = deployment_for(revision, self.installed if early and action == "apply" else self.config, removing=action == "teardown")
        except (KeyError, TypeError, ValueError) as error:
            if action == "teardown":
                raise
            raise GuardDenied("approval", "This launch does not match a server that this stack offers. "
                              "Choose an offered server and approve it again.") from error
        if early:
            if action == "apply" and self.config.get("early_active") and self.config["deployment"] != deployment["deployment"]:
                bound = self.config
            self.config = scoped(self.config, deployment["deployment"])
        if self.config.get("aws_guard"):
            (self.private / "aws-guard-denial.json").unlink(missing_ok=True)
        fence_acquired = False
        host_gone = False
        try:
            self.pin_module()
            env = self.environment("plan")
            raw = operation / "deployment.json"
            tfvars = operation / "deployment.tfvars.json"
            saved = operation / "plan.tfplan"
            receipt = operation / "receipt.json"
            write(raw, deployment)
            if action == "apply":
                if self.config.get("bundled_module"):
                    self.check_iam()
                self.check_sleep_storage()
                self.hook("preflight", raw)
            compiled = json.loads(self.runtime(env, "compile-manifest", raw))
            if backup := self.server_storage() if action == "apply" else self.config.get("sandbox_backup"):
                compiled["guided_backup"] = backup
            write(tfvars, compiled)
            backend = operation / "backend.hcl"
            backend.write_text(self.runtime(env, "backend", tfvars, "--verify-owner") +
                               ("\nuse_path_style = true\n" if self.config.get("aws_transport") else ""))
            self.clear_terraform_lock(env)
            self.init_backend(env, backend, tfvars, reuse=action == "apply")
            original = self.approved_teardown(operation) if action == "teardown" and recovery else None
            if original and (original["operation_id"], original["revision_sha256"]) != (operation.name, frame["revision_sha256"]):
                raise ValueError("teardown recovery did not match the original approval")
            if original and self.config.get("aws_transport") and self.finish_detached_address(
                    {**self.environment("teardown"), "PPR_TF_LOCK_OWNER": operation.name}, receipt, original):
                # The approved removal was cut off with only its address left, or with nothing.
                if (complete := self.complete_approved_teardown(frame, operation)) is not None:
                    return complete
            lineage, serial = self.state_version(env)
            if action == "apply":
                self.verify_relaunch(env, version=(lineage, serial), planning=True, bound=bound)
                if bound:
                    (self.private / BOUND).unlink()  # Nothing of the earlier server is left.
            interrupted = self.interrupted_launch() if action == "teardown" else None

            plan_args = ["plan", "-input=false", "-lock-timeout=5m",
                         "-var-file=" + str(tfvars),
                         "-out=" + str(saved)]
            if action == "teardown":
                self.check_extra_server()
                plan_receipt = operation / "plan-receipt.json" if original else receipt
                if interrupted:
                    prior_receipt = read(receipt) if original else None
                    reviewed_receipt = self.recovery_receipt(env, tfvars, (lineage, serial), interrupted, prior_receipt)
                    write(plan_receipt, reviewed_receipt)
                    launch_recovery = reviewed_receipt.get("interrupted_launch")
                else:
                    write(plan_receipt, self.ordinary_receipt(env, tfvars, receipt if original else None))
                    launch_recovery = None
                host_instance_id = read(receipt)["instance_id"]
                fence_state = operation / "teardown-fence.json"
                started = fence_state.exists() and read(fence_state).get("destroy_started") is True
                host_gone = (launch_recovery and not launch_recovery["drain_required"]) or self.controller_instance_gone(receipt)
                if not started and not host_gone:
                    self.sync_teardown_fence(operation)
                    if not (fence_state.exists() and read(fence_state).get("destroy_started") is True):
                        self.hook("drain-check", receipt)
                    fence_acquired = True
                plan_args.append("-destroy")
            plan_env = {**env, "PPR_TF_LOCK_OWNER": operation.name} if self.config.get("aws_transport") else env
            self.terraform(plan_env, *plan_args)
            summary = json.loads(self.runtime(env, "summary", saved))
            targets = summary["delete_targets"]
            saved_plan = json.loads(self.terraform(env, "show", "-json", str(saved)))
            changes = [{"address": row["address"], "action": row["change"]["actions"][0]}
                       for row in saved_plan.get("resource_changes", [])
                       if in_aws(row) and row["change"]["actions"] in (["create"], ["update"])]
            if (action == "teardown" and original and not targets and not changes and self.config.get("aws_transport")
                    and any(row["mode"] == "managed" and row["instances"] for row in self.managed_state(env)[0]["resources"])):
                # Everything the approved removal tracked is gone, for example because the customer deleted it by hand.
                # This saved plan deletes nothing. Applying it only records that in the state.
                self.terraform({**self.environment("teardown"), "PPR_TF_LOCK_OWNER": operation.name},
                               "apply", "-input=false", str(saved))
                if fence_acquired:
                    self.release_teardown_fence(operation)
                return bool(self.complete_approved_teardown(frame, operation))
            if action == "teardown" and launch_recovery:
                from interrupted_launch import network_targets, reviewed_targets

                targets = network_targets(launch_recovery) + targets + reviewed_targets(launch_recovery)
                self.check_refusal(env, launch_recovery, targets)
            if action == "teardown" and not targets and recovery and original and not launch_recovery:
                if fence_acquired:
                    self.release_teardown_fence(operation)
                return False
            if action == "apply" and targets:
                raise ValueError("saved apply plan has unexpected deletes")
            orphan = action == "teardown" and launch_recovery and launch_recovery["orphan"]
            if action == "teardown" and (not targets or lineage is None and not orphan):
                raise GuardDenied("recovery_identity", "Terraform did not find a reviewable removal plan. "
                                  "Check the AWS inventory before requesting another launch.")
            cents = round(revision["estimates"]["selected"]["high"] * 100)
            market = deployment["deployment"]["purchase"].replace("-", "_")
            estimate = summary["monthly_base_estimate_usd"][market]
            if action == "apply" and (estimate is None or round(estimate * 100) > cents):
                raise GuardDenied("estimate", "The AWS cost estimate for this server is missing or higher than the price "
                                  "you reviewed. Review the price and prepare the launch again.")
            manifest = encoded({
                "format": FORMAT, "account_id": frame["account_id"], "pilot_id": frame["pilot_id"],
                "aws_account_id": summary["account_id"], "region": summary["region"], "stack_arn": self.config["stack_arn"],
                "installation": summary["deployment"], "host_id": self.config["host_id"],
                "operation_id": frame["operation_id"], "action": action,
                "revision": command["revision"], "revision_sha256": frame["revision_sha256"], "module_commit": self.module_commit,
                "plan_sha256": summary["plan_sha256"], "deployment_sha256": summary["deployment_sha256"],
                "receipt_sha256": digest(plan_receipt.read_bytes()) if action == "teardown" else None,
                **({"host_instance_id": host_instance_id} if action == "teardown" else {}),
                **({"managed_guest_egress": True} if action == "apply" and deployment["deployment"].get("managed_guest_egress") else {}),
                "delete_targets": targets, "changes": changes, "state_lineage": lineage, "state_serial": serial,
                "canary": "create-exec-cleanup-one" if action == "apply" else None,
                "monthly_limit_cents": cents,
                "estimated_monthly_cents": round(estimate * 100) if estimate is not None else None,
                "data_origin": summary["data_origin"], "nonce": uuid.uuid4().hex,
                "expires_at_ms": int(time.time() * 1000) + 900_000,
            })
            if action == "teardown" and original:
                self.assert_residual_teardown(original, json.loads(manifest))
            write(operation / "prepared.json", manifest)
            if recovery:
                (operation / "dispatch.json").unlink(missing_ok=True)
            self.emit(frame, "prepared", manifest)
        except Exception as error:
            if fence_acquired and not host_gone:
                try:
                    self.release_teardown_fence(operation)
                except Exception as release_error:
                    raise error from release_error
            raise

    @staticmethod
    def plan_receipt(operation, manifest):
        receipt = operation / "receipt.json"
        return receipt if digest(receipt.read_bytes()) == manifest["receipt_sha256"] else operation / "plan-receipt.json"

    def finish_teardown(self, frame, operation, manifest, env, host_gone):
        saved = operation / "plan.tfplan"
        receipt = operation / "receipt.json"
        plan_receipt = self.plan_receipt(operation, manifest)
        recovery, ids = (read(plan_receipt).get(key) for key in ("interrupted_launch", "ids"))
        approved = {**env, "PPR_AWS_APPROVED_DELETES": [target["id"] for target in manifest["delete_targets"]]
                    + (ids or {}).get("aws_key_pair", [])} if self.config.get("aws_transport") else env
        run_destroy = True
        if recovery:
            from interrupted_launch import discover, enrollment_may_have_started, network_targets, reviewed_targets
            from aws_guard import GuardDenied

            exact = read(operation / "prepared.json")
            if (read(operation / "dispatch.json") != digest(exact) or digest(saved.read_bytes()) != manifest["plan_sha256"]
                    or digest(plan_receipt.read_bytes()) != manifest["receipt_sha256"]):
                raise ValueError("interrupted teardown did not match its approval")
            active, live = discover(self, env, recovery["approval"], recovery["plan"])
            self.check_interrupted_instance(recovery, active, live)
            if not recovery["drain_required"] and enrollment_may_have_started(
                    self.private / recovery["operation_id"], recovery["instance_id"]):
                raise GuardDenied("recovery_identity", "The host enrollment changed after the removal review.")
            supplemental = network_targets(recovery) + reviewed_targets(recovery)
            if any(target not in manifest["delete_targets"] for target in supplemental):
                raise ValueError("the recovery resources were not reviewed")
            original = read(operation / "original-teardown.json")
            if manifest["expires_at_ms"] <= time.time() * 1000:
                raise ValueError("approval expired before interrupted teardown")
            write(operation / "interrupted-teardown-dispatched.json", digest(original))
            try:
                self.terminate_interrupted_instance(approved, recovery, live)
                self.release_security_groups(approved, manifest, {name for names in (ids or {}).values() for name in names})
                self.delete_unsaved_network(approved, recovery)
            except (GuardDenied, subprocess.SubprocessError) as error:
                if not isinstance(error, GuardDenied):
                    error = GuardDenied("aws_unavailable", "AWS did not answer or refused a request, so the removal is not complete.")
                # AWS may answer again soon, but the owner must not sign the same list in a loop.
                self.note_refusal(env, manifest, recovery, str(error), 600 if error.code == "aws_unavailable" else 3600)
                raise error
            run_destroy = any(target not in supplemental for target in manifest["delete_targets"])
        if run_destroy:
            if manifest["expires_at_ms"] <= time.time() * 1000:
                raise ValueError("approval expired before destroy")
            try:
                self.runtime_with_fence_renew(
                    operation,
                    approved, "destroy", saved, "--sha256", manifest["plan_sha256"],
                    "--receipt", plan_receipt, "--receipt-sha256", manifest["receipt_sha256"], host_gone=host_gone,
                )
            except subprocess.TimeoutExpired:
                if recovery:
                    self.note_refusal(env, manifest, recovery, "AWS did not finish the removal in time.", 600)
                raise
            except subprocess.CalledProcessError:
                if not self.finish_detached_address(approved, plan_receipt, manifest):
                    denial = self.private / "aws-guard-denial.json"
                    if recovery and denial.exists() and read(denial)["code"] == "remaining":
                        self.note_refusal(env, manifest, recovery, read(denial)["message"])
                    if self.config.get("aws_transport"):
                        # An out-of-state dependency can prevent Terraform from
                        # ever reaching its own empty-inventory check.
                        try:
                            self.verify_teardown_inventory(env, receipt)
                        except RemainingResources as finding:
                            self.defer_completion(frame, operation, "verify-empty", finding, "verify_empty_inconclusive",
                                                  teardown_finding(finding, False), self.newest_waiting_check(frame, operation))
                            self.forget_blockers()
                        except INVENTORY_ERRORS:
                            pass  # Preserve the original destroy failure.
                    raise
        if not self.complete_approved_teardown(frame, operation, env) and (self.current or {}).get("phase") != "recovery_required":
            # Completion may already have reported why it is retrying.
            self.emit(frame, "recovery_required")
        return True

    def forget_blockers(self):
        """Drop the first report of what blocked a removal, once it is gone or the full check names it."""
        denial = self.private / "aws-guard-denial.json"
        if denial.exists() and read(denial)["code"] == "remaining":
            denial.unlink()

    def sync_teardown_fence(self, operation):
        fence_state = operation / "teardown-fence.json"
        if not fence_state.exists():
            return
        state = read(fence_state)
        if state.get("destroy_started") is True:
            return
        if state.get("destroy_started_pending") is True:
            self.hook("teardown-fence-begin", fence_state)

    def verify_execute_approvals(self, frame, exact, manifest, command):
        expires_at = manifest["expires_at_ms"]
        if (command["manifest"] != exact or manifest["revision_sha256"] != frame["revision_sha256"]
                or type(expires_at) is not int or expires_at <= time.time() * 1000):
            raise ValueError("approval did not match prepared bytes or expired")
        run(PILOT, "verify-fleet-approval", "--trust", self.config["passkeys"],
            data=encoded({"manifest": exact, "assertion": command["assertion"]}), timeout=5)
        return True

    def teardown_destroy_can_resume(self, operation, frame, exact, manifest, host_gone):
        fence_state = operation / "teardown-fence.json"
        dispatch = operation / "dispatch.json"
        if manifest["action"] != "teardown" or not dispatch.exists() or read(dispatch) != digest(exact):
            return False
        if frame["revision_sha256"] != manifest["revision_sha256"] or frame["operation_id"] != operation.name:
            return False
        if host_gone:
            return True
        if not fence_state.exists():
            return False
        self.sync_teardown_fence(operation)
        return read(fence_state).get("destroy_started") is True

    def execute(self, frame, operation):
        from early_stack import active, scoped

        if not getattr(self, "config", {}).get("early_stack"):
            return self.execute_plan(frame, operation)
        previous = self.config
        try:
            if not previous.get("early_active") and json.loads(read(operation / "prepared.json"))["action"] == "teardown":
                self.config = scoped(previous, read(operation / "deployment.json")["deployment"])
            return self.execute_plan(frame, operation)
        finally:
            self.config = active(previous, self.private)

    def execute_plan(self, frame, operation):
        command = frame["command"]
        exact = read(operation / "prepared.json")
        manifest = json.loads(exact)
        fence = operation / "dispatch.json"
        cancelled = operation / "execute-cancelled.json"
        if cancelled.exists() and read(cancelled) == digest(command["manifest"]):
            return True
        internet = manifest.get("format") == "paperplanes.sandbox-internet.v1"
        dispatch = operation / "internet-dispatch.json"
        if internet and dispatch.exists() and self.current and self.current["phase"] != "prepared":
            return True
        if not self.verify_execute_approvals(frame, exact, manifest, command):
            return False
        if internet:
            write(dispatch, digest(exact))
            self.emit(frame, "applying")
            return self.apply_internet(frame, operation, exact)
        receipt = operation / "receipt.json"
        tfvars = operation / "deployment.tfvars.json"
        action = manifest["action"]
        early = getattr(self, "config", {}).get("early_stack") and action == "apply"
        if early:
            self.bind_early_plan(operation, manifest)
        if action == "apply":
            self.onboarding_time(frame, "execute_started")
        guarded = getattr(self, "config", {}).get("aws_transport")
        launch_recovery = read(receipt).get("interrupted_launch") if action == "teardown" and guarded and receipt.exists() else None
        host_gone = action == "teardown" and ((launch_recovery and not launch_recovery["drain_required"])
                                              or self.controller_instance_gone(receipt))
        resuming = fence.exists()
        if resuming and not self.teardown_destroy_can_resume(operation, frame, exact, manifest, host_gone):
            self.emit(frame, "recovery_required")
            return True
        try:
            fence_state = operation / "teardown-fence.json"
            started = fence_state.exists() and read(fence_state).get("destroy_started") is True
            if action == "teardown":
                if not started and not host_gone:
                    self.hook("drain-check", receipt)
                original = self.approved_teardown(operation)
                if original:
                    self.assert_residual_teardown(original, manifest)
                elif digest(receipt.read_bytes()) != manifest["receipt_sha256"]:
                    raise ValueError("original teardown receipt did not match its approval")
            env = self.environment(action)
            if action == "teardown" and resuming and guarded:
                self.clear_terraform_lock(env)
            if action == "apply":
                with ThreadPoolExecutor(max_workers=1) as tasks:
                    preflight = tasks.submit(self.hook, "preflight", operation / "deployment.json")
                    state_version = self.state_version(env)
                    preflight.result()
            else:
                state_version = self.state_version(env)
            if state_version != (manifest["state_lineage"], manifest["state_serial"]):
                raise ValueError("state changed after the saved plan was prepared")
            if launch_recovery:
                self.check_unsaved_network(env, self.plan_receipt(operation, manifest), manifest)
            if action == "apply":
                self.verify_relaunch(env, version=state_version)
            if action == "apply" and self.config.get("bundled_module"):
                env = self.approved_apply_environment(env, operation, exact)
            if action == "apply" and self.config.get("aws_guard"):
                from aws_guard import AwsGuard

                plan = json.loads(self.terraform(env, "show", "-json", str(operation / "plan.tfplan")))
                count = AwsGuard(self.config, self.private, frame["operation_id"]).admit_apply(env, plan)
                if self.config.get("aws_transport"):
                    env = {**env, "PPR_AWS_LAUNCH_APPROVAL": {"plan_sha256": manifest["plan_sha256"],
                           "host_count": count, "expires_at_ms": manifest["expires_at_ms"]}}
            if manifest["expires_at_ms"] <= time.time() * 1000:
                raise ValueError("approval expired during verification")
            if action == "apply" and guarded:
                deployment = self.config["deployment"]
                if (deployment.get("endpoint", {}).get("mode") == "public" and not deployment.get("existing_network")
                        and "iam:CreateServiceLinkedRole" in guarded["apply"]):
                    from aws_transport import ElbApprovalExpired

                    # Keep the prepared snapshot active for Pilot's independent heartbeat.
                    # A restart can replay this step while there is no Terraform dispatch fence.
                    try:
                        self.aws_transport(env).ensure_elb_service_role(manifest["expires_at_ms"])
                    except ElbApprovalExpired:
                        write(cancelled, digest(exact))
                        self.emit(frame, "recovery_required")
                        return True
            if action == "apply" and self.config.get("aws_guard"):
                (self.private / "aws-guard-denial.json").unlink(missing_ok=True)
            if action == "teardown" and not original:
                write(operation / "original-teardown.json", exact)
            if early:
                self.aws_transport(env).record_customer_zone()
            if not resuming:
                write(fence, digest(exact))
            if early:
                from early_stack import ACTIVE

                write(self.private / ACTIVE, self.config["deployment"])
                self.config["early_active"] = True
            self.emit(frame, "destroying" if action == "teardown" else "applying")
            if guarded:
                env = {**env, "PPR_TF_LOCK_OWNER": operation.name}
            if action == "teardown":
                # Nothing can start between the approval and the removal.
                self.check_extra_server(switch_off=True)
                if not started and not host_gone:
                    self.hook("teardown-fence-begin", fence_state)
                return self.finish_teardown(frame, operation, manifest, env, host_gone)
            else:
                self.runtime(env, "apply-approved", operation / "plan.tfplan", "--sha256", manifest["plan_sha256"])
                write(operation / "apply-complete.json", digest(exact))
                self.onboarding_time(frame, "apply_finished")
                handoff = self.capture_handoff(env, operation, tfvars)
                self.emit(frame, "verifying")
                self.verify_host(frame, handoff, "enroll-and-verify")
            return True
        except Exception:
            if action == "teardown" and not host_gone:
                self.release_teardown_fence(operation)
            raise

    def bind_early_plan(self, operation, manifest):
        from early_stack import CAPACITY, scoped

        approved = read(operation / "deployment.json")["deployment"]
        plan = operation / "plan.tfplan"
        if digest(plan.read_bytes()) != manifest["plan_sha256"]:
            raise ValueError("the saved plan differs from the approval")
        shown = json.loads(self.terraform(self.environment("plan"), "show", "-json", str(plan)))
        deployment = shown["variables"]["deployment"]["value"]
        canonical = json.dumps(deployment, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        keys = (*CAPACITY, "instance_type", "virtualization", "purchase", "availability_zones", "region", "host_count")
        if (digest(canonical) != manifest["deployment_sha256"]
                or any(approved[key] != deployment[key] for key in keys)
                or any(deployment["endpoint"].get(key) != value for key, value in approved["endpoint"].items())):
            raise ValueError("the deployment selection differs from the approved saved plan")
        if self.config.get("early_active") and approved != self.config["deployment"]:
            raise ValueError("this manager has already bound an approved deployment")
        self.config = scoped(self.config, approved)

    def finish_detached_address(self, env, receipt, manifest):
        """Release the approved NAT address after its gateway is gone, and tell if Terraform then tracks nothing.

        The teardown role can't detach an address, so Terraform stops at one that it still saw attached."""
        try:
            kept = self.release_detached_address(env, receipt, manifest)
        except INVENTORY_ERRORS as error:
            kept = type(error).__name__
        if kept:
            print(encoded({"operation_id": receipt.parent.name, "command": "release-address", "failure": kept}), flush=True)
        return not kept

    def release_detached_address(self, env, receipt, manifest):
        """The name of the check that stopped this step, or None once Terraform tracks nothing."""
        if digest(receipt.read_bytes()) != manifest["receipt_sha256"]:
            return "receipt_changed"
        state = json.loads(self.terraform(env, "state", "pull"))
        version = (state["lineage"], state["serial"])
        if state["lineage"] != manifest["state_lineage"]:
            return "state_lineage"
        if state["serial"] <= manifest["state_serial"]:
            return "state_serial"
        # A failed launch leaves empty entries for resources that Terraform never created.
        resources = [(item["type"], instance) for item in state["resources"] if in_aws(item) for instance in item["instances"]]
        if not resources:
            return None
        allocations = [instance["attributes"]["id"] for kind, instance in resources if kind == "aws_eip"]
        if len(allocations) != 1:
            return f"{len(allocations)}_addresses_in_state"
        allocation, alone = allocations[0], len(resources) == 1
        listed = self.terraform(env, "state", "list").splitlines()
        approved = [target["address"] for target in manifest["delete_targets"] if target["id"] == allocation and target["address"] in listed]
        if (not re.fullmatch(r"eipalloc-[a-f0-9]{8,17}", allocation) or len(approved) != 1
                or allocation not in read(receipt)["ids"].get("aws_eip", [])):
            return "address_not_approved"
        deployment = self.config["deployment"]
        expected = {"Name": deployment["name"], "PaperplanesDeployment": deployment["name"], "ppr.owner": deployment["owner"]}
        for attempt in range(6):
            address = self.describe_address(env, allocation)
            if address is None:
                break
            tags = {entry["Key"]: entry["Value"] for entry in address["Tags"]}
            if any(tags.get(key) != value for key, value in expected.items()):
                return "address_tags"
            if not address.get("AssociationId"):
                if manifest["expires_at_ms"] <= time.time() * 1000:
                    return "approval_expired"
                with self.guarded_env(env) as scoped:
                    run(*self.scoped_command("aws", "--profile", env["AWS_PROFILE"], "--region", manifest["region"],
                                             "ec2", "release-address", "--allocation-id", allocation), env=scoped, timeout=30)
                break
            if not alone or attempt == 5:
                return "address_still_attached"
            time.sleep(5)
        if self.describe_address(env, allocation) is not None:
            return "address_still_in_aws"
        if self.state_version(env) != version:
            return "state_changed"
        self.terraform(env, "state", "rm", "-lock-timeout=2m", approved[0])
        return None if alone else "other_resources_left"

    def describe_address(self, env, allocation):
        response = self.aws(env, "ec2", "describe-addresses", "--allocation-ids", allocation, "--output", "json", timeout=30)
        if response.returncode != 0 and "(InvalidAllocationID.NotFound)" in response.stderr:
            return None
        response.check_returncode()
        address, = json.loads(response.stdout)["Addresses"]
        if address["AllocationId"] != allocation:
            raise ValueError("address inventory did not match the approved allocation")
        return address

    def capture_handoff(self, env, operation, tfvars):
        receipt = operation / "receipt.json"
        if not receipt.exists():
            write(receipt, json.loads(self.runtime(env, "receipt", tfvars)))
        handoff = operation / "handoff.json"
        if not handoff.exists():
            exact = read(operation / "prepared.json")
            prepared = json.loads(exact)
            output = json.loads(self.terraform(env, "output", "-json", "handoff"))
            approved = read(tfvars).get("deployment", {}).get("guest_egress", "runtime-profile")
            network = output.get("network", {})
            if (network.get("guest_egress", "runtime-profile") != approved
                    or bool(network.get("managed_guest_egress")) != bool(prepared.get("managed_guest_egress"))):
                raise SandboxInternetCheckError("Host egress did not match the approved AWS plan.")
            enrollment = operation / "enrollment-stage.json"
            if self.config.get("aws_transport") and not enrollment.exists():
                write(enrollment, "not_requested")
            write(handoff, {**output,
                            "pilot_host_id": self.config["host_id"], "operation_id": operation.name,
                            "manifest_sha256": digest(exact),
                            "revision": prepared.get("revision")})
        return handoff

    def teardown_handoff(self, operation, receipt, manifest):
        handoff = operation / "teardown-handoff.json"
        write(handoff, {"instance_id": read(receipt)["instance_id"], "operation_id": operation.name,
                        "manifest_sha256": digest(manifest)})
        return handoff

    def completion_retry(self, operation, command):
        path = operation / f"{command}-retry.json"
        return read(path) if path.exists() else {"attempts": 0, "after": 0}

    def defer_completion(self, frame, operation, command, error, reason, finding=None, check=None):
        attempts = self.completion_retry(operation, command)["attempts"] + 1
        delay = min(15 * (2 ** min(attempts - 1, 4)), 240)
        now = time.time()
        code, detail = finding or (None, None)
        write(operation / f"{command}-retry.json", {"attempts": attempts, "after": now + delay} | (
            {"checked": now, "code": code, "detail": detail, "check": check} if finding else {}))
        print(encoded({"operation_id": operation.name, "command": command, "failure": type(error).__name__,
                       "attempt": attempts, "retry_seconds": delay} | ({"detail": detail} if finding else {})), flush=True)
        if ((reason == "verify_empty_inconclusive" or attempts >= 3)
                and (getattr(self, "current", None) or {}).get("reason") != reason):
            # Report the obstacle without completing the pending reconcile request.
            self.emit({key: frame[key] for key in ("operation_id", "revision_sha256")}, "recovery_required", reason=reason)
        return False

    def verify_teardown_inventory(self, env, receipt, *, for_removal=True):
        deployment = self.config["deployment"]
        stack_arn = self.config["stack_arn"]
        account, region, name = (deployment[key] for key in ("account_id", "region", "name"))
        endpoint, state = deployment["endpoint"], deployment["state"]
        with self.guarded_env(env) as scoped:
            def call(*args):
                command = self.scoped_command("aws", "--profile", env["AWS_PROFILE"], "--region", region,
                                              "--output", "json", *args)
                deadline = time.monotonic() + 45
                for attempt in range(2):
                    try:
                        output = run(*command, env=scoped, timeout=min(20, max(0, deadline - time.monotonic())),
                                     stderr=subprocess.PIPE)
                        break
                    except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
                        if attempt or error.stdout or (args[:2] == ("s3api", "get-object") and Path(args[-1]).exists()):
                            raise
                        if isinstance(error, subprocess.TimeoutExpired):
                            if error.stderr:
                                raise
                        elif not re.fullmatch(
                            r'(?:aws: \[ERROR\]: )?(?:Could not connect to the endpoint URL|(?:Connect|Read) timeout on endpoint URL)'
                            r': "http://127\.0\.0\.1:[0-9]+(?:/[^"\r\n]*)?"', (error.stderr or "").strip(),
                        ):
                            raise
                response = json.loads(output)
                if not isinstance(response, dict):
                    raise ValueError("AWS returned an invalid inventory response.")
                return response

            answer = call("cloudformation", "describe-stacks", "--stack-name", stack_arn)
            stack, = answer["Stacks"]
            resources = stack_resources(call, stack_arn)
            tracked = resource_ids(resources)
            status = stack["StackStatus"]
            # An early stack delete can fail on the policy still used by the runtime.
            # The customer must still be able to finish their approved server removal.
            boundary_delete_failed = for_removal and status == "DELETE_FAILED" and only_failed_stack_resource(
                resources, "RuntimeBoundary", "AWS::IAM::ManagedPolicy",
                deployment.get("runtime_permissions_boundary_arn"), STACK_READY)
            parameters = {row["ParameterKey"]: row["ParameterValue"] for row in stack.get("Parameters", [])}
            outputs = {row["OutputKey"]: row["OutputValue"] for row in stack.get("Outputs", [])}
            # DescribeStacks can omit outputs after deletion fails. Check the
            # installed attempt, bucket and endpoint against the same stack's
            # parameters and live resource records before reading its inventory.
            without_outputs = boundary_delete_failed and not outputs
            hostname, cidr = parameters.get("RuntimeHostname"), parameters.get("RuntimeVpcCidr")
            mode = parameters.get("RuntimeEndpointMode")
            expected_mode = ("private" if endpoint["mode"] == "private" else
                             "managed" if endpoint.get("managed_public_zone") else "byo")
            early = self.config.get("early_stack")
            if early:
                if (tracked.get("ManagedRuntimeZone") != ["AWS::Route53::HostedZone", early["managed_zone_id"]]
                        or not without_outputs and (outputs.get("RuntimeSelectionMode") != "plan"
                                                    or outputs.get("ManagedRuntimeZoneId") != early["managed_zone_id"])
                        or hostname != early["hostname"] or mode is not None):
                    raise ValueError("CloudFormation could not verify plan-selected runtime settings.")
                mode = expected_mode
            controller = tracked.get("Controller", (None, None))
            if (stack["StackId"] != stack_arn or answer.get("NextToken") or not (status in STACK_READY or boundary_delete_failed)
                    or not hostname or (not early and hostname != endpoint["hostname"])
                    or not cidr or cidr != deployment["vpc_cidr"] or mode != expected_mode
                    or controller[0] != "AWS::EC2::Instance" or not controller[1]
                    or tracked.get("StateBucket") != ["AWS::S3::Bucket", state["bucket"]]
                    or not tracked.get("ManagementVpc") or not tracked.get("ManagementSubnet")):
                raise ValueError("CloudFormation could not verify the inventory scope for this deployment.")
            if without_outputs:
                if parameters.get("SetupAttemptId") != self.config["pilot_id"]:
                    raise ValueError("CloudFormation could not verify the installed setup attempt.")
            elif (outputs.get("ControllerBootstrapRevision") != "pilot-controller-v2"
                    or outputs.get("Installation") != name or outputs.get("RuntimeHostname") != hostname
                    or outputs.get("RuntimeVpcCidr") != cidr or outputs.get("ControllerInstanceId") != controller[1]
                    or outputs.get("StateBucket") != state["bucket"]):
                raise ValueError("CloudFormation could not verify the inventory scope for this deployment.")
            if early:
                zone = endpoint.get("public_zone_id")
                hostname = endpoint["hostname"]
            else:
                if mode == "managed":
                    zone = endpoint.get("public_zone_id") if without_outputs else outputs.get("ManagedRuntimeZoneId")
                else:
                    zone = parameters.get("PublicZoneId")
            if mode != "private" and (not zone or zone != endpoint["public_zone_id"] or (
                    mode == "managed" and tracked.get("ManagedRuntimeZone") != ["AWS::Route53::HostedZone", zone])):
                raise ValueError("CloudFormation could not verify the runtime hosted zone.")
            dns = {"hostname": hostname, "zones": [zone]} if zone else None
            recorded = set()
            document = receipt if isinstance(receipt, dict) else read(receipt)
            instance_id = document["instance_id"]
            recovery = document.get("interrupted_launch")
            if instance_id is not None:
                recorded.add(("aws_instance", instance_id))
            if recovery:
                recorded.update((kind, identifier) for kind, ids in recovery["attachments"].items() for identifier in ids)
            # Only their ID still finds these if they lost their tags. Everything else is found through the network.
            record = self.network_record()[1]
            recorded.update(("aws_eip", identifier) for identifier in record.get("addresses", []))
            recorded.update((item["kind"], item["id"]) for item in record.get("network", [])
                            if item["kind"] in {"aws_eip", "aws_internet_gateway"})
            prefix = state["key"].rsplit("/", 1)[0] + "/"
            incomplete = None
            try:
                versions = backend_versions(call, state["bucket"], account, prefix=prefix)
                inspect_backend(call, state["bucket"], account, name, versions, recorded, early=bool(early),
                                reviewed_launch=recovery["reservation"] if recovery else None)
            except INVENTORY_ERRORS as error:
                incomplete = str(error) if type(error) is ValueError else "AWS backend versions could not be verified."
            attachments = assert_inventory_empty(call, name, hostname, cidr, tracked, recorded, dns,
                                                 stack_arn=stack_arn, before_stack_removal=True, incomplete=incomplete,
                                                 same_range_blocks=False)
            if backend_versions(call, state["bucket"], account, prefix=prefix) != versions:
                raise ValueError("The S3 backend changed during live fleet inventory.")
            return attachments

    def newest_waiting_check(self, frame, operation):
        """The latest owner request that a check starting now will answer. An older request can run it first."""
        if not hasattr(self, "inbox"):
            return None
        for path in sorted(self.inbox.glob(f"{operation.name}.reconcile-*.json"),
                           key=lambda path: (path.stat().st_mtime_ns, path.name), reverse=True):
            try:
                request = read_request(path, self.config)
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                continue  # The inbox loop rejects it.
            check = request["command"]["check_id"]
            answered = [operation / f"checked-{check}", operation / f"ack-{check}"]
            if hasattr(self, "results"):
                answered.append(self.results / f"{check}.json")
            if request["revision_sha256"] == frame["revision_sha256"] and not any(path.exists() for path in answered):
                return check
        return None

    def complete_approved_teardown(self, frame, operation, env=None):
        original = self.approved_teardown(operation)
        if not original:
            return None
        if (original["operation_id"], original["revision_sha256"]) != (frame["operation_id"], frame["revision_sha256"]):
            raise ValueError("teardown completion did not match the original approval")
        retry_path = operation / "verify-empty-retry.json"
        if any(time.time() < self.completion_retry(operation, command)["after"] for command in ("verify-empty", "teardown-complete")):
            return False

        asked = self.newest_waiting_check(frame, operation)

        def inconclusive(error, deleted=False):
            return self.defer_completion(frame, operation, "verify-empty", error, "verify_empty_inconclusive",
                                         teardown_finding(error, deleted), asked)

        receipt = operation / "receipt.json"
        recovery = read(receipt).get("interrupted_launch") if self.config.get("aws_transport") else None
        if recovery:
            dispatched = operation / "interrupted-teardown-dispatched.json"
            if not dispatched.exists():
                return None
            if read(dispatched) != digest(read(operation / "original-teardown.json")):
                raise ValueError("the interrupted teardown dispatch did not match its original approval")
        runtime_attachments = set()
        rechecking = env is None
        try:
            if rechecking:
                env = self.environment("teardown")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return inconclusive(error)
        if rechecking and self.config.get("aws_transport") and any(operation.glob("terraform-lock-*.json")):
            try:
                self.clear_terraform_lock(env)
            except INVENTORY_ERRORS as error:
                return inconclusive(error)
        if recovery:
            from interrupted_launch import discover

            try:
                state, managed = self.managed_state(env)
                if managed:
                    retry_path.unlink(missing_ok=True)
                    return None
                if (state["lineage"] not in {original["state_lineage"], None}
                        or state["serial"] < original["state_serial"]):
                    raise ValueError("Terraform state changed outside the approved removal.")
                active, live = discover(self, env, recovery["approval"], recovery["plan"])
                self.check_interrupted_instance(recovery, active, live, released=True)
                if live:
                    return None  # The approved orphan termination can still be retried.
            except INVENTORY_ERRORS as error:
                return inconclusive(error)
        try:
            # Recovery can have no state lineage or newer serial. Its state and
            # live inventory are verified independently of the pinned Runtime.
            if not recovery:
                self.runtime(env, "verify-empty", receipt)
        except subprocess.CalledProcessError as error:
            if error.returncode == 1:
                # The pinned Runtime validates the bound receipt before making either of these reports.
                detail = (error.stderr or "").strip()
                if unchecked := UncheckedKinds.find(detail):
                    return inconclusive(unchecked)
                if detail == "Terraform still tracks resources in this deployment.":
                    retry_path.unlink(missing_ok=True)
                    return None
                if detail == "Expected a post-destroy state with the same lineage and a newer serial.":
                    try:
                        state = json.loads(self.terraform(env, "state", "pull"))
                        if (state["lineage"] == original["state_lineage"] and state["serial"] >= original["state_serial"]
                                and any(row["mode"] == "managed" and row["instances"] for row in state["resources"])):
                            retry_path.unlink(missing_ok=True)
                            return None
                    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as state_error:
                        return inconclusive(state_error)
                try:
                    inventory = json.loads(error.stdout or "null")
                except ValueError:
                    inventory = None
                if (isinstance(inventory, dict) and inventory.get("empty") is False
                        and isinstance(inventory.get("remaining"), list) and inventory["remaining"]):
                    remaining = inventory["remaining"]
                    if (inventory.get("deployment") == self.config["deployment"]["name"]
                            and all(isinstance(item, str) and re.fullmatch(r"(?:vol|eni)-[a-f0-9]{8,17}", item)
                                    for item in remaining)):
                        # The Runtime counts tagged controller attachments too. The
                        # live check must identify each one as delete-on-termination.
                        runtime_attachments = set(remaining)
                    elif inventory.get("deployment") == self.config["deployment"]["name"]:
                        # Terraform tracks nothing at this point, so another plan can't
                        # remove these. Report them and keep checking until they are gone.
                        return inconclusive(RemainingResources("Runtime found remaining resources.", map(str, remaining)))
            if not runtime_attachments:
                return inconclusive(error)
        except (OSError, subprocess.SubprocessError) as error:
            return inconclusive(error)
        try:
            attachments = self.verify_teardown_inventory(env, receipt)
            if runtime_attachments and not runtime_attachments <= {identifier for _, identifier in attachments}:
                raise ValueError("Runtime reported a volume or interface that live inventory could not verify as a controller attachment.")
        except INVENTORY_ERRORS as error:
            return inconclusive(error, deleted=True)
        retry_path.unlink(missing_ok=True)
        prior = self.current or {}
        if (prior.get("phase"), prior.get("operation_id"), prior.get("revision_sha256")) != (
                "empty", frame["operation_id"], frame["revision_sha256"]):
            exact = read(operation / "original-teardown.json")
            try:
                self.hook("teardown-complete", self.teardown_handoff(operation, receipt, exact))
                if self.config.get("aws_transport"):
                    transport = self.aws_transport({"AWS_PROFILE": "teardown"})
                    if recovery:
                        transport.release_launch(read(receipt)["instance_id"], reviewed=recovery["reservation"])
                    else:
                        transport.release_launch(read(receipt)["instance_id"])
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                return self.defer_completion(frame, operation, "teardown-complete", error, "host_revocation_unconfirmed")
        (operation / "teardown-complete-retry.json").unlink(missing_ok=True)
        if self.config.get("aws_transport") and (launch := self.latest_unfinished_apply()):
            write(launch[0] / "interrupted-launch-removed.json", operation.name)
        if self.config.get("aws_transport"):
            self.network_record()[0].unlink(missing_ok=True)
        self.emit(frame, "empty", inventory_verified=True)
        if self.config.get("sandbox_internet_toggle") is True:
            self.stop_internet_recovery()
        return True

    def remember_extra_slot(self, progress):
        """The extra server's slot, once the setup that has it was checked. Without this file nothing can start."""
        if not self.config.get("extra_server"):
            return
        path = self.private / EXTRA_SLOT
        if progress["phase"] == "empty":
            path.unlink(missing_ok=True)
        handoff = self.private / progress["operation_id"] / "handoff.json"
        if progress["phase"] == "verified" and handoff.is_file():
            checked = read(handoff)
            if checked.get("extra_server"):
                write(path, {"slot": checked["extra_server"], "network": checked["network"],
                             "main_instance_id": checked["host"]["instance_id"]})

    def check_extra_server(self, *, switch_off=False):
        """An extra server uses this setup's network. It has to end the normal way before the setup can go."""
        if not self.config.get("extra_server"):
            return
        from automatic_capacity import Ledger
        from automatic_capacity_plan import MAX_VALUE

        ledger = Ledger(self.private / EXTRA_JOURNAL, read(EXTRA_CONFIG)["scope"])
        status = ledger.disable(MAX_VALUE) if switch_off else ledger.status()
        if status["state"] != "off" or status["server"] or status["unknown_servers"]:
            from aws_guard import GuardDenied

            raise GuardDenied("teardown_drain", "Automatic extra servers are still on, or an extra server is still there. "
                              "Turn them off and wait until the extra server has ended. Then prepare the server removal again.")

    def remember_verified_apply(self, progress):
        if not self.config.get("sandbox_backup") or progress["phase"] != "verified":
            return
        operation = self.private / progress["operation_id"]
        if not (operation / "handoff.json").is_file() or not (operation / "dispatch.json").is_file():
            return
        checkpoint = operation / "verified-apply.json"
        if not checkpoint.exists() or read(checkpoint)["sequence"] < progress["sequence"]:
            write(checkpoint, {key: value for key, value in progress.items() if key != "check_id"})

    def reconcile_backup(self, frame, operation):
        from guided_backup import backups_on

        check = str(uuid.UUID(frame["command"]["check_id"]))
        pending = self.results / f"{check}.json"
        if pending.exists() or (operation / f"ack-{check}").exists():
            return True
        exact = read(operation / "prepared.json")
        manifest = json.loads(exact)
        approval = digest(exact)
        if (manifest["action"] != "apply" or manifest["operation_id"] != operation.name
                or manifest["revision_sha256"] != frame["revision_sha256"]
                or read(operation / "dispatch.json") != approval):
            raise ValueError("backup check does not match the dispatched apply")
        checkpoint = operation / "verified-apply.json"
        current = self.current
        same_apply = current and current["operation_id"] == operation.name
        after_internet = operation.name == internet_apply_source(self.private, current)
        if checkpoint.exists():
            prior = read(checkpoint)
        elif same_apply and current["phase"] == "verified":
            prior = current
        elif after_internet:
            # Controllers upgraded after an internet change may still have the
            # original verification snapshot and acknowledged backup checks.
            prior = read(self.base / "verifying.json")
            if prior["phase"] != "verifying" or read(operation / "verify-progress.json").get("smoke") is not True:
                raise ValueError("missing verified apply checkpoint")
            prior = {**prior, "phase": "verified",
                     "sequence": prior["sequence"] + 1 + sum(1 for _ in operation.glob("ack-*"))}
        else:
            raise ValueError("missing verified apply checkpoint")
        if (prior["operation_id"] != operation.name or prior["revision_sha256"] != frame["revision_sha256"]
                or prior["phase"] != "verified"):
            raise ValueError("backup check does not match the verified apply")
        status, reason = "not_checked", None
        if backups_on(self.config.get("sandbox_backup")) and (same_apply and current["phase"] == "verified" or after_internet):
            try:
                handoff = operation / "handoff.json"
                if read(handoff).get("manifest_sha256") == approval:
                    result = self.hook("backup-recheck", handoff)
                    status = result.get("backup_check", status)
                    reason = result.get("backup_reason")
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                pass
        if not backup_progress_fields(status, reason):
            status, reason = "not_checked", None
        sequence = max(prior["sequence"], current["sequence"] if same_apply else 0) + 1
        result = {"operation_id": operation.name, "revision_sha256": frame["revision_sha256"],
                  "sequence": sequence, "phase": "verified", "check_id": check,
                  "reconcile_id": check, "manifest_sha256": approval, **backup_progress_fields(status, reason)}
        write(pending, result, mode=0o640, group=self.group)
        self.remember_verified_apply(result)
        if same_apply and current["phase"] == "verified":
            self.save_progress({key: value for key, value in result.items() if key != "check_id"})
        return True

    def reconcile(self, frame, operation):
        exact = read(operation / "prepared.json")
        manifest = json.loads(exact)
        if manifest["action"] == "teardown":
            return self.complete_approved_teardown(frame, operation)
        dispatch = operation / "dispatch.json"
        if not dispatch.exists():
            write(operation / "execute-cancelled.json", digest(exact))
            self.emit(frame, "execution_not_started", reconcile_manifest=exact)
            return True
        if read(dispatch) != digest(exact):
            raise ValueError("dispatch receipt did not match the prepared apply")
        if self.config.get("aws_transport") and not (operation / "handoff.json").exists():
            completed = operation / "apply-complete.json"
            if not completed.exists() or read(completed) != digest(exact):
                self.emit(frame, "recovery_required")
                return True
        handoff = self.capture_handoff(self.environment("plan"), operation, operation / "deployment.tfvars.json")
        self.emit(frame, "verifying", reconcile_manifest=exact)
        self.verify_host(frame, handoff, "verify-enrollment")

    def superseded(self, operation):
        """Whether this operation was already current here. A folder alone can be left by a crash before that."""
        return any((operation / name).exists() for name in ("superseded.json", "dispatch.json", "original-teardown.json"))

    def reviewed_after(self, prior, revision):
        try:
            return json.loads(read(self.private / prior["operation_id"] / "prepared.json")).get("revision", 0) > revision
        except FileNotFoundError:
            return False

    def report_busy(self, prior):
        """Tell the customer why a new request waits. Console repeats it, so the message ends soon after the wait does."""
        denial = self.private / "aws-guard-denial.json"
        last = read(denial) if denial.exists() else {}
        if not self.config.get("aws_guard") or last.get("operation_id") == prior["operation_id"] and last["code"] != "busy":
            return
        write(denial, {"code": "busy", "operation_id": prior["operation_id"], "until": time.time() + 180,
                       "message": "This stack already has a server. Remove it before launching another."
                       if prior["phase"] in {"verifying", "verified"} else
                       "The manager has not finished an earlier request. Finish or approve that one first."})

    def busy_for_prepare(self, prior, frame=None):
        if not prior:
            return False
        if (getattr(self, "config", {}).get("early_stack") and frame
                and frame["command"].get("action") == "apply" and frame["operation_id"] != prior["operation_id"]
                and prior["phase"] in {"prepared", "verifying", "verified", "quarantined", "recovery_required"}):
            try:
                revision = json.loads(frame["command"]["revision_json"])
            except (KeyError, TypeError, ValueError, RecursionError):
                revision = None
            if isinstance(revision, dict) and "sandbox_internet_change" not in revision:
                if (prior["phase"] in {"prepared", "verifying", "verified"}
                        and (self.private / prior["operation_id"] / "dispatch.json").exists()):
                    return True
                if prior["phase"] == "prepared" and prior.get("manifest"):
                    prepared = json.loads(prior["manifest"])
                    if prepared.get("format") == FORMAT and prepared.get("action") == "apply":
                        # The gate serializes inbox processing and persists progress
                        # before preparing the replacement. Execute still matches
                        # that operation ID and ignores a superseded approval.
                        return False
        if prior["phase"] not in ACTIVE:
            return False
        if prior["phase"] == "prepared" and prior.get("manifest"):
            manifest = json.loads(prior["manifest"])
            if manifest.get("format") == "paperplanes.sandbox-internet.v1":
                if frame and manifest["enabled"] and frame["command"].get("action") == "apply":
                    try:
                        replacement = json.loads(frame["command"]["revision_json"])["sandbox_internet_change"]
                        if replacement["enabled"] is False and replacement["source_operation"] == manifest["source_operation"]:
                            # A new Off can be prepared while an older On awaits approval.
                            # Its own execute still requires the exact owner-approved manifest.
                            return False
                    except (KeyError, TypeError, ValueError, RecursionError):
                        pass
                return manifest["expires_at_ms"] > time.time() * 1000
        return True

    def step(self, frame):
        operation = self.private / frame["operation_id"]
        command = frame["command"]
        kind = command["kind"]
        prior = self.current
        recovery_prepare = kind == "prepare" and command.get("recovery") is True
        durable_result = kind == "reconcile" and command.get("durable_result") is True
        if durable_result and command.get("backup_recheck") is True:
            try:
                return self.reconcile_backup(frame, operation)
            except OSError as error:
                if not isinstance(error, FileNotFoundError):
                    raise
            except (KeyError, TypeError, ValueError):
                pass
            print(encoded({"operation_id": frame["operation_id"], "command": "backup-recheck",
                           "failure": "saved_apply_unavailable"}), flush=True)
            return True
        if kind == "prepare":
            if (not recovery_prepare and operation.exists()
                    and (prior and prior["operation_id"] == frame["operation_id"] or any(operation.iterdir()))):
                # Console repeats this request until it sees progress. An empty folder is left by a crash before that.
                return True
            if not recovery_prepare and self.busy_for_prepare(prior, frame):
                self.report_busy(prior)
                return True
            if recovery_prepare and command["action"] == "teardown" and prior and (
                    prior["phase"] == "empty" if prior["operation_id"] == frame["operation_id"]
                    else self.superseded(operation) or self.reviewed_after(prior, command["revision"])):
                # A queued retry must not replace a newer operation's progress. Without either proof,
                # this disk was restored, lost the removal, or stopped before it recorded the removal.
                return True
            if not operation.exists():
                operation.mkdir(mode=0o700)
        elif not prior or prior["operation_id"] != frame["operation_id"] or prior["revision_sha256"] != frame["revision_sha256"]:
            return True
        try:
            if kind == "prepare":
                if recovery_prepare and command["action"] == "teardown":
                    complete = self.complete_approved_teardown(frame, operation)
                    if complete is not None:
                        return complete
                if not recovery_prepare:
                    self.emit(frame, "preparing")
                return self.prepare(frame, operation) is not False
            elif kind == "execute" and prior["phase"] in {"prepared", "waiting_for_confirmation", "recovery_required"}:
                return self.execute(frame, operation)
            elif kind == "reconcile" and (durable_result or prior["phase"] in ACTIVE | {"prepared", "quarantined", "recovery_required"}):
                check = str(uuid.UUID(command["check_id"]))
                done = operation / f"checked-{check}"
                if durable_result:
                    if (operation / f"ack-{check}").exists():
                        return True
                    pending = self.results / f"{check}.json"
                    if pending.exists():
                        result = read(pending)
                        if result["phase"] != "empty" or self.empty_result_snapshotted(pending, result):
                            return True
                        pending.unlink(missing_ok=True)
                if not durable_result and done.exists():
                    return True
                if prior["phase"] == "empty":
                    complete = self.complete_approved_teardown(frame, operation)
                    if complete is not None:
                        return complete
                    self.emit(frame, "recovery_required", reason="verify_empty_inconclusive")
                    return True
                if prior["phase"] in {"prepared", "applying", "verifying", "quarantined", "recovery_required"} and self.reconcile(frame, operation) is False:
                    return False
                if self.current is prior:
                    self.emit(frame, prior["phase"], prior.get("manifest"))
                if not durable_result:
                    write(done, True)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            if durable_result and (self.results / f"{command['check_id']}.json").exists():
                # Restart from the already committed result if saving its snapshot failed.
                raise
            tool = Path(error.cmd[0]).name if isinstance(error, subprocess.CalledProcessError) else None
            if self.config.get("aws_guard"):
                from aws_guard import GuardDenied

                if isinstance(error, GuardDenied):
                    denial = self.private / "aws-guard-denial.json"
                    previous = read(denial) if denial.exists() else {}
                    if (error.code in {"recovery_identity", "terraform_lock"}
                            or previous.get("operation_id") != frame["operation_id"] or not previous.get("action")):
                        write(denial, {"code": error.code, "message": str(error),
                                       "operation_id": frame["operation_id"], "removal": command.get("action") == "teardown"})
                elif kind == "prepare" and command["action"] == "teardown":
                    denial = self.private / "aws-guard-denial.json"
                    previous = read(denial) if denial.exists() else {}
                    if previous.get("operation_id") != frame["operation_id"]:
                        write(denial, {"code": "teardown_prepare", "operation_id": frame["operation_id"], "removal": True,
                                       "message": "The manager could not prepare the AWS removal plan. "
                                                  "Check the manager service log, then try again."})
            detail = str(error) if getattr(error, "code", None) in {"recovery_identity", "terraform_lock", "teardown_drain"} else None
            print(encoded({"operation_id": frame["operation_id"], "command": kind,
                           "failure": type(error).__name__, "tool": tool} | ({"detail": detail} if detail else {})), flush=True)
            if isinstance(error, SandboxInternetCheckError):
                self.emit(frame, "recovery_required", reason=error.code)
            else:
                self.emit(frame, "quarantined" if self.current and self.current["phase"] == "applying" else "recovery_required",
                          reason=error.code if isinstance(error, HostOperationsSetupError) else None)
        return True

    def validate_acknowledgment(self, path, frame):
        if (not isinstance(frame, dict) or not isinstance(frame.get("check_id"), str)
                or not isinstance(frame.get("operation_id"), str) or type(frame.get("sequence")) is not int
                or frame["sequence"] <= 0 or not re.fullmatch(r"[a-f0-9]{64}", frame["revision_sha256"])):
            raise ValueError("invalid fleet acknowledgment")
        if (frame["type"] != "fleet.operation.reconcile.ack" or path.name != f"ack-{frame['check_id']}.json"
                or str(uuid.UUID(frame["check_id"])) != frame["check_id"]
                or str(uuid.UUID(frame["operation_id"])) != frame["operation_id"]
                or frame["account_id"] != self.config["account_id"] or frame["pilot_id"] != self.config["pilot_id"]):
            raise ValueError("acknowledgment does not match the local installation")

    def acknowledge_result(self, frame):
        check, operation = (frame[key] for key in ("check_id", "operation_id"))
        pending = self.results / f"{check}.json"
        if not pending.exists():
            return True
        result = read(pending)
        if any(result[key] != frame[key] for key in ("operation_id", "revision_sha256", "sequence", "check_id")):
            return False
        self.remember_verified_apply(result)
        write(self.private / operation / f"ack-{check}", True)
        pending.unlink(missing_ok=True)
        pending.with_suffix(".snapshot").unlink(missing_ok=True)
        return True

    def process_inbox(self, path):
        acknowledgment = path.name.startswith("ack-")
        try:
            frame = read(path)
            if acknowledgment:
                self.validate_acknowledgment(path, frame)
            else:
                validate_request(path, self.config, frame)
        except FileNotFoundError:
            return
        except OSError as error:
            if error.errno != errno.ELOOP:
                raise
        except (ValueError, KeyError, TypeError, RecursionError):
            pass
        else:
            consumed = self.acknowledge_result(frame) if acknowledgment else self.step(frame)
            if consumed:
                path.unlink(missing_ok=True)
            if consumed or not acknowledgment:
                return
        rejected = self.private / "rejected"
        rejected.mkdir(mode=0o700, exist_ok=True)
        os.replace(path, rejected / f"{uuid.uuid4()}.json")

    def resume_verifying(self):
        if not self.current:
            return
        phase = self.current["phase"]
        operation = self.private / self.current["operation_id"]
        if phase in {"verifying", "recovery_required", "quarantined"} and (operation / "internet-dispatch.json").exists():
            try:
                self.internet_work(self.current, operation, read(operation / "prepared.json"), replace=phase == "verifying")
                self.recover_internet()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                self.emit(self.current, "recovery_required")
            return
        if phase != "verifying":
            return
        handoff = operation / "handoff.json"
        if not handoff.exists():
            self.emit(self.current, "recovery_required")
            return
        try:
            prepared = operation / "prepared.json"
            if prepared.exists():
                exact = read(prepared)
                saved = read(handoff)
                if saved.get("manifest_sha256") == digest(prepared.read_bytes()):
                    if read(operation / "dispatch.json") != digest(exact):
                        raise ValueError("saved handoff did not match the approved apply")
                    write(handoff, {**saved, "manifest_sha256": digest(exact), "revision": json.loads(exact)["revision"]})
            self.verify_host(self.current, handoff, "verify-enrollment")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            self.emit(self.current, "recovery_required",
                      reason=error.code if isinstance(error, (HostOperationsSetupError, SandboxInternetCheckError)) else None)

    def resume_applying(self):
        operation = self.private / self.current["operation_id"]
        try:
            if (operation / "internet-dispatch.json").exists():
                self.emit(self.current, "verifying")
                return
            if not (operation / "handoff.json").exists():
                completed = operation / "apply-complete.json"
                exact = read(operation / "prepared.json")
                if not completed.exists() or read(completed) != digest(exact):
                    raise ValueError("saved apply completion is unavailable")
                self.capture_handoff(self.environment("plan"), operation, operation / "deployment.tfvars.json")
            self.emit(self.current, "verifying")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            self.emit(self.current, "recovery_required")

    def serve(self):
        if self.config.get("aws_transport"):
            from aws_guard import AwsGuard

            audit = AwsGuard(self.config, self.private, "controller")
            threading.Thread(target=audit.replay, daemon=True).start()
        if self.current and self.current["phase"] == "applying":
            self.resume_applying()
        elif self.current and self.current["phase"] in {"preparing", "destroying"}:
            self.emit(self.current, "recovery_required")
        self.resume_verifying()
        while True:
            if self.current and self.current["phase"] in {"prepared", "waiting_for_confirmation"}:
                operation = self.private / self.current["operation_id"]
                if json.loads(read(operation / "prepared.json"))["expires_at_ms"] <= time.time() * 1000:
                    self.emit(self.current, "recovery_required")
            for path in sorted(self.inbox.glob("*.json")):
                self.process_inbox(path)
            self.recover_internet()
            time.sleep(2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--review-teardown", type=uuid.UUID)
    parser.add_argument("--acknowledge-audit-event", type=uuid.UUID)
    parser.add_argument("--audit-phase", choices=("intent", "result", "denial"))
    args = parser.parse_args()
    os.umask(0o077)
    if args.acknowledge_audit_event or args.audit_phase:
        if not args.acknowledge_audit_event or not args.audit_phase or args.review_teardown:
            parser.error("supply the audit event UUID and phase independently of teardown commands")
        from aws_guard import AwsGuard

        try:
            audit = AwsGuard(read(args.config), STATE / "private", "controller")
            print(audit.acknowledge_audit(args.acknowledge_audit_event, args.audit_phase))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        raise SystemExit(0)
    if args.review_teardown:
        operation = STATE / "private" / str(args.review_teardown)
        manifest = read(operation / "prepared.json")
        if json.loads(manifest)["action"] != "teardown":
            parser.error("expected a prepared teardown manifest")
        print(json.dumps(json.loads(manifest), indent=2))
        print(digest(manifest))
        raise SystemExit(0)
    with (STATE / "private/gate.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        Gate(read(args.config)).serve()
