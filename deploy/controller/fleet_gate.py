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
import sys
import tarfile
import tempfile
import threading
import time
import uuid

from cleanup_inventory import (
    INVENTORY_ERRORS, RemainingResources, assert_inventory_empty, backend_versions, inspect_backend, resource_ids, stack_resources,
)

STATE = Path("/var/lib/paperplanes-fleet-ops")
CONFIG = Path("/etc/pilot/fleet-gate.json")
PILOT = "/usr/local/bin/pilot"
LIMIT = 256 * 1024
FORMAT = "paperplanes.fleet.execution.v1"
FLEET_FORMAT = "paperplanes.fleet.execution.v2"
NETWORK_MODE = "new-vpc"
SANDBOX_INTERNET_MAX_SLOTS = 100
ACTIVE = {"preparing", "prepared", "waiting_for_confirmation", "applying", "destroying"}


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


def listed(items, limit=5):
    items = [str(item)[:140] for item in items]
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


def teardown_finding(error, deleted):
    """Say what a teardown check found, for the diagnostics that Console shows the owner."""
    if not deleted and not isinstance(error, RemainingResources):
        return "unverified", "The check that AWS deleted every resource in the plan did not finish."
    detail = "AWS deleted every resource in the plan." if deleted else "The removal in AWS is not complete."
    remaining, unavailable, unattributed = (error.remaining, error.unavailable, error.unattributed) if isinstance(
        error, RemainingResources) else ((), (), ())
    # Put the network and what to do about it first. Long lists get cut.
    unattributed = sorted(unattributed, key=lambda item: not item.startswith("vpc-"))
    if unattributed:
        detail += (f" Might be from this server: {listed(unattributed)}. This network uses the server's address range, and the "
                   "server's records don't show who created it. Check it in AWS before deleting anything. If it belongs to "
                   "something else, contact Paperplanes support.")
    if remaining:
        detail += f" Still in AWS: {listed(remaining)}."
    if unavailable:
        detail += f" Some checks for anything left behind did not finish: {listed(unavailable)}."
    if not remaining and not unavailable and not unattributed:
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
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError("expected a regular file")
        data = file.read(limit + 1)
    if len(data.encode()) > limit:
        raise ValueError("document too large")
    return json.loads(data, object_pairs_hook=strict_object)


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
    return "apply_failed"


def read_request(path, config):
    frame = read(path)
    operation = str(uuid.UUID(frame["operation_id"]))
    command = frame["command"]
    suffix = command["kind"]
    if suffix == "reconcile":
        suffix += "-" + str(uuid.UUID(str(command["check_id"])))
    if (frame["type"] != "fleet.operation.request" or frame["account_id"] != config["account_id"]
            or frame["operation_id"] != operation
            or frame["pilot_id"] != config["pilot_id"]
            or path.name != f"{operation}.{suffix}.json"
            or not re.fullmatch(r"[a-f0-9]{64}", frame["revision_sha256"])):
        raise ValueError("request does not match the local installation")
    return frame


def recorded_fleet_membership(private):
    path = private / "fleet-membership.json"
    if not path.exists():
        return None
    membership = read(path)
    operation = private / str(uuid.UUID(membership["operation_id"]))
    exact = read(operation / "prepared.json")
    if (digest(exact) != membership["approval"] or read(operation / "removal-dispatch.json") != membership["approval"]
            or read(operation / "removal-complete.json")["approval"] != membership["approval"]):
        raise ValueError("fleet membership is missing its completed removal approval")
    active = read(operation / "reduced.tfvars.json")["deployment"]["fleet_active_nodes"]
    if active != membership["active_nodes"]:
        raise ValueError("the recorded fleet membership changed")
    return active


def deployment_for(revision, config):
    host, endpoint, network = (revision[key] for key in ("host", "endpoint", "network"))
    local = config["deployment"].copy()
    aws = revision["aws"]
    purchase = {"on-demand": "on-demand", "spot": "spot"}.get(host["market"])
    expected = (aws["aws_account_id"], host["region"], host["instance"], purchase, host["count"],
                host["zones"], endpoint["mode"])
    actual = (local["account_id"], local["region"], local["instance_type"], local["purchase"],
              local["host_count"], local["availability_zones"], local["endpoint"]["mode"])
    capacity = local["max_sandboxes"]
    if local.get("contract_version") == 2:
        from fleet_launch import ordered_nodes

        nodes = ordered_nodes(local)
        if host.get("nodes") != nodes:
            raise ValueError("reviewed node inventory differs from the pinned fleet")
        capacity = sum(node["max_sandboxes"] for node in nodes)
    elif "nodes" in host:
        raise ValueError("this installation uses the single-host contract")
    if (expected != actual or aws["stack_arn"] != config["stack_arn"] or revision["blockers"]
            or not revision["awsChecksConfirmed"] or not endpoint["clientReachable"]
            or any(mapping["imageDigest"] != local["build_digest"] or mapping["profile"] != config["profile_ref"]
                   for mapping in revision["mappings"])
            or sum(mapping["peak"] for mapping in revision["mappings"]) > capacity
            or not revision["mappings"]):
        raise ValueError("reviewed revision and locally pinned deployment differ")
    if host["type"] != {"metal": "bare-metal", "nested": "nested"}.get(local["virtualization"]):
        raise ValueError("virtualization mode differs")
    egress = network["egress"]
    if (network["mode"] != NETWORK_MODE or egress not in {"nat", "nat-with-sandbox-internet"}
            or network["vpcCidr"] != local.get("vpc_cidr") or local.get("existing_network")):
        raise ValueError("this gate supports a new VPC with NAT")
    internet_size_allowed = (all(node["max_sandboxes"] <= SANDBOX_INTERNET_MAX_SLOTS for node in nodes)
                             if local.get("contract_version") == 2 else local["max_sandboxes"] <= SANDBOX_INTERNET_MAX_SLOTS)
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


def includes_bare_metal(deployment):
    if deployment.get("contract_version") == 2:
        from fleet_launch import ordered_nodes

        return any(node["virtualization"] == "metal" for node in ordered_nodes(deployment))
    return deployment["virtualization"] == "metal"


class Gate:
    def __init__(self, config, base=STATE, *, verify_paths=True, caller=None, urgent_off=False):
        self.config = config
        self.caller = caller
        self.urgent_off = urgent_off
        self.base = base
        self.private = base / "private"
        self.inbox = base / "inbox"
        self.results = base / "reconcile-results"
        self.progress = base / ("internet-off-progress.json" if urgent_off else "progress.json")
        self.group = self.inbox.stat().st_gid
        if urgent_off:
            self.off_progress = base / "internet-off-progress"
            self.off_progress.mkdir(mode=0o750, exist_ok=True)
            os.chown(self.off_progress, -1, self.group)
            self.off_progress.chmod(0o750)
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
        for path in (() if urgent_off else self.results.glob("*.json")):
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
        operation = self.private / progress["operation_id"]
        if operation.is_dir():
            write(operation / "progress.json", progress)
        write(self.progress, progress, mode=0o640, group=self.group)
        if getattr(self, "urgent_off", False) and (scope := operation / "internet-off-host.json").exists():
            host = str(uuid.UUID(read(scope)))
            write(self.off_progress / f"{host}.json", progress, mode=0o640, group=self.group)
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
        if getattr(self, "urgent_off", False):
            return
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

    def emit(self, frame, phase, manifest=None, *, reason=None, reconcile_manifest=None, inventory_verified=False):
        if phase == "empty" and not inventory_verified:
            raise ValueError("A fleet can report empty only after live inventory verification.")
        prior = self.current
        if getattr(self, "urgent_off", False):
            saved = self.private / frame["operation_id"] / "progress.json"
            if saved.exists():
                prior = read(saved)
        seq = prior["sequence"] + 1 if prior and prior["operation_id"] == frame["operation_id"] else 1
        progress = {"operation_id": frame["operation_id"], "revision_sha256": frame["revision_sha256"],
                    "sequence": seq, "phase": phase}
        if manifest is not None:
            progress["manifest"] = manifest
        if reason is not None:
            progress["reason"] = reason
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
        if phase in {"applying", "destroying", "verifying"} and not getattr(self, "urgent_off", False):
            write(self.base / f"{phase}.json", progress, mode=0o640, group=self.group)
        if (phase == "preparing" and command.get("action") == "apply"
                and not getattr(self, "urgent_off", False)):
            # The following progress write syncs the checkpoint's final name too.
            publish_progress_attachment(self.base / "preparing.json", progress, self.group)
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

    def scoped_command(self, *command):
        if not self.config.get("aws_transport"):
            return list(command)
        from aws_transport import isolated_command

        return isolated_command(command)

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

    def runtime(self, env, *args):
        applying = args[0] in {"apply-approved", "apply-fleet-retry"}
        output = {"stderr": subprocess.PIPE} if applying or args[0] == "verify-empty" else {}
        deployment = self.config.get("deployment", {})
        metal_apply = applying and includes_bare_metal(deployment)
        script = Path(__file__).with_name("provisioner_summary.py") if (
            self.config.get("aws_guard") and args[0] == "summary" and deployment.get("contract_version") != 2) else "../deployment.py"
        with self.guarded_env(env) as scoped:
            try:
                return run(*self.scoped_command(self.config.get("python", "python3"), script, "--profile", env["AWS_PROFILE"], *map(str, args)),
                           cwd=self.root, env=scoped, timeout=2700 if metal_apply else 1800, **output)
            except subprocess.CalledProcessError as error:
                if applying:
                    print(encoded({"operation_id": self.current["operation_id"],
                                   "terraform_failure": terraform_apply_failure(error.stderr)}), flush=True)
                raise

    def terraform(self, env, *args):
        with self.guarded_env(env) as scoped:
            return run(*self.scoped_command("terraform", *args), cwd=self.root, env=scoped)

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
            run(self.config["host_helper"], "teardown-fence-release", str(fence), timeout=120)

    def runtime_with_fence_renew(self, operation, *args, host_gone=False, **kwargs):
        if host_gone:
            return self.runtime(*args, **kwargs)
        stop = threading.Event()
        fence = operation / "teardown-fence.json"

        def renew():
            while not stop.wait(45):
                try:
                    run(self.config["host_helper"], "teardown-fence-renew", str(fence), timeout=120)
                except subprocess.SubprocessError:
                    pass

        worker = threading.Thread(target=renew, daemon=True)
        worker.start()
        try:
            return self.runtime(*args, **kwargs)
        finally:
            stop.set()
            worker.join(timeout=5)

    def hook(self, action, path):
        """The independently installed helper owns private host access and protection checks."""
        environment = None
        if self.config.get("aws_guard"):
            caller = path.parent.name if action == "internet-close" else self.aws_caller()
            environment = {**os.environ, "PPR_FLEET_CALLER": caller}
        command = [self.config["host_helper"], action, str(path)]
        if self.config.get("bundled_module"):
            command.insert(0, self.config["python"])
        timeout = {"internet-apply": 600, "internet-close": 10}.get(action, 900)
        if action in {"enroll-and-verify", "verify-enrollment"}:
            timeout = 3600 if includes_bare_metal(self.config["deployment"]) else 1800
        result = json.loads(run(*command, **({"env": environment} if environment else {}), timeout=timeout))
        if action == "internet-close" and result.get("superseded") is True:
            return result
        if result.get("verified") is not True:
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
        allowed = {(target["address"], target["id"]) for target in original["delete_targets"]}
        if (any(original[key] != candidate[key] for key in fields)
                or ("host_instance_id" in original and ("host_instance_id" not in candidate or
                                                        original["host_instance_id"] != candidate["host_instance_id"]))
                or candidate["state_serial"] < original["state_serial"]
                or any((target["address"], target["id"]) not in allowed for target in candidate["delete_targets"])):
            raise ValueError("residual plan did not match the original approved teardown")

    def internet_node(self, host_id):
        if self.config["deployment"].get("contract_version") == 2:
            from fleet_launch import ordered_nodes

            node = next((node for node in ordered_nodes(self.config["deployment"]) if node["host_id"] == host_id), None)
            active = self.active_fleet()
            if node and node["max_sandboxes"] <= SANDBOX_INTERNET_MAX_SLOTS and (active is None or node["node_id"] in active):
                return node["node_id"]
        elif host_id == self.config["host_id"] and self.config["deployment"]["max_sandboxes"] <= SANDBOX_INTERNET_MAX_SLOTS:
            return None
        raise ValueError("settings require a compatible approved node")

    def internet_plan(self, frame, operation, revision):
        settings = revision["sandbox_internet_change"]
        source = str(uuid.UUID(settings["source_operation"]))
        expires = settings["expires_at_ms"]
        host_id = settings.get("host_id", self.config["host_id"])
        node = self.internet_node(host_id)
        original = self.private / source
        if node:
            original /= node
        handoff = read(original / "handoff.json")
        if (self.config.get("sandbox_internet_toggle") is not True
                or set(revision) != {"sandbox_internet_change"}
                or type(settings["enabled"]) is not bool or type(expires) is not int
                or not time.time() * 1000 < expires <= time.time() * 1000 + 300_000
                or handoff["pilot_host_id"] != host_id
                or handoff.get("node_id") != node
                or handoff["network"].get("managed_guest_egress") is not True
                or read(original / "verify-progress.json").get("smoke") is not True):
            raise ValueError("settings require a verified compatible installation")
        exact = encoded({
            "format": "paperplanes.sandbox-internet.v1", "action": "apply",
            "account_id": frame["account_id"], "pilot_id": frame["pilot_id"],
            "operation_id": frame["operation_id"], "revision_sha256": frame["revision_sha256"],
            "host_id": host_id, "source_operation": source,
            "enabled": settings["enabled"], "expires_at_ms": expires,
        })
        write(operation / "prepared.json", exact)
        if getattr(self, "urgent_off", False):
            write(operation / "internet-off-host.json", host_id)
        self.emit(frame, "prepared", exact)
        return True

    def internet_work(self, frame, operation, exact, *, replace=True):
        manifest = json.loads(exact)
        if (self.config.get("sandbox_internet_toggle") is not True
                or manifest["revision_sha256"] != frame["revision_sha256"]
                or manifest["operation_id"] != operation.name
                or read(operation / "internet-dispatch.json") != digest(exact)):
            raise ValueError("settings execution did not match its approval")
        directory = self.private / str(uuid.UUID(manifest["source_operation"]))
        node = self.internet_node(manifest["host_id"])
        if node:
            directory /= node
        journal = directory / "internet-work.json"
        with journal.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            previous = read(journal) if journal.exists() else None
            if previous and (previous["operation_id"] == operation.name or not replace):
                return journal, previous
            generation = previous["generation"] + 1 if previous else 1
            work = {"operation_id": operation.name, "revision_sha256": manifest["revision_sha256"],
                    "enabled": manifest["enabled"], "generation": generation, "attempts": 0, "after": 0}
            write(operation / "internet-request.json", {**manifest, "manifest_sha256": digest(exact), "generation": generation})
            write(journal, work)
            return journal, work

    @staticmethod
    def save_internet_work(journal, work):
        with journal.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            current = read(journal)
            if (current["operation_id"], current["generation"]) != (work["operation_id"], work["generation"]):
                return False
            write(journal, work)
            return True

    def publish_internet_work(self, work):
        current = self.current
        phase, reason = work.get("phase"), work.get("reason")
        if getattr(self, "urgent_off", False):
            stored = self.private / work["operation_id"] / "progress.json"
            current = read(stored) if stored.exists() else None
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
        self.save_internet_work(journal, work)
        self.emit(frame, work["phase"], reason=work.get("reason"))
        return True

    @staticmethod
    def log_internet_failure(work, action, error):
        print(encoded({"operation_id": work["operation_id"], "action": action,
                       "failure": type(error).__name__}), flush=True)

    def stop_internet_recovery(self):
        # An empty teardown verifies that every runtime host is gone.
        for journal in self.internet_journals():
            work = read(journal)
            if not work.get("done"):
                write(journal, {**work, "done": True})

    def internet_journals(self):
        yield from self.private.glob("*/internet-work.json")
        yield from self.private.glob("*/n[0-9][0-9]/internet-work.json")

    def recover_internet(self, *, skip=()):
        if self.config.get("sandbox_internet_toggle") is not True:
            return
        if getattr(self, "current", None) and self.current["phase"] == "empty":
            self.stop_internet_recovery()
            return
        for journal in self.internet_journals():
            urgent = getattr(self, "urgent_off", False)
            if not urgent and hasattr(self, "inbox") and next(self.inbox.glob("*.json"), None) is not None:
                return
            work = read(journal)
            if work["operation_id"] in skip:
                continue
            if self.config.get("deployment", {}).get("contract_version") == 2 and urgent == work["enabled"]:
                continue
            if journal.parent.name.startswith("n") and (active := self.active_fleet()) is not None and journal.parent.name not in active:
                if not work.get("done"):
                    self.save_internet_work(journal, {**work, "done": True})
                continue
            if work.get("done") or work["after"] > time.time():
                self.publish_internet_work(work)
                continue
            operation = self.private / work["operation_id"]
            attempts = work["attempts"] + 1
            work.update(attempts=attempts, after=time.time() + min(5 * 2 ** min(attempts - 1, 5), 120))
            if not self.save_internet_work(journal, work):
                continue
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
            if self.save_internet_work(journal, work):
                self.publish_internet_work(work)

    def prepare(self, frame, operation):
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
        if "remove_fleet_node" in revision:
            if action != "apply" or recovery:
                raise ValueError("node removal requires a fresh reviewed plan")
            return self.prepare_node_removal(frame, operation, revision)
        deployment = deployment_for(revision, self.config)
        fleet = deployment["deployment"].get("contract_version") == 2
        if fleet and action == "teardown":
            active = self.active_fleet()
            if active is not None:
                deployment["deployment"]["fleet_active_nodes"] = active
        if self.config.get("aws_guard"):
            (self.private / "aws-guard-denial.json").unlink(missing_ok=True)
        fence_acquired = False
        host_gone = False
        fleet_fences = []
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
                self.hook("preflight", raw)
            write(tfvars, json.loads(self.runtime(env, "compile-manifest", raw)))
            backend = operation / "backend.hcl"
            backend.write_text(self.runtime(env, "backend", tfvars, "--verify-owner") +
                               ("\nuse_path_style = true\n" if self.config.get("aws_transport") else ""))
            self.init_backend(env, backend, tfvars, reuse=action == "apply")
            lineage, serial = self.state_version(env)

            plan_args = ["plan", "-input=false", "-lock-timeout=5m",
                         "-var-file=" + str(tfvars),
                         "-out=" + str(saved)]
            if action == "teardown":
                original = self.approved_teardown(operation) if recovery else None
                plan_receipt = operation / "plan-receipt.json" if recovery and receipt.exists() else receipt
                write(plan_receipt, json.loads(self.runtime(env, "receipt", tfvars)))
                if fleet:
                    fleet_fences = self.fleet_teardown_receipts(operation, receipt)
                    for path in fleet_fences:
                        if not self.controller_instance_gone(path):
                            self.hook("drain-check", path)
                else:
                    host_instance_id = read(receipt)["instance_id"]
                    fence_state = operation / "teardown-fence.json"
                    started = fence_state.exists() and read(fence_state).get("destroy_started") is True
                    host_gone = self.controller_instance_gone(receipt)
                    if not started and not host_gone:
                        self.sync_teardown_fence(operation)
                        if not (fence_state.exists() and read(fence_state).get("destroy_started") is True):
                            self.hook("drain-check", receipt)
                        fence_acquired = True
                plan_args.append("-destroy")
            self.terraform(env, *plan_args)
            summary = json.loads(self.runtime(env, "summary", saved))
            targets = summary["delete_targets"]
            saved_plan = json.loads(self.terraform(env, "show", "-json", str(saved)))
            nodes = summary.get("nodes")
            if fleet:
                from aws_guard import check_plan
                from fleet_launch import ordered_nodes

                if nodes != ordered_nodes(deployment["deployment"]):
                    raise ValueError("saved plan does not identify the active fleet")
                if action == "apply":
                    check_plan(saved_plan, deployment["deployment"], self.config["aws_guard"])
                else:
                    original_deployment = deployment["deployment"].copy()
                    original_deployment.pop("fleet_active_nodes", None)
                    nodes = ordered_nodes(original_deployment)
            elif nodes is not None:
                raise ValueError("a single-host plan cannot include a fleet")
            changes = [{"address": row["address"], "action": row["change"]["actions"][0]}
                       for row in saved_plan.get("resource_changes", [])
                       if row["mode"] == "managed" and row["change"]["actions"] in (["create"], ["update"])]
            if action == "teardown" and not targets and recovery and original:
                if fence_acquired:
                    self.release_teardown_fence(operation)
                return False
            if (action == "apply" and targets) or (action == "teardown" and not targets):
                raise ValueError("saved plan has unexpected deletes")
            cents = round(revision["estimates"]["selected"]["high"] * 100)
            market = deployment["deployment"]["purchase"].replace("-", "_")
            estimate = summary["monthly_base_estimate_usd"][market]
            if action == "apply" and (estimate is None or round(estimate * 100) > cents):
                raise ValueError("saved plan exceeds the reviewed estimate")
            manifest = encoded({
                "format": FLEET_FORMAT if nodes else FORMAT,
                **({"nodes": nodes} if nodes else {}),
                "account_id": frame["account_id"], "pilot_id": frame["pilot_id"],
                "aws_account_id": summary["account_id"], "region": summary["region"], "stack_arn": self.config["stack_arn"],
                "installation": summary["deployment"], "host_id": self.config["host_id"],
                "operation_id": frame["operation_id"], "action": action,
                "revision": command["revision"], "revision_sha256": frame["revision_sha256"], "module_commit": self.module_commit,
                "plan_sha256": summary["plan_sha256"], "deployment_sha256": summary["deployment_sha256"],
                "receipt_sha256": digest(plan_receipt.read_bytes()) if action == "teardown" else None,
                **({"host_instance_id": host_instance_id} if action == "teardown" and not fleet else {}),
                **({"managed_guest_egress": True} if action == "apply" and deployment["deployment"].get("managed_guest_egress") else {}),
                **({"unserved_replacements": 1} if action == "apply" and fleet else {}),
                "delete_targets": targets, "changes": changes, "state_lineage": lineage, "state_serial": serial,
                "canary": "create-exec-cleanup-one" if action == "apply" else None,
                "monthly_limit_cents": cents,
                "estimated_monthly_cents": round(estimate * 100) if estimate is not None else None,
                "data_origin": summary["data_origin"], "nonce": uuid.uuid4().hex,
                "expires_at_ms": int(time.time() * 1000) + 900_000,
            })
            if nodes and action == "apply":
                from fleet_launch import launch_scope

                launch_scope(deployment["deployment"], json.loads(manifest), digest(manifest), saved_plan)
            if action == "teardown" and original:
                self.assert_residual_teardown(original, json.loads(manifest))
            write(operation / "prepared.json", manifest)
            if recovery:
                (operation / "dispatch.json").unlink(missing_ok=True)
            self.emit(frame, "prepared", manifest)
        except Exception as error:
            for path in fleet_fences:
                try:
                    self.release_teardown_fence(path.parent)
                except Exception as release_error:
                    raise error from release_error
            if fence_acquired and not host_gone:
                try:
                    self.release_teardown_fence(operation)
                except Exception as release_error:
                    raise error from release_error
            raise

    def teardown_approval(self, operation):
        local = operation / "teardown-confirmation.json"
        parameter = self.config.get("teardown_parameter")
        if not parameter:
            return read(local) if local.exists() else None
        try:
            env = self.environment("plan")
            result = self.aws(env, "ssm", "get-parameter", "--name", parameter, "--output", "json", timeout=30, check=True).stdout
            return json.loads(result)["Parameter"]["Value"]
        except subprocess.SubprocessError:
            return None

    def finish_teardown(self, frame, operation, manifest, env, host_gone):
        saved = operation / "plan.tfplan"
        receipt = operation / "receipt.json"
        plan_receipt = receipt if digest(receipt.read_bytes()) == manifest["receipt_sha256"] else operation / "plan-receipt.json"
        try:
            self.runtime_with_fence_renew(
                operation,
                env, "destroy", saved, "--sha256", manifest["plan_sha256"],
                "--receipt", plan_receipt, "--receipt-sha256", manifest["receipt_sha256"], host_gone=host_gone,
            )
        except subprocess.CalledProcessError:
            if not self.finish_detached_address(env, plan_receipt, manifest):
                raise
        if not self.complete_approved_teardown(frame, operation, env):
            # The destroy plan already ran. Only the completion path may retry.
            self.emit(frame, "recovery_required")
        return True

    def sync_teardown_fence(self, operation):
        fence_state = operation / "teardown-fence.json"
        if not fence_state.exists():
            return
        state = read(fence_state)
        if state.get("destroy_started") is True:
            return
        if state.get("destroy_started_pending") is True:
            self.hook("teardown-fence-begin", fence_state)

    def verify_execute_approvals(self, frame, operation, exact, manifest, command):
        if (command["manifest"] != exact or manifest["revision_sha256"] != frame["revision_sha256"]
                or manifest["expires_at_ms"] <= time.time() * 1000):
            raise ValueError("approval did not match prepared bytes or expired")
        run(PILOT, "verify-fleet-approval", "--trust", self.config["passkeys"],
            data=encoded({"manifest": exact, "assertion": command["assertion"]}), timeout=5)
        if manifest.get("format") == "paperplanes.sandbox-internet.v1":
            self.internet_node(manifest["host_id"])
        elif self.config.get("deployment", {}).get("contract_version") == 2 or manifest.get("format") == FLEET_FORMAT:
            from fleet_launch import ordered_nodes

            if manifest.get("format") != FLEET_FORMAT or manifest.get("nodes") != ordered_nodes(self.config["deployment"]):
                raise ValueError("approved execution does not match the pinned fleet")
        if manifest["action"] == "teardown":
            independently_approved = self.teardown_approval(operation)
            if (not independently_approved or independently_approved == "unapproved"
                    or (self.config.get("teardown_parameter") and independently_approved != digest(exact))):
                if self.current["phase"] != "waiting_for_confirmation":
                    self.emit(frame, "waiting_for_confirmation")
                return False
            if independently_approved != digest(exact):
                raise ValueError("local destructive approval does not match this manifest")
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
        command = frame["command"]
        exact = read(operation / "prepared.json")
        manifest = json.loads(exact)
        fence = operation / "dispatch.json"
        cancelled = operation / "execute-cancelled.json"
        if cancelled.exists() and read(cancelled) == digest(command["manifest"]):
            return True
        if manifest.get("format") == "paperplanes.fleet.node-removal.v1":
            return self.execute_node_removal(frame, operation, exact)
        internet = manifest.get("format") == "paperplanes.sandbox-internet.v1"
        dispatch = operation / "internet-dispatch.json"
        if internet and dispatch.exists() and self.current and self.current["phase"] != "prepared":
            return True
        if not self.verify_execute_approvals(frame, operation, exact, manifest, command):
            return False
        if internet:
            write(dispatch, digest(exact))
            self.emit(frame, "applying")
            return self.apply_internet(frame, operation, exact)
        receipt = operation / "receipt.json"
        tfvars = operation / "deployment.tfvars.json"
        action = manifest["action"]
        if action == "teardown" and manifest.get("format") == FLEET_FORMAT:
            return self.execute_fleet_teardown(frame, operation, exact)
        if action == "apply":
            self.onboarding_time(frame, "execute_started")
        host_gone = action == "teardown" and self.controller_instance_gone(receipt)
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
            if action == "apply":
                with ThreadPoolExecutor(max_workers=1) as tasks:
                    preflight = tasks.submit(self.hook, "preflight", operation / "deployment.json")
                    state_version = self.state_version(env)
                    preflight.result()
            else:
                state_version = self.state_version(env)
            if state_version != (manifest["state_lineage"], manifest["state_serial"]):
                raise ValueError("state changed after the saved plan was prepared")
            if action == "apply" and self.config.get("bundled_module"):
                env = self.approved_apply_environment(env, operation, exact)
            if action == "apply" and self.config.get("aws_guard"):
                from aws_guard import AwsGuard

                plan = json.loads(self.terraform(env, "show", "-json", str(operation / "plan.tfplan")))
                approved_config = self.config
                if manifest.get("format") == FLEET_FORMAT:
                    approved_config = {**self.config, "deployment": read(operation / "deployment.tfvars.json")["deployment"]}
                count = AwsGuard(approved_config, self.private, frame["operation_id"]).admit_apply(env, plan)
                if self.config.get("aws_transport"):
                    if manifest.get("format") == FLEET_FORMAT:
                        from fleet_launch import launch_scope

                        scope = launch_scope(self.config["deployment"], manifest, digest(exact), plan)
                    else:
                        scope = {"plan_sha256": manifest["plan_sha256"], "host_count": count,
                                 "expires_at_ms": manifest["expires_at_ms"]}
                    env = {**env, "PPR_AWS_LAUNCH_APPROVAL": scope}
                (self.private / "aws-guard-denial.json").unlink(missing_ok=True)
            if manifest["expires_at_ms"] <= time.time() * 1000:
                raise ValueError("approval expired during verification")
            if action == "teardown" and not original:
                write(operation / "original-teardown.json", exact)
            if not resuming:
                write(fence, digest(exact))
            self.emit(frame, "destroying" if action == "teardown" else "applying")
            if action == "teardown":
                if not started and not host_gone:
                    self.hook("teardown-fence-begin", fence_state)
                return self.finish_teardown(frame, operation, manifest, env, host_gone)
            else:
                arguments = ["apply-approved", operation / "plan.tfplan", "--sha256", manifest["plan_sha256"]]
                fleet = manifest.get("format") == FLEET_FORMAT
                if fleet:
                    arguments.extend(["--approval-manifest", operation / "prepared.json", "--approval-sha256", digest(exact)])
                try:
                    self.runtime(env, *arguments)
                except subprocess.CalledProcessError:
                    if fleet:
                        self.verify_fleet_nodes(frame, operation, exact)
                    raise
                write(operation / "apply-complete.json", digest(exact))
                self.onboarding_time(frame, "apply_finished")
                if fleet:
                    self.verify_fleet_nodes(frame, operation, exact)
                    return True
                handoff = self.capture_handoff(env, operation, tfvars)
                self.emit(frame, "verifying")
                self.hook("enroll-and-verify", handoff)
                self.emit(frame, "verified")
            return True
        except Exception:
            if action == "teardown" and not host_gone:
                self.release_teardown_fence(operation)
            raise

    def finish_detached_address(self, env, receipt, manifest):
        """Recover an approved NAT address after the rest of Terraform destroy completed."""
        if digest(receipt.read_bytes()) != manifest["receipt_sha256"]:
            return False
        state = json.loads(self.terraform(env, "state", "pull"))
        version = (state["lineage"], state["serial"])
        if state["lineage"] != manifest["state_lineage"] or state["serial"] <= manifest["state_serial"]:
            return False
        resources = [item for item in state["resources"] if item["mode"] == "managed"]
        if not resources:
            return True
        if len(resources) != 1 or resources[0]["type"] != "aws_eip" or len(resources[0]["instances"]) != 1:
            return False
        allocation = resources[0]["instances"][0]["attributes"]["id"]
        addresses = self.terraform(env, "state", "list").splitlines()
        if (not re.fullmatch(r"eipalloc-[a-f0-9]{8,17}", allocation) or len(addresses) != 1
                or {"address": addresses[0], "id": allocation} not in manifest["delete_targets"]
                or allocation not in read(receipt)["ids"].get("aws_eip", [])):
            return False
        deployment = self.config["deployment"]
        expected = {"Name": deployment["name"], "PaperplanesDeployment": deployment["name"], "ppr.owner": deployment["owner"]}
        for _ in range(6):
            address = self.describe_address(env, allocation)
            if address is None:
                break
            tags = {entry["Key"]: entry["Value"] for entry in address["Tags"]}
            if any(tags.get(key) != value for key, value in expected.items()):
                return False
            if not address.get("AssociationId"):
                with self.guarded_env(env) as scoped:
                    run(*self.scoped_command("aws", "--profile", env["AWS_PROFILE"], "--region", manifest["region"],
                                             "ec2", "release-address", "--allocation-id", allocation), env=scoped, timeout=30)
                break
            time.sleep(5)
        if self.describe_address(env, allocation) is not None or self.state_version(env) != version:
            return False
        self.terraform(env, "state", "rm", "-lock-timeout=2m", addresses[0])
        return True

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
            write(handoff, {**output,
                            "pilot_host_id": self.config["host_id"], "operation_id": operation.name,
                            "manifest_sha256": digest(exact),
                            "revision": prepared.get("revision")})
        return handoff

    def verify_fleet_nodes(self, frame, operation, exact):
        from fleet_launch import INSTANCE, ordered_nodes

        manifest = json.loads(exact)
        deployment = self.config["deployment"]
        nodes = ordered_nodes(deployment)
        approval = digest(exact)
        if (manifest["format"] != FLEET_FORMAT or manifest["action"] != "apply" or manifest["operation_id"] != operation.name
                or manifest["nodes"] != nodes or read(operation / "dispatch.json") != approval):
            raise ValueError("fleet enrollment did not match the dispatched apply")
        current_tfvars, _ = self.active_fleet_tfvars(operation)
        receipt = json.loads(self.runtime(self.environment("plan"), "receipt", current_tfvars))
        approved_deployment = read(operation / "deployment.tfvars.json")["deployment"] if manifest.get("managed_guest_egress") else deployment
        network = {key: approved_deployment[key] for key in ("guest_egress", "managed_guest_egress") if key in approved_deployment}
        identity = (receipt["account_id"], receipt["region"], receipt["name"])
        expected = (manifest["aws_account_id"], manifest["region"], manifest["installation"])
        if (receipt["schema_version"] != 3 or identity != expected
                or receipt["lineage"] != manifest["state_lineage"] or receipt["serial"] < manifest["state_serial"]):
            raise ValueError("fleet receipt did not match the approved installation state")
        actual = receipt["nodes"]
        tainted = set(receipt.get("tainted_nodes", []))
        active = self.active_fleet()
        approved = {node["node_id"]: node for node in nodes if active is None or node["node_id"] in active}
        instance_ids = {instance["instance_id"] for instance in actual.values()}
        if not tainted <= set(actual) <= set(approved) or len(instance_ids) != len(actual):
            raise ValueError("fleet receipt includes an unapproved node or a duplicated instance")
        paths = []
        for key, runtime in sorted(actual.items()):
            node = approved[key]
            if (not INSTANCE.fullmatch(runtime["instance_id"]) or runtime["hostname"] != node["hostname"]
                    or runtime["host_id"] != node["host_id"]):
                raise ValueError("fleet receipt does not identify the approved node")
            if key in tainted:
                continue
            path = operation / key / "handoff.json"
            replacement_path = path.with_name("replacement.json")
            replacement = read(replacement_path) if replacement_path.exists() else None
            if replacement and (replacement["manifest_sha256"] != approval or replacement["instance_id"] == runtime["instance_id"]):
                raise ValueError("an unserved replacement must have a new approved instance")
            handoff = {"schema_version": 2, "account_id": identity[0], "region": identity[1], "installation": identity[2],
                       "operation_id": operation.name, "manifest_sha256": approval, "revision": manifest["revision"],
                       "node_id": key, "pilot_host_id": node["host_id"], "host": {"instance_id": runtime["instance_id"]},
                       "endpoint": {"mode": "public", "data_origin": "https://" + node["hostname"]},
                       "enrollment": {"build_digest": deployment["build_digest"]},
                       **({"network": network} if network else {}),
                       **({"launch_generation": 1} if replacement else {})}
            path.parent.mkdir(mode=0o700, exist_ok=True)
            if path.exists() and read(path) != handoff:
                raise ValueError("a saved node handoff changed before its former instance was fenced")
            write(path, handoff)
            paths.append(path)
        reconciliation = exact if frame.get("command", {}).get("kind") == "reconcile" else None
        self.emit(frame, "verifying", reconcile_manifest=reconciliation)
        complete = len(paths) == len(approved)
        with ThreadPoolExecutor(max_workers=3) as tasks:
            for result in [tasks.submit(self.hook, "verify-enrollment", path) for path in paths]:
                try:
                    result.result()
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                    complete = False
        finished = operation / "apply-complete.json"
        self.emit(frame, "verified" if complete and finished.exists() and read(finished) == approval else "recovery_required")

    def retire_tainted_instance(self, operation, manifest, approval, target):
        key, instance = target["node_id"], target["replaces"]
        directory = operation / key
        path = directory / "replacement.json"
        if (manifest.get("unserved_replacements") != 1 or not re.fullmatch(r"n[0-9]{2}", key)
                or not re.fullmatch(r"i-[a-f0-9]{17}", instance)
                or any((directory / name).exists() for name in ("handoff.json", "verify-progress.json", "enrollment-response.json"))):
            raise ValueError("replacing this node requires an owner review because it may have served sandboxes")
        receipt = {"node_id": key, "instance_id": instance, "manifest_sha256": approval}
        confirmed = directory / "replacement-termination.json"
        if path.exists():
            if read(path) != receipt:
                raise ValueError("the one approved replacement was already used")
        else:
            ledger, _ = self.aws_transport(self.environment("apply")).read_control("launch")
            saved = ledger.get("fleet", {}).get(operation.name, {}).get(key, {})
            if (saved.get("approval_sha256") != approval or saved.get("instance_id") != instance
                    or "replaces" in saved):
                raise ValueError("the tainted EC2 instance is outside the original launch reservation")
            directory.mkdir(mode=0o700, exist_ok=True)
            # Record the exact old identity before touching AWS. Replays terminate
            # that identity only and must verify absence before they can launch.
            write(path, receipt)
        status = self.controller_instance_state(path)
        if status == "terminated":
            write(confirmed, receipt)
        if not confirmed.exists():
            teardown = self.environment("teardown")
            reply = self.aws(teardown, "ec2", "terminate-instances", "--instance-ids", instance,
                             "--output", "json", timeout=35, check=True)
            changed = json.loads(reply.stdout)["TerminatingInstances"]
            if (len(changed) != 1 or changed[0]["InstanceId"] != instance
                    or changed[0]["CurrentState"]["Name"] not in {"shutting-down", "terminated"}):
                raise ValueError("EC2 did not acknowledge termination of the approved original instance")
            write(confirmed, receipt)
        if read(confirmed) != receipt:
            raise ValueError("the termination acknowledgement did not match the approved instance")
        if status != "terminated" and not self.controller_instance_gone(path):
            self.aws(self.environment("teardown"), "ec2", "wait", "instance-terminated", "--instance-ids", instance,
                     timeout=180, check=True)
        if status != "terminated" and not self.controller_instance_gone(path):
            raise ValueError("EC2 has not confirmed termination of the tainted instance")

    def retry_fleet_apply(self, frame, operation, exact):
        from aws_guard import AwsGuard
        from fleet_launch import launch_scope

        complete = operation / "apply-complete.json"
        approval = digest(exact)
        if complete.exists():
            if read(complete) != approval:
                raise ValueError("The apply completion belongs to another approval.")
            return
        dispatch = operation / "dispatch.json"
        if read(dispatch) != approval:
            raise ValueError("A fleet retry must match the original dispatch.")
        manifest = json.loads(exact)
        original = operation / "plan.tfplan"
        retry = operation / "retry.tfplan"
        env = self.environment("plan")
        current_tfvars, membership_args = self.active_fleet_tfvars(operation)

        def residual():
            self.terraform(env, "plan", "-input=false", "-lock-timeout=5m",
                           "-var-file=" + str(current_tfvars), "-out=" + str(retry))
            revision = digest(retry.read_bytes())
            return revision, json.loads(self.runtime(env, "review-fleet-retry", original, retry,
                                         "--approved-sha256", manifest["plan_sha256"], "--retry-sha256", revision, *membership_args))

        retry_sha, review = residual()
        tainted = [node for node in review["nodes"] if node["replaces"] is not None]
        interrupted = []
        if manifest.get("unserved_replacements") == 1 and any(node["replaces"] is None for node in review["nodes"]):
            ledger, _ = self.aws_transport(self.environment("apply")).read_control("launch")
            reservations = ledger.get("fleet", {}).get(operation.name, {})
            for node in review["nodes"]:
                key = node["node_id"]
                saved = reservations.get(key, {})
                if (node["replaces"] is None and saved.get("instance_id")
                        and saved.get("approval_sha256") == approval and "replaces" not in saved
                        and saved["reservation_expires_at_ms"] <= time.time() * 1000
                        and not (operation / key / "replacement.json").exists()):
                    interrupted.append({"node_id": key, "replaces": saved["instance_id"]})
        if tainted or interrupted:
            for node in tainted + interrupted:
                self.retire_tainted_instance(operation, manifest, approval, node)
            retry_sha, review = residual()
        pending = review["nodes"]
        if pending:
            plan = json.loads(self.terraform(env, "show", "-json", str(retry)))
            deployment = read(operation / "deployment.tfvars.json")["deployment"]
            replacements = {}
            for target in pending:
                key = target["node_id"]
                retired = operation / key / "replacement.json"
                if retired.exists():
                    evidence = read(retired)
                    if (evidence["manifest_sha256"] != approval or evidence["node_id"] != key
                            or read(retired.with_name("replacement-termination.json")) != evidence
                            or not self.controller_instance_gone(retired)):
                        raise ValueError("a fleet replacement cannot launch until its original instance is gone")
                    replacements[key] = evidence["instance_id"]
            scope = launch_scope(deployment, manifest, approval, plan, retry=review, replacements=replacements)
            preflight = operation / "retry-preflight.json"
            current_deployment = read(current_tfvars)["deployment"]
            write(preflight, {"deployment": current_deployment, "missing_nodes": [node["node_id"] for node in pending]})
            self.hook("preflight", preflight)
            apply = self.approved_apply_environment(self.environment("apply"), operation, exact)
            AwsGuard({**self.config, "deployment": current_deployment}, self.private, frame["operation_id"]).admit_apply(apply, plan)
            apply["PPR_AWS_LAUNCH_APPROVAL"] = scope
            self.runtime(apply, "apply-fleet-retry", original, retry, "--original-sha256", manifest["plan_sha256"],
                         "--sha256", retry_sha, "--approval-manifest", operation / "prepared.json",
                         "--approval-sha256", approval, "--dispatch", dispatch, *membership_args)
        write(complete, approval)

    def teardown_handoff(self, operation, receipt, manifest):
        handoff = operation / "teardown-handoff.json"
        write(handoff, {"instance_id": read(receipt)["instance_id"], "operation_id": operation.name,
                        "manifest_sha256": digest(manifest)})
        return handoff

    def fleet_teardown_receipts(self, operation, receipt):
        from fleet_launch import INSTANCE, ordered_nodes

        approved = {node["node_id"]: node for node in ordered_nodes(self.config["deployment"])}
        document = read(receipt)
        if document["schema_version"] != 3 or not set(document["nodes"]) <= set(approved):
            raise ValueError("The cleanup receipt includes nodes outside the pinned fleet.")
        paths = []
        for key, instance in sorted(document["nodes"].items()):
            node = approved[key]
            if (instance["host_id"] != node["host_id"] or instance["hostname"] != node["hostname"]
                    or not INSTANCE.fullmatch(instance["instance_id"])):
                raise ValueError("The cleanup receipt could not identify the approved instance.")
            path = operation / key / "receipt.json"
            artifact = {field: document[field] for field in ("account_id", "region", "name")} | {
                "schema_version": 2, "node_id": key, "instance_id": instance["instance_id"], "operation_id": operation.name,
            }
            path.parent.mkdir(mode=0o700, exist_ok=True)
            if path.exists() and read(path) != artifact:
                raise ValueError("The saved node cleanup receipt differs from the original approval.")
            write(path, artifact)
            paths.append(path)
        return paths

    def active_fleet(self):
        return recorded_fleet_membership(self.private)

    def active_fleet_tfvars(self, operation):
        original = operation / "deployment.tfvars.json"
        active = self.active_fleet()
        if active is None:
            return original, []
        variables = read(original)
        variables["deployment"]["fleet_active_nodes"] = active
        current = operation / "active.tfvars.json"
        write(current, variables)
        return current, [argument for node in active for argument in ("--active-node", node)]

    def plan_node_removal(self, operation, saved):
        env = self.environment("plan")
        self.terraform(env, "plan", "-input=false", "-lock-timeout=5m",
                       "-var-file=" + str(operation / "reduced.tfvars.json"), "-out=" + str(saved))
        return json.loads(self.runtime(env, "review-fleet-reduction", operation / "before.tfvars.json", saved))

    def prepare_node_removal(self, frame, operation, revision):
        from fleet_launch import ordered_nodes

        settings = revision["remove_fleet_node"]
        source_id = str(uuid.UUID(settings["source_operation"]))
        source = self.private / source_id
        exact = read(source / "prepared.json")
        deployed = json.loads(exact)
        expires = settings["expires_at_ms"]
        if (deployed["format"] != FLEET_FORMAT or deployed["action"] != "apply" or deployed["operation_id"] != source_id
                or read(source / "dispatch.json") != digest(exact) or type(expires) is not int
                or "force_stop" in settings and settings["force_stop"] is not True
                or not time.time() * 1000 < expires <= time.time() * 1000 + 900_000):
            raise ValueError("a node removal must name a dispatched fleet and a fresh approval")
        original = read(source / "deployment.tfvars.json")["deployment"]
        local = self.config["deployment"]
        if ordered_nodes(local) != deployed["nodes"]:
            raise ValueError("the original fleet no longer matches the pinned installation")
        before = original.copy()
        previous = self.active_fleet()
        if previous is not None:
            before["fleet_active_nodes"] = previous
        nodes = ordered_nodes(before)
        key = settings["node_id"]
        node = next((node for node in nodes if node["node_id"] == key), None)
        if not node or len(nodes) < 2:
            raise ValueError("a reduction must remove one active node and leave another")
        reduced = {**before, "fleet_active_nodes": [node["node_id"] for node in nodes if node["node_id"] != key]}
        write(operation / "before.tfvars.json", {"deployment": before})
        write(operation / "reduced.tfvars.json", {"deployment": reduced})
        saved = operation / "plan.tfplan"
        env = self.environment("plan")
        state = self.state_version(env)
        review = self.plan_node_removal(operation, saved)
        if (state != self.state_version(env) or state[0] != deployed["state_lineage"]
                or review["removed_nodes"] != [node]):
            raise ValueError("the Terraform state changed during node removal review")
        instance = next((target["id"] for target in review["delete_targets"] if target["address"] == node["address"]), None)
        write(operation / "receipt.json", {"schema_version": 2, "node_id": key, "instance_id": instance,
              "operation_id": operation.name, "account_id": deployed["aws_account_id"], "region": deployed["region"],
              "name": deployed["installation"]})
        manifest = encoded({
            "format": "paperplanes.fleet.node-removal.v1", "action": "reduce",
            "account_id": frame["account_id"], "pilot_id": frame["pilot_id"], "operation_id": operation.name,
            "revision_sha256": frame["revision_sha256"], "source_operation": source_id, "node": node,
            "aws_account_id": deployed["aws_account_id"], "region": deployed["region"], "installation": deployed["installation"],
            "state_lineage": state[0], "state_serial": state[1], "plan_sha256": review["plan_sha256"],
            "deployment_sha256": review["deployment_sha256"], "delete_targets": review["delete_targets"], "expires_at_ms": expires,
            **({"observed_drift": review["observed_drift"]} if review.get("observed_drift") else {}),
            **({"force_stop": True} if settings.get("force_stop") is True else {}),
        })
        write(operation / "prepared.json", manifest)
        self.emit(frame, "prepared", manifest)
        return True

    def controller_instance_state(self, receipt):
        instance = read(receipt)["instance_id"]
        if not instance:
            return None
        response = self.aws(self.environment("plan"), "ec2", "describe-instances", "--instance-ids", instance,
                            "--output", "json", timeout=30, check=False)
        if response.returncode:
            if "(InvalidInstanceID.NotFound)" in response.stderr:
                return None
            raise ValueError("EC2 could not confirm this instance's state")
        rows = [node for reservation in json.loads(response.stdout)["Reservations"] for node in reservation["Instances"]]
        if not rows:
            return None
        if len(rows) != 1 or rows[0]["InstanceId"] != instance:
            raise ValueError("EC2 returned an unexpected instance")
        return rows[0]["State"]["Name"]

    def controller_instance_stopped(self, receipt):
        return self.controller_instance_state(receipt) == "stopped"

    def stop_removed_node(self, receipt, manifest):
        instance = read(receipt)["instance_id"]
        node = manifest["node"]
        if (not instance or {"address": node["address"], "id": instance} not in manifest["delete_targets"]
                or self.state_version(self.environment("plan")) != (manifest["state_lineage"], manifest["state_serial"])):
            raise ValueError("The approved stop does not match the current Terraform instance.")
        env = self.environment("teardown")
        state = self.controller_instance_state(receipt)
        if state != "stopped":
            self.aws_transport(env).stop_approved_fleet_node(instance, node["node_id"])
        self.aws(env, "ec2", "wait", "instance-stopped", "--instance-ids", instance, timeout=180, check=True)
        if not self.controller_instance_stopped(receipt):
            raise ValueError("EC2 has not confirmed that the approved instance stopped.")

    def cancel_node_removal(self, frame, operation):
        if not (operation / "prepared.json").exists():
            return False
        exact = read(operation / "prepared.json")
        manifest = json.loads(exact)
        approval = digest(exact)
        if (manifest.get("format") != "paperplanes.fleet.node-removal.v1"
                or manifest["operation_id"] != operation.name or manifest["revision_sha256"] != frame["revision_sha256"]
                or frame["command"]["manifest_sha256"] != approval):
            raise ValueError("the cancellation does not match the approved removal")
        dispatch = operation / "removal-dispatch.json"
        stage = operation / "removal-stage.json"
        if (operation / "removal-complete.json").exists():
            self.emit(frame, "destroying", reason="node_destroy_started")
            return True
        if dispatch.exists() and not (stage.exists() and read(stage) == {"approval": approval, "destroy_started": False}):
            self.emit(frame, "destroying", reason="node_destroy_started")
            return True
        write(operation / "removal-cancelled.json", approval)
        self.emit(frame, "recovery_required", reason="node_removal_cancelled")
        return True

    def pending_removal_cancel(self, frame, operation):
        path = self.inbox / f"{operation.name}.cancel_removal.json"
        if not path.exists():
            return False
        cancellation = read_request(path, self.config)
        if cancellation["revision_sha256"] != frame["revision_sha256"]:
            return False
        if self.cancel_node_removal(cancellation, operation):
            path.unlink(missing_ok=True)
        return (operation / "removal-cancelled.json").exists()

    def execute_node_removal(self, frame, operation, exact):
        command = frame["command"]
        manifest = json.loads(exact)
        approval = digest(exact)
        dispatch = operation / "removal-dispatch.json"
        done = operation / "removal-complete.json"
        unreachable = operation / "removal-unreachable.json"
        stage_path = operation / "removal-stage.json"
        if (command["manifest"] != exact or manifest["revision_sha256"] != frame["revision_sha256"]
                or manifest["operation_id"] != operation.name):
            raise ValueError("the node removal approval did not match")
        cancelled = operation / "removal-cancelled.json"
        if cancelled.exists() and read(cancelled) == approval:
            self.emit(frame, "recovery_required", reason="node_removal_cancelled")
            return True
        if hasattr(self, "inbox") and self.pending_removal_cancel(frame, operation):
            return True
        if unreachable.exists() and read(unreachable) == approval:
            self.emit(frame, "recovery_required", reason="node_unreachable_before_destroy")
            return True
        before = read(operation / "before.tfvars.json")["deployment"].get("fleet_active_nodes")
        active = read(operation / "reduced.tfvars.json")["deployment"]["fleet_active_nodes"]
        current = self.active_fleet()
        if current != before and not (done.exists() and current == active):
            raise ValueError("this node removal belongs to an outdated fleet membership")
        resumed = dispatch.exists()
        if resumed:
            if read(dispatch) != approval:
                raise ValueError("the original node removal dispatch does not match")
        else:
            if manifest["expires_at_ms"] <= time.time() * 1000:
                raise ValueError("the node removal approval expired")
            run(PILOT, "verify-fleet-approval", "--trust", self.config["passkeys"],
                data=encoded({"manifest": exact, "assertion": command["assertion"]}), timeout=5)
            write(stage_path, {"approval": approval, "destroy_started": False})
            write(dispatch, approval)
        # A dispatch from a controller without the stage journal may already
        # have reached Terraform. Recover it conservatively as an in-flight destroy.
        stage = read(stage_path) if stage_path.exists() else {"approval": approval, "destroy_started": True}
        if stage.get("approval") != approval or type(stage.get("destroy_started")) is not bool:
            raise ValueError("the node removal checkpoint does not match its approval")
        self.emit(frame, "destroying")
        if not done.exists():
            receipt = operation / "receipt.json"
            directory = operation / manifest["node"]["node_id"]
            directory.mkdir(mode=0o700, exist_ok=True)
            artifact = directory / "receipt.json"
            write(artifact, read(receipt))
            fence = directory / "teardown-fence.json"
            needs_fence = not self.controller_instance_gone(artifact) and not self.controller_instance_stopped(artifact)
            if needs_fence and manifest.get("force_stop") is True:
                self.stop_removed_node(artifact, manifest)
                needs_fence = False
            if needs_fence:
                try:
                    if not fence.exists():
                        self.hook("drain-check", artifact)
                    self.hook("teardown-fence-begin", fence)
                except (OSError, ValueError, subprocess.SubprocessError):
                    if stage["destroy_started"] or manifest.get("force_stop") is True:
                        raise
                    write(unreachable, approval)
                    self.emit(frame, "recovery_required", reason="node_unreachable_before_destroy")
                    return True
            saved = operation / "plan.tfplan"
            plan_hash = manifest["plan_sha256"]
            if resumed:
                saved = operation / "removal-retry.tfplan"
                plan_hash = self.plan_node_removal(operation, saved)["plan_sha256"]
            if hasattr(self, "inbox") and self.pending_removal_cancel(frame, operation):
                return True
            stop = threading.Event()

            def renew():
                while not stop.wait(45):
                    try:
                        self.hook("teardown-fence-renew", fence)
                    except (OSError, ValueError, subprocess.SubprocessError):
                        pass

            worker = threading.Thread(target=renew, daemon=True) if needs_fence else None
            if worker:
                worker.start()
            try:
                write(stage_path, {"approval": approval, "destroy_started": True})
                self.emit(frame, "destroying", reason="node_destroy_started")
                dispatched = resumed or manifest["expires_at_ms"] <= time.time() * 1000
                result = json.loads(self.runtime(self.environment("teardown"), "apply-fleet-reduction",
                    operation / "before.tfvars.json", saved, "--sha256", plan_hash, "--approval-manifest", operation / "prepared.json",
                    "--approval-sha256", approval, *(("--dispatch", dispatch) if dispatched else ())))
            finally:
                stop.set()
                if worker:
                    worker.join(timeout=5)
            if result["removed_node"] != manifest["node"]["node_id"] or result["state_lineage"] != manifest["state_lineage"]:
                raise ValueError("the node removal result did not match its approval")
            write(done, {"approval": approval, "result": result})
        if read(done)["approval"] != approval:
            raise ValueError("the node removal completion did not match")
        write(self.private / "fleet-membership.json",
              {"operation_id": operation.name, "approval": approval, "active_nodes": active})
        # A reduction may have removed the only failed node. Record completion
        # only after checking the surviving Terraform state against the original plan.
        completion_pending = False
        if manifest.get("source_operation"):
            try:
                completion_pending = not self.finish_reduced_apply(manifest["source_operation"])
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                completion_pending = True
                print(encoded({"action": "reduced-apply-completion", "failure": type(error).__name__}), flush=True)
        self.emit(frame, "verified", **({"reason": "fleet_apply_completion_pending"} if completion_pending else {}))
        return True

    def finish_reduced_apply(self, source_id):
        source = self.private / str(uuid.UUID(source_id))
        exact = read(source / "prepared.json")
        approval = digest(exact)
        completed = source / "apply-complete.json"
        if completed.exists():
            if read(completed) != approval:
                raise ValueError("the saved apply completion belongs to another approval")
            return True
        if read(source / "dispatch.json") != approval:
            raise ValueError("the reduction must belong to the dispatched apply")
        env = self.environment("plan")
        tfvars, membership_args = self.active_fleet_tfvars(source)
        plan = source / "reduced-completion.tfplan"
        self.terraform(env, "plan", "-input=false", "-lock-timeout=5m", "-var-file=" + str(tfvars), "-out=" + str(plan))
        review = json.loads(self.runtime(env, "review-fleet-retry", source / "plan.tfplan", plan,
            "--approved-sha256", json.loads(exact)["plan_sha256"], "--retry-sha256", digest(plan.read_bytes()), *membership_args))
        if review["nodes"]:
            return False
        write(completed, approval)
        return True

    def execute_fleet_teardown(self, frame, operation, exact, resume=False):
        manifest = json.loads(exact)
        receipt = operation / "receipt.json"
        approval = digest(exact)
        dispatch = operation / "dispatch.json"
        if digest(receipt.read_bytes()) != manifest["receipt_sha256"] or read(operation / "prepared.json") != exact:
            raise ValueError("The saved fleet plan or cleanup receipt differs from the original approval.")
        if self.teardown_approval(operation) != approval:
            return False
        env = self.environment("teardown")
        if resume:
            if not dispatch.exists() or read(dispatch) != approval:
                raise ValueError("A residual fleet teardown needs the original dispatch.")
            finished = self.complete_approved_teardown(frame, operation, env)
            if finished is not None:
                return finished
            saved = operation / "teardown-retry.tfplan"
            self.terraform(self.environment("plan"), "plan", "-destroy", "-input=false", "-lock-timeout=5m",
                           "-var-file=" + str(operation / "deployment.tfvars.json"), "-out=" + str(saved))
            plan_hash = digest(saved.read_bytes())
        else:
            saved = operation / "plan.tfplan"
            plan_hash = manifest["plan_sha256"]
            if digest(saved.read_bytes()) != plan_hash or self.state_version(env) != (manifest["state_lineage"], manifest["state_serial"]):
                raise ValueError("State or plan changed after fleet teardown was approved.")
        paths = self.fleet_teardown_receipts(operation, receipt)
        exact_path = operation / "original-teardown.json"
        if exact_path.exists() and read(exact_path) != exact:
            raise ValueError("The original fleet teardown approval changed.")
        if not exact_path.exists():
            write(exact_path, exact)
        if not dispatch.exists():
            write(dispatch, approval)
        if not resume:
            self.emit(frame, "destroying")
        fences = []
        for path in paths:
            if self.controller_instance_gone(path) or self.controller_instance_stopped(path):
                continue
            fence = path.parent / "teardown-fence.json"
            if not fence.exists():
                self.hook("drain-check", path)
            self.hook("teardown-fence-begin", fence)
            fences.append(fence)

        stop = threading.Event()

        def renew():
            while not stop.wait(45):
                for fence in fences:
                    try:
                        self.hook("teardown-fence-renew", fence)
                    except (OSError, ValueError, subprocess.SubprocessError):
                        pass

        worker = threading.Thread(target=renew, daemon=True)
        worker.start()
        try:
            self.runtime(env, "destroy", saved, "--sha256", plan_hash, "--receipt", receipt,
                         "--receipt-sha256", manifest["receipt_sha256"], "--approval-manifest", exact_path,
                         "--approval-sha256", approval)
        finally:
            stop.set()
            worker.join(timeout=5)
        return self.complete_approved_teardown(frame, operation, env)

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
        if attempts >= 3 and (getattr(self, "current", None) or {}).get("reason") != reason:
            # Report the obstacle without completing the pending reconcile request.
            self.emit({key: frame[key] for key in ("operation_id", "revision_sha256")}, "recovery_required", reason=reason)
        return False

    def verify_teardown_inventory(self, env, receipt):
        deployment = self.config["deployment"]
        stack_arn = self.config["stack_arn"]
        account, region, name = (deployment[key] for key in ("account_id", "region", "name"))
        endpoint, state = deployment["endpoint"], deployment["state"]
        fleet = deployment.get("contract_version") == 2
        with self.guarded_env(env) as scoped:
            def call(*args):
                command = self.scoped_command("aws", "--profile", env["AWS_PROFILE"], "--region", region,
                                              "--output", "json", *args)
                response = json.loads(run(*command, env=scoped, timeout=45, stderr=subprocess.PIPE))
                if not isinstance(response, dict):
                    raise ValueError("AWS returned an invalid inventory response.")
                return response

            answer = call("cloudformation", "describe-stacks", "--stack-name", stack_arn)
            stack, = answer["Stacks"]
            tracked = resource_ids(stack_resources(call, stack_arn))
            parameters = {row["ParameterKey"]: row["ParameterValue"] for row in stack["Parameters"]}
            outputs = {row["OutputKey"]: row["OutputValue"] for row in stack["Outputs"]}
            hostname, cidr = parameters.get("RuntimeHostname"), parameters.get("RuntimeVpcCidr")
            mode = parameters.get("RuntimeEndpointMode")
            expected_mode = ("private" if endpoint["mode"] == "private" else
                             "managed" if endpoint.get("managed_public_zone") else "byo")
            if (stack["StackId"] != stack_arn or answer.get("NextToken") or stack["StackStatus"] not in {
                    "CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"}
                    or outputs.get("ControllerBootstrapRevision") != "pilot-controller-v2"
                    or fleet and outputs.get("RuntimeFleetRevision") != "pilot-controller-v3"
                    or outputs.get("Installation") != name or not hostname or hostname != endpoint["hostname"]
                    or outputs.get("RuntimeHostname") != hostname
                    or not cidr or cidr != deployment["vpc_cidr"] or outputs.get("RuntimeVpcCidr") != cidr
                    or mode != expected_mode
                    or tracked.get("Controller") != ["AWS::EC2::Instance", outputs.get("ControllerInstanceId")]
                    or tracked.get("StateBucket") != ["AWS::S3::Bucket", state["bucket"]]
                    or outputs.get("StateBucket") != state["bucket"]
                    or not tracked.get("ManagementVpc") or not tracked.get("ManagementSubnet")):
                raise ValueError("CloudFormation could not verify the inventory scope for this deployment.")
            zone = outputs.get("ManagedRuntimeZoneId") if mode == "managed" else parameters.get("PublicZoneId")
            if mode != "private" and (not zone or zone != endpoint["public_zone_id"] or (
                    mode == "managed" and tracked.get("ManagedRuntimeZone") != ["AWS::Route53::HostedZone", zone])):
                raise ValueError("CloudFormation could not verify the runtime hosted zone.")
            dns = {"hostname": hostname, "zones": [zone]} if zone else None
            recorded = set()
            inventory = read(receipt)
            if fleet:
                from fleet_launch import ordered_nodes

                nodes = ordered_nodes(deployment)
                names = [node["hostname"] for node in nodes]
                if (inventory["schema_version"] != 3
                        or parameters.get("RuntimeFleetTypes") != ",".join(node["instance_type"] for node in nodes)
                        or parameters.get("RuntimeFleetHostnames") != ",".join(names)
                        or parameters.get("RuntimeFleetValidationNames") != ",".join("_*." + name for name in names)):
                    raise ValueError("CloudFormation could not verify the fleet inventory scope.")
                recorded.update(("aws_instance", node["instance_id"]) for node in inventory["nodes"].values())
            elif inventory["instance_id"] is not None:
                recorded.add(("aws_instance", inventory["instance_id"]))
            prefix = state["key"].rsplit("/", 1)[0] + "/"
            incomplete = None
            try:
                versions = backend_versions(call, state["bucket"], account, prefix=prefix)
                inspect_backend(call, state["bucket"], account, name, versions, recorded)
            except INVENTORY_ERRORS as error:
                incomplete = str(error) if type(error) is ValueError else "AWS backend versions could not be verified."
            attachments = assert_inventory_empty(call, name, hostname, cidr, tracked, recorded, dns,
                                                 stack_arn=stack_arn, before_stack_removal=True, incomplete=incomplete,
                                                 creation_finished=self.every_apply_finished())
            if backend_versions(call, state["bucket"], account, prefix=prefix) != versions:
                raise ValueError("The S3 backend changed during live fleet inventory.")
            return attachments

    def every_apply_finished(self):
        """Whether the records here prove that no apply stopped partway, so state names all that was created.

        A handoff is no proof. Reconciling can write one from whatever state an interrupted apply saved.
        """
        finished = False
        for dispatch in self.private.glob("*/dispatch.json"):
            complete = dispatch.with_name("apply-complete.json")
            if json.loads(read(dispatch.with_name("prepared.json")))["action"] != "apply":
                continue
            if not complete.exists() or read(complete) != read(dispatch):
                return False
            finished = True
        return finished

    def newest_waiting_check(self, frame, operation):
        """The latest owner request that a check starting now will answer. An older request can run it first."""
        if not hasattr(self, "inbox"):
            return None
        for path in sorted(self.inbox.glob(f"{operation.name}.reconcile-*.json"),
                           key=lambda path: (path.stat().st_mtime_ns, path.name), reverse=True):
            try:
                request = read_request(path, self.config)
            except (OSError, ValueError, KeyError, TypeError):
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
        runtime_attachments = set()
        try:
            if env is None:
                env = self.environment("teardown")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return inconclusive(error)
        try:
            self.runtime(env, "verify-empty", receipt)
        except subprocess.CalledProcessError as error:
            if error.returncode == 1:
                # The pinned Runtime validates the bound receipt before making either of these reports.
                detail = (error.stderr or "").strip()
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
                if original.get("format") == FLEET_FORMAT:
                    for node in original["nodes"]:
                        handoff = operation / f"revoke-{node['node_id']}.json"
                        write(handoff, {"node_id": node["node_id"], "instance_id": None, "operation_id": operation.name,
                                        "manifest_sha256": digest(exact)})
                        self.hook("teardown-complete", handoff)
                else:
                    self.hook("teardown-complete", self.teardown_handoff(operation, receipt, exact))
                    if self.config.get("aws_transport"):
                        self.aws_transport({"AWS_PROFILE": "teardown"}).release_launch(read(receipt)["instance_id"])
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                return self.defer_completion(frame, operation, "teardown-complete", error, "host_revocation_unconfirmed")
        (operation / "teardown-complete-retry.json").unlink(missing_ok=True)
        self.emit(frame, "empty", inventory_verified=True)
        if self.config.get("sandbox_internet_toggle") is True:
            self.stop_internet_recovery()
        return True

    def reconcile(self, frame, operation):
        exact = read(operation / "prepared.json")
        manifest = json.loads(exact)
        if manifest["action"] == "teardown":
            if manifest.get("format") == FLEET_FORMAT:
                return self.execute_fleet_teardown(frame, operation, exact, resume=True)
            return self.complete_approved_teardown(frame, operation)
        dispatch = operation / "dispatch.json"
        if not dispatch.exists():
            write(operation / "execute-cancelled.json", digest(exact))
            self.emit(frame, "execution_not_started", reconcile_manifest=exact)
            return True
        if read(dispatch) != digest(exact):
            raise ValueError("dispatch receipt did not match the prepared apply")
        if manifest.get("format") == FLEET_FORMAT:
            try:
                self.retry_fleet_apply(frame, operation, exact)
            finally:
                self.verify_fleet_nodes(frame, operation, exact)
            return
        handoff = self.capture_handoff(self.environment("plan"), operation, operation / "deployment.tfvars.json")
        self.emit(frame, "verifying", reconcile_manifest=exact)
        self.hook("verify-enrollment", handoff)
        self.emit(frame, "verified")

    def busy_for_prepare(self, prior, frame=None):
        if getattr(self, "urgent_off", False) or not prior or prior["phase"] not in ACTIVE:
            return False
        if prior["phase"] == "prepared" and prior.get("manifest"):
            manifest = json.loads(prior["manifest"])
            if manifest.get("format") == "paperplanes.sandbox-internet.v1":
                if frame and manifest["enabled"] and frame["command"]["action"] == "apply":
                    try:
                        replacement = json.loads(frame["command"]["revision_json"])["sandbox_internet_change"]
                        if replacement["enabled"] is False and replacement["source_operation"] == manifest["source_operation"]:
                            # A new Off can be prepared while an older On awaits approval.
                            # Its own execute still requires the exact owner-approved manifest.
                            return False
                    except (KeyError, TypeError, ValueError):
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
        if kind == "cancel_removal":
            prior_snapshot = operation / "progress.json"
            try:
                if prior_snapshot.exists():
                    self.current = read(prior_snapshot)
                return self.cancel_node_removal(frame, operation)
            except (KeyError, TypeError, ValueError):
                self.current = prior
                return True
        if kind == "prepare":
            specialized = False
            if not recovery_prepare and command["action"] == "apply":
                try:
                    requested = json.loads(command["revision_json"])
                    specialized = set(requested) in ({"remove_fleet_node"}, {"sandbox_internet_change"})
                except (KeyError, TypeError, ValueError):
                    pass
            history = operation / "progress.json"
            own_prior = prior and prior.get("operation_id") == frame["operation_id"]
            if not recovery_prepare and not own_prior and self.busy_for_prepare(prior, frame):
                return not specialized
            if not recovery_prepare and operation.exists():
                if not specialized:
                    return True
                saved = read(history) if history.exists() else None
                if saved and (saved["revision_sha256"] != frame["revision_sha256"]
                              or saved["phase"] not in {"preparing", "prepared"}):
                    return True
                if saved:
                    self.current = prior = saved
                prepared = operation / "prepared.json"
                if prepared.exists():
                    exact = read(prepared)
                    manifest = json.loads(exact)
                    if (manifest["revision_sha256"] == frame["revision_sha256"]
                            and manifest["expires_at_ms"] > time.time() * 1000):
                        self.emit(frame, "prepared", exact)
                    return True
            if recovery_prepare and prior and prior["phase"] == "empty" and prior["operation_id"] == frame["operation_id"]:
                return True
            if not operation.exists():
                operation.mkdir(mode=0o700)
        elif kind == "execute" and (not prior or prior["operation_id"] != frame["operation_id"]):
            try:
                saved = read(operation / "progress.json")
                exact = read(operation / "prepared.json")
                manifest = json.loads(exact)
            except FileNotFoundError:
                return False
            except (ValueError, TypeError):
                return True
            isolated = manifest.get("format") in {"paperplanes.sandbox-internet.v1", "paperplanes.fleet.node-removal.v1"}
            if (not isolated or command["manifest"] != exact or saved["revision_sha256"] != frame["revision_sha256"]):
                return True
            if not getattr(self, "urgent_off", False) and prior and prior["phase"] in ACTIVE:
                return False
            self.current = prior = saved
        elif not prior or prior["operation_id"] != frame["operation_id"] or prior["revision_sha256"] != frame["revision_sha256"]:
            # Later settings and removal reviews use separate operation IDs.
            # A dispatched fleet apply remains eligible for owner reconciliation.
            if kind != "reconcile" or prior and prior["phase"] in {"destroying", "waiting_for_confirmation", "empty"}:
                return True
            try:
                if prior:
                    later = self.private / prior["operation_id"] / "prepared.json"
                    if later.exists() and json.loads(read(later)).get("action") == "teardown":
                        return True
                saved = read(operation / "progress.json")
                manifest = json.loads(read(operation / "prepared.json"))
            except (OSError, ValueError):
                return True
            if (saved["operation_id"] != frame["operation_id"] or saved["revision_sha256"] != frame["revision_sha256"]
                    or manifest.get("format") != FLEET_FORMAT or manifest.get("action") != "apply"):
                return True
            self.current = prior = saved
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
                if prior["phase"] == "waiting_for_confirmation" and not self.config.get("teardown_parameter"):
                    if not (operation / "teardown-confirmation.json").exists():
                        return False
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
                    if previous.get("operation_id") != frame["operation_id"] or not previous.get("action"):
                        write(denial, {"code": error.code, "message": str(error),
                                       "operation_id": frame["operation_id"]})
            print(encoded({"operation_id": frame["operation_id"], "command": kind,
                           "failure": type(error).__name__, "tool": tool}), flush=True)
            if isinstance(error, SandboxInternetCheckError):
                self.emit(frame, "recovery_required", reason=error.code)
            else:
                self.emit(frame, "quarantined" if self.current and self.current["phase"] == "applying" else "recovery_required",
                          reason=error.code if isinstance(error, HostOperationsSetupError) else None)
        return True

    def acknowledge_result(self, path):
        frame = read(path)
        check = str(uuid.UUID(frame["check_id"]))
        operation = str(uuid.UUID(frame["operation_id"]))
        if (frame["type"] != "fleet.operation.reconcile.ack" or path.name != f"ack-{check}.json"
                or frame["account_id"] != self.config["account_id"] or frame["pilot_id"] != self.config["pilot_id"]):
            raise ValueError("acknowledgment does not match the local installation")
        pending = self.results / f"{check}.json"
        if not pending.exists():
            return
        result = read(pending)
        if any(result[key] != frame[key] for key in ("operation_id", "revision_sha256", "sequence", "check_id")):
            raise ValueError("acknowledgment does not match the committed result")
        write(self.private / operation / f"ack-{check}", True)
        pending.unlink(missing_ok=True)
        pending.with_suffix(".snapshot").unlink(missing_ok=True)

    def process_inbox(self, path):
        urgent = getattr(self, "urgent_off", False)
        try:
            if path.name.startswith("ack-"):
                if urgent:
                    return
                self.acknowledge_result(path)
                frame = None
            else:
                frame = read_request(path, self.config)
                if self.config.get("deployment", {}).get("contract_version") == 2 and self.config.get("sandbox_internet_toggle"):
                    command = frame["command"]
                    off = self.off_document(command)
                    if off is not None and not self.is_internet_off(command):
                        raise ValueError("ambiguous Internet Off request")
                    if (off is not None) != urgent:
                        return
                    if urgent and not self.fresh_off(off):
                        path.unlink(missing_ok=True)
                        return
        except FileNotFoundError:
            return
        except OSError as error:
            if error.errno != errno.ELOOP:
                raise
        except (ValueError, KeyError, TypeError):
            pass
        else:
            if frame is None or self.step(frame):
                path.unlink(missing_ok=True)
            return
        if urgent:
            return
        rejected = self.private / "rejected"
        rejected.mkdir(mode=0o700, exist_ok=True)
        os.replace(path, rejected / f"{uuid.uuid4()}.json")

    @staticmethod
    def fresh_off(document):
        expiry = document.get("expires_at_ms")
        now = time.time() * 1000
        return type(expiry) is int and now < expiry <= now + 300_000

    @staticmethod
    def off_document(command):
        try:
            if command["kind"] == "prepare":
                manifest = json.loads(command["revision_json"]).get("sandbox_internet_change")
            elif command["kind"] == "execute":
                manifest = json.loads(command["manifest"])
                if manifest.get("format") != "paperplanes.sandbox-internet.v1":
                    return None
            else:
                return None
            return manifest if manifest and manifest.get("enabled") is False else None
        except (AttributeError, KeyError, TypeError, ValueError):
            return None

    @staticmethod
    def is_internet_off(command):
        try:
            if command["kind"] == "prepare" and command["action"] == "apply" and command.get("recovery", False) is False:
                revision = json.loads(command["revision_json"])
                settings = revision["sandbox_internet_change"]
                return (set(command) <= {"kind", "action", "revision", "revision_json", "recovery"}
                        and set(revision) == {"sandbox_internet_change"}
                        and set(settings) == {"source_operation", "host_id", "enabled", "expires_at_ms"}
                        and settings["enabled"] is False)
            if command["kind"] == "execute" and set(command) == {"kind", "manifest", "assertion"}:
                manifest = json.loads(command["manifest"])
                return (set(manifest) == {"format", "action", "account_id", "pilot_id", "operation_id",
                                         "revision_sha256", "host_id", "source_operation", "enabled", "expires_at_ms"}
                        and manifest["action"] == "apply"
                        and manifest["format"] == "paperplanes.sandbox-internet.v1" and manifest["enabled"] is False)
        except (KeyError, TypeError, ValueError):
            pass
        return False

    def recover_off_startup(self):
        okay = True
        for dispatch in sorted(self.private.glob("*/internet-dispatch.json")):
            operation = dispatch.parent
            try:
                prepared = read(operation / "prepared.json")
                if self.off_document({"kind": "execute", "manifest": prepared}) is None:
                    continue
                active = read(operation / "progress.json")
                if active["phase"] not in {"applying", "verifying", "recovery_required", "quarantined"}:
                    continue
                self.current = active
                self.resume_verifying()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                okay = False
                print(encoded({"failure": type(error).__name__, "action": "internet-off-startup", "healthy": False}),
                      flush=True)
        return okay

    def dispatch_urgent_inbox(self, workers):
        """Give each fresh approved host its own worker and snapshot context."""
        for host, (thread, _operation) in list(workers.items()):
            if not thread.is_alive():
                thread.join()
                del workers[host]
        for path in sorted(self.inbox.glob("*.json")):
            try:
                frame = read_request(path, self.config)
                command = frame["command"]
                off = self.off_document(command)
                if not (off and command["kind"] == "execute" and self.is_internet_off(command) and self.fresh_off(off)):
                    self.process_inbox(path)
                    continue
                host = str(uuid.UUID(off["host_id"]))
                self.internet_node(host)
                if host in workers:
                    continue
            except (FileNotFoundError, OSError, KeyError, TypeError, ValueError):
                continue

            def handle(request):
                try:
                    worker = Gate(self.config, self.base, caller=self.caller, urgent_off=True)
                    worker.process_inbox(request)
                except Exception as error:
                    print(encoded({"failure": type(error).__name__, "action": "internet-off-execute",
                                   "healthy": False}), flush=True)

            thread = threading.Thread(target=handle, args=(path,), daemon=True)
            workers[host] = (thread, frame["operation_id"])
            thread.start()

    def serve_internet_off(self):
        startup = True
        workers = {}
        while True:
            try:
                if startup:
                    startup = not self.recover_off_startup()
            except Exception as error:
                print(encoded({"failure": type(error).__name__, "action": "internet-off-startup", "healthy": False}),
                      flush=True)
            try:
                self.dispatch_urgent_inbox(workers)
                self.recover_internet(skip={operation for _, operation in workers.values()})
            except Exception as error:
                print(encoded({"failure": type(error).__name__, "action": "internet-off-worker", "healthy": False}),
                      flush=True)
            time.sleep(1)

    def resume_verifying(self):
        if not self.current:
            return
        phase = self.current["phase"]
        operation = self.private / self.current["operation_id"]
        if phase in {"applying", "verifying", "recovery_required", "quarantined"} and (operation / "internet-dispatch.json").exists():
            try:
                self.internet_work(self.current, operation, read(operation / "prepared.json"), replace=phase in {"applying", "verifying"})
                self.recover_internet()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                self.emit(self.current, "recovery_required")
            return
        if phase != "verifying":
            return
        handoff = operation / "handoff.json"
        try:
            prepared = operation / "prepared.json"
            exact = read(prepared) if prepared.exists() else None
            if exact and json.loads(exact).get("format") == FLEET_FORMAT:
                self.verify_fleet_nodes(self.current, operation, exact)
                return
            if not handoff.exists():
                self.emit(self.current, "recovery_required")
                return
            if exact:
                saved = read(handoff)
                if saved.get("manifest_sha256") == digest(prepared.read_bytes()):
                    if read(operation / "dispatch.json") != digest(exact):
                        raise ValueError("saved handoff did not match the approved apply")
                    write(handoff, {**saved, "manifest_sha256": digest(exact), "revision": json.loads(exact)["revision"]})
            self.hook("verify-enrollment", handoff)
            self.emit(self.current, "verified")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            self.emit(self.current, "recovery_required",
                      reason=error.code if isinstance(error, (HostOperationsSetupError, SandboxInternetCheckError)) else None)

    def resume_applying(self):
        operation = self.private / self.current["operation_id"]
        try:
            prepared = operation / "prepared.json"
            exact = read(prepared) if prepared.exists() else None
            if ((operation / "internet-dispatch.json").exists()
                    or exact and json.loads(exact).get("format") == FLEET_FORMAT):
                self.emit(self.current, "verifying")
                return
            if not (operation / "handoff.json").exists():
                completed = operation / "apply-complete.json"
                if not exact or not completed.exists() or read(completed) != digest(exact):
                    raise ValueError("saved apply completion is unavailable")
                self.capture_handoff(self.environment("plan"), operation, operation / "deployment.tfvars.json")
            self.emit(self.current, "verifying")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            self.emit(self.current, "recovery_required")

    def serve(self):
        if self.config["deployment"].get("contract_version") == 2 and self.config.get("sandbox_internet_toggle") is True:
            off = Gate(self.config, self.base, caller=self.caller, urgent_off=True)
            threading.Thread(target=off.serve_internet_off, daemon=True).start()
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
    parser.add_argument("--confirm-teardown", type=uuid.UUID)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--acknowledge-audit-event", type=uuid.UUID)
    parser.add_argument("--audit-phase", choices=("intent", "result", "denial"))
    args = parser.parse_args()
    os.umask(0o077)
    if args.acknowledge_audit_event or args.audit_phase:
        if not args.acknowledge_audit_event or not args.audit_phase or args.review_teardown or args.confirm_teardown:
            parser.error("supply the audit event UUID and phase independently of teardown commands")
        from aws_guard import AwsGuard

        try:
            audit = AwsGuard(read(args.config), STATE / "private", "controller")
            print(audit.acknowledge_audit(args.acknowledge_audit_event, args.audit_phase))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        raise SystemExit(0)
    if args.review_teardown or args.confirm_teardown:
        operation = STATE / "private" / str(args.review_teardown or args.confirm_teardown)
        manifest = read(operation / "prepared.json")
        if json.loads(manifest)["action"] != "teardown":
            parser.error("expected a prepared teardown manifest")
        if args.review_teardown:
            print(json.dumps(json.loads(manifest), indent=2))
            print(digest(manifest))
        elif args.manifest_sha256 != digest(manifest) or not sys.stdin.isatty():
            parser.error("confirmation must match the exact reviewed manifest")
        else:
            if input("Enter the reviewed manifest SHA-256 to confirm teardown: ").strip() != args.manifest_sha256:
                parser.error("teardown confirmation did not match")
            write(operation / "teardown-confirmation.json", args.manifest_sha256)
        raise SystemExit(0)
    with (STATE / "private/gate.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        Gate(read(args.config)).serve()
