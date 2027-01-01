"""Install and configure the v2 provisioner using its verified release bundle."""
import base64
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import time
import uuid

from bootstrap import CONF, atomic_write, digest, run
from fleet_gate import EXTRA_JOURNAL, SANDBOX_INTERNET_MAX_SLOTS
from provisioner_artifact import ARCHIVE, pin_from, verify
from provisioner_enrollment import milestone
from provisioner_terraform import STATE, install_module, install_terraform, prepare_provider

LIB = Path("/usr/local/lib/pilot")
UNITS = Path("/etc/systemd/system")


def install_release(bundle):
    pins = json.loads((bundle / "release.json").read_bytes())
    pin = pin_from(pins)
    with (bundle / ARCHIVE).open("rb") as archive:
        pilot = verify(archive, pin)
    with tarfile.open(fileobj=io.BytesIO(pilot)) as package:
        for name, path, mode in (
            ("pilot", Path("/usr/local/bin/pilot"), 0o755),
            ("pilot.service", UNITS / "pilot.service", 0o644),
        ):
            data = package.extractfile("pilot-linux-x86_64/" + name).read()
            atomic_write(path, data, mode)
    if run("/usr/local/bin/pilot", "version").decode().strip() != "pilot " + pin["version"][1:]:
        raise ValueError("Pilot release does not match the controller pin")


def private_directory(path, mode, uid=0, gid=0):
    path.mkdir(parents=True, exist_ok=True)
    os.chown(path, uid, gid)
    path.chmod(mode)


def write_json(path, value):
    atomic_write(path, json.dumps(value, separators=(",", ":")).encode())


def install_controller_files(bundle):
    private_directory(LIB, 0o755)
    for name in ("aws_guard.py", "aws_transport.py", "bootstrap.py", "cleanup_inventory.py", "interrupted_launch.py", "early_stack.py",
                 "fleet_gate.py", "fleet_diagnostics.py",
                 "fleet_host.py", "fleet_host_remote.py", "fleet_host_bootstrap.sh", "provisioner_summary.py",
                 "ssm_transport.py", "managed_dns.py", "guided_backup.py", "sleep_storage.py", "backup_cleanup.py", "backup_cleanup_review.py",
                 "automatic_capacity.py", "automatic_capacity_plan.py", "automatic_capacity_worker.py",
                 "automatic_capacity_aws.py", "automatic_capacity_enroll.py", "automatic_capacity_setup.py",
                 "automatic_capacity_service.py", "elastic_receipt.py"):
        atomic_write(LIB / name, (bundle / name).read_bytes(), 0o755 if name == "fleet_host.py" else 0o644)
    for name in ("pilot-fleet-gate.service", "pilot-fleet-diagnostics.service", "pilot-controller-imds.service",
                 "pilot-backup-cleanup.service", "pilot-backup-cleanup.timer",
                 "pilot-backup-cleanup-review.service", "pilot-backup-cleanup-review.timer",
                 "pilot-automatic-capacity.service"):
        atomic_write(UNITS / name, (bundle / name).read_bytes(), 0o644)
    if (bundle / "early-stack-prices.json").is_file():
        atomic_write(LIB / "early-stack-prices.json", (bundle / "early-stack-prices.json").read_bytes(), 0o644)


def configure(config, bundle, user, *, provider_ready=False):
    aws_home = STATE / "private"
    private_directory(STATE, 0o750, gid=user.pw_gid)
    private_directory(STATE / "inbox", 0o700, user.pw_uid, user.pw_gid)
    private_directory(aws_home, 0o700)
    shutil.copytree(bundle / "python", aws_home / "python", dirs_exist_ok=True)
    install_controller_files(bundle)
    pins = json.loads((bundle / "release.json").read_bytes())
    if provider_ready:
        document, host_config, manifest = configure_installation(config, bundle, pins, aws_home)
    else:
        install_module(bundle, aws_home, pins["module_commit"])
        with ThreadPoolExecutor(max_workers=1) as tasks:
            provider = tasks.submit(prepare_provider, aws_home)
            document, host_config, manifest = configure_installation(config, bundle, pins, aws_home)
            provider.result()
    initialize_installation(config, document, host_config, manifest)


def configure_installation(config, bundle, pins, aws_home):
    ssh = aws_home / "operator"
    if not ssh.exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh))
    ssh_public_key = run("ssh-keygen", "-y", "-f", str(ssh)).decode().strip()
    passkeys = CONF / "fleet-passkeys.json"
    link_trust = CONF / "fleet-host-trust.json"
    registration = json.loads(base64.b64decode(config["approval_passkey"], validate=True))
    if registration.pop("format") != "paperplanes.passkey-registration.v1":
        raise ValueError("invalid owner passkey registration")
    registration = {field: registration[field] for field in ("credential_id", "public_key_cose", "rp_id", "origin")}
    registration["origins"] = [registration.pop("origin")]
    write_json(passkeys, [registration])
    run("/usr/local/bin/pilot", "check-fleet-trust", "--trust", str(passkeys))
    trust = base64.b64decode(config["host_trust"], validate=True)
    if digest(trust) != config["host_trust_sha256"]:
        raise ValueError("runtime trust does not match the owner-reviewed fingerprint")
    early = config.get("selection_mode") == "plan"
    slots = json.loads(trust).get("max_sandboxes")
    hardware = pins.get("hardware_capacity")
    if early:
        from early_stack import verify_seed

        provision = {"account_id": config["console_account"], "host_id": config["name"],
                     "deployment": {"region": config["region"]}}
        verify_seed(provision, json.loads(trust))
        types = pins["regional_capacity"][config["region"]]
        if not types:
            raise ValueError("the early stack region has no qualified sizes")
        storage = {}
    elif hardware is not None:
        capacity = hardware.get(config["instance_type"], {})
        if type(slots) is not int or slots < 1 or slots != capacity.get("max_sandboxes"):
            raise ValueError("runtime trust sandbox limit differs from the immutable hardware capacity")
        storage = {key: capacity[key] for key in (
            "sandbox_volume_gib", "sandbox_volume_iops", "sandbox_volume_throughput",
        )} | {"pin_agent_capacity": True}
    else:
        # The legacy module has a static 16-slot profile and a release-wide disk.
        if (type(slots) is not int or not 1 <= slots <= 16
                or pins["deployment"].get("sandbox_volume_gib", 128) < slots * 4 + 16):
            raise ValueError("runtime trust sandbox limit exceeds the legacy deployment bounds")
        storage = {}
    atomic_write(link_trust, trust)

    account, region, name = (config[key] for key in ("aws_account", "region", "name"))
    aws = aws_home / ".aws"
    private_directory(aws, 0o700)
    profile_config = []
    authority = {}
    for phase in ("plan", "bootstrap", "apply", "teardown", "host"):
        role = config[phase + "_role"]
        profile_config.append(f"[profile {phase}]\nrole_arn = {role}\ncredential_source = Ec2InstanceMetadata\nregion = {region}\n")
        authority[phase] = {"profile": phase, "role_arn": role,
                            "session_arn_prefix": f"arn:aws:sts::{account}:assumed-role/{role.rsplit('/', 1)[1]}"}
    atomic_write(aws / "config", "\n".join(profile_config).encode())

    placement = {} if early else {"max_sandboxes": slots, "instance_type": config["instance_type"],
                                  "virtualization": config["virtualization"], "availability_zones": config["zones"].split(",")}
    deployment = pins["deployment"] | storage | placement | {
        "name": name, "owner": config["console_account"], "account_id": account, "region": region,
        "vpc_cidr": config["vpc_cidr"],
        "ami_id": pins["runtime_amis"][region], "ssh_public_key": ssh_public_key,
        "runtime_permissions_boundary_arn": config["runtime_boundary"],
        "endpoint": {"mode": "public", "hostname": config["hostname"], "certificate_mode": "acm-dns",
                     "public_zone_id": config.get("zone_id")},
        "state": {"bucket": config["state_bucket"], "key": f"installations/{name}/terraform.tfstate",
                  "region": region, "use_lockfile": True},
    }
    private = pins.get("test_private_endpoint")
    if config.get("endpoint_mode") == "private" or early and private:
        if (not private or private["hostname"] != config["hostname"] or (not early and config.get("zone_id"))
                or not config.get("gateway_ca")):
            raise ValueError("private acceptance endpoint does not match the release bundle")
        deployment["endpoint"] = {"mode": "private", "hostname": config["hostname"], "certificate_mode": "customer-tls"}
    if "release_signing_keys" in pins and not pins["release_signing_keys"]:
        raise ValueError("guided setup requires release signing keys")
    managed_dns = (early and not private) or config.get("endpoint_mode") == "managed"
    if managed_dns:
        deployment["endpoint"]["managed_public_zone"] = True
    if early:
        for field in ("instance_type", "virtualization", "max_sandboxes", "availability_zones", "purchase",
                      "sandbox_volume_gib", "sandbox_volume_iops", "sandbox_volume_throughput"):
            deployment.pop(field, None)
    extra = early and config.get("extra_role")
    if extra:
        deployment["extra_server"] = {"types": extra_types(types)}
    backup = None
    sleep = config.get("sandbox_sleep_storage", "off")
    offered = "sandbox_sleep_storage" in pins
    if sleep != "off" and not offered:
        raise ValueError("the pinned bundle does not support sleeping sandboxes in S3")
    if config.get("sandbox_backups") == "on" or offered:
        if pins.get("sandbox_backups") is not True:
            raise ValueError("the pinned bundle does not support sandbox backups")
        if offered and not config.get("backup_cleanup_role"):
            raise ValueError("sleeping sandboxes in S3 need the cleanup role")
        from guided_backup import backup_settings
        backup = backup_settings(config["sandbox_backup_bucket"], config["console_account"], region,
                                 backups=config.get("sandbox_backups") == "on", sleep=sleep)
    cleanup = None
    if backup and config.get("backup_cleanup_role"):
        data = (bundle / "paperplanes-backup-cleanup").read_bytes()
        if digest(data) != pins["backup_cleanup_binary_sha256"]:
            raise ValueError("the bundled cleanup binary differs from its release pin")
        atomic_write(LIB / "paperplanes-backup-cleanup", data, 0o700)
        cleanup = {**backup, "role": config["backup_cleanup_role"], "manager": config["attempt"],
                   "aws_account": config["aws_account"], **({"sleep": sleep} if offered else {})}
        backup["cleanup_manager"] = True
    document = {
        **({"early_stack": {"hostname": config["hostname"], "managed_zone_id": config["zone_id"], "types": types,
                           "spot_ceiling": pins.get("regional_spot_ceiling", {}).get(region, {})}} if early else {}),
        **({"backup_cleanup": cleanup} if cleanup else {}),
        **({"extra_server": {"role_arn": extra}} if extra else {}),
        **({"release_signing_keys": pins["release_signing_keys"]} if "release_signing_keys" in pins else {}),
        "account_id": config["console_account"], "pilot_id": config["attempt"], "stack_arn": config["stack_arn"],
        "host_id": name, "profile_ref": pins["profile_ref"], "starter_profile": pins["starter_profile"],
        "module_commit": pins["module_commit"], "bundled_module": True, "python": "/usr/bin/python3.12",
        "sandbox_internet": (early or slots <= SANDBOX_INTERNET_MAX_SLOTS) and pins.get("sandbox_internet") is True,
        "sandbox_internet_toggle": (early or slots <= SANDBOX_INTERNET_MAX_SLOTS) and pins.get("sandbox_internet_toggle") is True,
        **({"sandbox_backup": backup} if backup else {}),
        "deployment": deployment, "authority": authority, "aws_home": str(aws_home), "passkeys": str(passkeys),
        "host_helper": str(LIB / "fleet_host.py"),
        "host_document": config["host_document"],
        "aws_transport": pins["aws_transport"],
        "aws_guard": {
            "regions": [region], "instance_types": sorted(types) if early else [config["instance_type"]], "max_hosts": 1,
            "vpc_cidr": config["vpc_cidr"], "ami_owners": config["ami_owners"].split(","),
            "required_tags": {"PaperplanesDeployment": name, "Name": name, "ppr.owner": config["console_account"]},
            "applies_per_hour": int(config["applies_per_hour"]), "mutations_per_minute": int(config["mutations_per_minute"]),
            "log_group": config["audit_log"],
        },
    }
    host_config = {
        **authority["host"], "ssh_key": str(ssh), "gateway_url": config["origin"],
        **({"gateway_ca": config["gateway_ca"]} if config.get("gateway_ca") else {}),
        "controller_cert": str(CONF / "pilot-client.pem"), "controller_key": str(CONF / "pilot-client.key"),
        "trust_file": str(link_trust), "trust_sha256": config["host_trust_sha256"],
        "spot_ceiling_hourly_usd": pins.get("spot_ceiling_hourly_usd"),
    }
    if private:
        document["test_runtime_key_parameter"] = private["key_parameter"]
        document["aws_guard"]["required_tags"]["ppr.test"] = private["tag"]
        certificate, key = CONF / "runtime-certificate.pem", CONF / "runtime-tls.key"
        atomic_write(certificate, (bundle / "runtime-certificate.pem").read_bytes())
        host_config["private_tls"] = {"certificate": str(certificate), "key": str(key), "trust_ca": config["gateway_ca"]}
    write_json(CONF / "fleet-gate.json", document)
    write_json(CONF / "fleet-host.json", host_config)
    if cleanup:
        atomic_write(CONF / "backup-cleanup-enabled", b"")
    if extra:
        prepare_extra_server(config, passkeys)
    manifest = aws_home / "installation.json"
    write_json(manifest, {"deployment": deployment})
    return document, host_config, manifest


def extra_types(types):
    """Every offered nested type that can be bought On-Demand can also be the extra server."""
    fields = ("max_sandboxes", "sandbox_volume_gib", "sandbox_volume_iops", "sandbox_volume_throughput")
    return {kind: {field: row[field] for field in fields} for kind, row in types.items()
            if row["virtualization"] == "nested" and "on-demand" in row["purchase_options"]}


def prepare_extra_server(config, passkeys):
    """Create the approval journal once. It stays off until the owner approves a server type and a budget."""
    from automatic_capacity import Ledger

    settings, journal = CONF / "automatic-capacity.json", STATE / "private" / EXTRA_JOURNAL
    if settings.exists():
        return
    scope = {"account_id": config["console_account"], "aws_account_id": config["aws_account"],
             "setup_id": config["attempt"], "manager_id": config["attempt"], "epoch": str(uuid.uuid4())}
    # The settings come last. Without them a journal is only the rest of an interrupted setup.
    journal.unlink(missing_ok=True)
    Ledger(journal, scope).initialize()
    write_json(settings, {"passkeys": str(passkeys), "scope": scope})


def initialize_installation(config, document, host_config, manifest):
    sys.path.insert(0, str(LIB))
    from fleet_gate import Gate
    from aws_transport import isolated_command

    # systemd can ignore IP filtering when the kernel cannot load the cgroup program.
    # Probe the known-local metadata address from both sides before enrolling a runner.
    with socket.create_connection(("169.254.169.254", 80), timeout=2):
        pass
    probe = ("import socket,sys; s=socket.socket(); s.settimeout(1); "
             "sys.exit(1 if s.connect_ex(('169.254.169.254', 80)) == 0 else 0)")
    subprocess.run(isolated_command([sys.executable, "-c", probe]), check=True, timeout=10)

    gate = Gate(document, caller="controller")
    if not document.get("early_stack"):
        env = gate.environment("plan")
        gate.runtime(env, "compile-manifest", manifest)
    # The loader starts enrollment in parallel with package install. Successful
    # enrollment proves the stack has finished creating the boundary before we
    # put objects in a versioned bucket that CloudFormation may need to roll back.
    run("systemctl", "start", "pilot-controller-enrollment.service")
    bootstrap_env = gate.environment("bootstrap")
    gate.runtime(bootstrap_env, "seed-state", manifest)
    gate.aws_transport(bootstrap_env).seed_control()
    host = initialize_host(document, host_config)
    if private_tls := host_config.get("private_tls"):
        name = document["test_runtime_key_parameter"]
        parameter = host.aws("ssm", "get-parameter", "--name", name, "--with-decryption")["Parameter"]
        if parameter.get("Type") != "SecureString" or parameter.get("Name") != name:
            raise ValueError("the test runtime TLS key must be stored as a SecureString")
        certificate, key = (Path(private_tls[field]) for field in ("certificate", "key"))
        atomic_write(key, parameter["Value"].encode())
        run("openssl", "verify", "-CAfile", config["gateway_ca"], "-verify_hostname", config["hostname"], str(certificate))
        if run("openssl", "x509", "-in", str(certificate), "-noout", "-pubkey") != run("openssl", "pkey", "-in", str(key), "-pubout"):
            raise ValueError("the test runtime certificate and TLS key do not match")
    host.trust()


def initialize_host(document, host_config):
    from aws_guard import request_deadline
    from fleet_host import Host

    # A slow initial connection to STS should not replay manifest generation
    # and state initialization. A role denial still fails closed.
    for attempt in range(1, 4):
        deadline = request_deadline.set(time.monotonic() + 8)
        try:
            return Host(document, host_config, caller="controller")
        except OSError as error:
            if attempt == 3 or isinstance(error, ssl.SSLError) or isinstance(error.__cause__, ssl.SSLError):
                raise
            milestone("installation_host_identity_retry", attempt=attempt, error=type(error).__name__)
        finally:
            request_deadline.reset(deadline)
        time.sleep(attempt)


def main():
    os.umask(0o077)
    config = json.loads(Path(sys.argv[1]).read_bytes())
    bundle = Path(__file__).resolve().parent
    try:
        pwd.getpwnam("pilot")
    except KeyError:
        run("useradd", "--system", "--user-group", "--home-dir", "/var/lib/pilot", "--shell", "/sbin/nologin", "pilot")
    user = pwd.getpwnam("pilot")
    if not (CONF / "fleet-enabled").exists():
        private_directory(CONF, 0o750, gid=user.pw_gid)
        bundled_ca = bundle / "gateway-ca.pem"
        if bundled_ca.is_file():
            ca_file = CONF / "gateway-ca.pem"
            atomic_write(ca_file, bundled_ca.read_bytes(), 0o640, user.pw_gid)
            config["gateway_ca"] = str(ca_file)
        prepared = CONF / "fleet-prepared"
        if not prepared.exists():
            with ThreadPoolExecutor(max_workers=1) as tasks:
                terraform = tasks.submit(early_terraform)
                install_release(bundle)
                provider_ready = terraform.result()
            configure(config, bundle, user, provider_ready=provider_ready)
            atomic_write(prepared, b"", 0o644)
            milestone("installation_configured")
        if config.get("selection_mode") == "plan":
            # The local gate and diagnostics use the owner trust and scoped AWS
            # roles already on disk. Pilot's gateway connection still waits for
            # the verified client identity.
            run("systemctl", "daemon-reload")
            run("systemctl", "enable", "--now", "pilot-fleet-gate.service", "pilot-fleet-diagnostics.service")
        run("systemctl", "start", "pilot-controller-enrollment.service")
        drop_in = UNITS / "pilot.service.d"
        private_directory(drop_in, 0o755)
        atomic_write(drop_in / "controller.conf", b"[Unit]\nRequires=pilot-controller-imds.service\nAfter=pilot-controller-imds.service\n", 0o644)
        atomic_write(CONF / "fleet-enabled", b"", 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "pilot-fleet-gate.service", "pilot-fleet-diagnostics.service", "pilot.service")
    if (CONF / "automatic-capacity.json").is_file():
        run("systemctl", "enable", "--now", "pilot-automatic-capacity.service")
    milestone("controller_services_started")
    if (CONF / "backup-cleanup-enabled").is_file():
        run("systemctl", "enable", "--now", "pilot-backup-cleanup.timer", "pilot-backup-cleanup-review.timer")


def early_terraform():
    result = subprocess.run(["systemctl", "start", "pilot-controller-terraform.service"],
                            check=False, timeout=540)
    if result.returncode == 0:
        return True
    install_terraform()
    return False


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit("Provisioner bootstrap failed running " + Path(error.cmd[0]).name)

