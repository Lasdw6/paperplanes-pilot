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
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from aws_guard import supported_instance
from bootstrap import CONF, atomic_write, digest, install_identity, request, run
from fleet_launch import CAPACITY, ordered_nodes
from fleet_gate import SANDBOX_INTERNET_MAX_SLOTS
from provisioner_artifact import ARCHIVE, pin_from, verify

STATE = Path("/var/lib/paperplanes-fleet-ops")
LIB = Path("/usr/local/lib/pilot")
UNITS = Path("/etc/systemd/system")
ROOT = STATE / "private/release/deploy/terraform/aws/root"
TF_URL = "https://releases.hashicorp.com/terraform/1.14.3/terraform_1.14.3_linux_amd64.zip"
TF_SHA256 = "178b2a602251bb68b94732aceca2cc1023d87597cb83dba92cab31b6689edb4d"
OPERATIONS = ("pilot.info", "fleet.capabilities.v1", "fleet.preflight.v1")


def install_release(bundle):
    pins = json.loads((bundle / "release.json").read_bytes())
    pin = pin_from(pins)
    with (bundle / ARCHIVE).open("rb") as archive:
        pilot = verify(archive, pin)
    binary = Path("/usr/local/bin/terraform")
    if not binary.is_file():
        archive = request(TF_URL, 64 * 1024 * 1024)
        if digest(archive) != TF_SHA256:
            raise ValueError("Terraform checksum mismatch")
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            atomic_write(binary, package.read("terraform"), 0o755)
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
    for name in ("aws_guard.py", "aws_transport.py", "bootstrap.py", "cleanup_inventory.py", "fleet_gate.py", "fleet_diagnostics.py", "fleet_launch.py",
                 "fleet_host.py", "fleet_host_remote.py", "fleet_host_bootstrap.sh", "provisioner_summary.py",
                 "ssm_transport.py", "managed_dns.py"):
        atomic_write(LIB / name, (bundle / name).read_bytes(), 0o755 if name == "fleet_host.py" else 0o644)
    for name in ("pilot-fleet-gate.service", "pilot-fleet-diagnostics.service", "pilot-controller-imds.service"):
        atomic_write(UNITS / name, (bundle / name).read_bytes(), 0o644)


def install_module(bundle, aws_home, module_commit):
    module = ROOT.parents[3]
    if not module.exists():
        with tempfile.TemporaryDirectory(dir=aws_home) as scratch:
            with tarfile.open(bundle / "runtime-module.tar") as package:
                package.extractall(scratch, filter="data")
            os.rename(scratch, module)
    write_json(aws_home / "release.json", module_commit)


def prepare_provider(aws_home):
    mirror = aws_home / "terraform-provider-mirror"
    terraform_env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "TF_IN_AUTOMATION": "1",
                     "AWS_EC2_METADATA_DISABLED": "true", "HOME": str(aws_home)}
    if not mirror.exists():
        # Resolve the bundled local child module before asking Terraform for its providers.
        subprocess.run(["/usr/local/bin/terraform", "get", "-no-color"], cwd=ROOT, check=True,
                       timeout=60, stdout=subprocess.DEVNULL, env=terraform_env)
        with tempfile.TemporaryDirectory(dir=aws_home) as scratch:
            target = Path(scratch) / "mirror"
            subprocess.run(["/usr/local/bin/terraform", "providers", "mirror", "-platform=linux_amd64", str(target)],
                           cwd=ROOT, check=True, timeout=300, stdout=subprocess.DEVNULL,
                           env=terraform_env)
            os.rename(target, mirror)
    atomic_write(aws_home / "terraform.rc", f'provider_installation {{\n  filesystem_mirror {{ path = "{mirror}" }}\n}}\n'.encode())
    # Verify and unpack the pinned provider before the first guarded plan.
    subprocess.run(["/usr/local/bin/terraform", "init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color"],
                   cwd=ROOT, check=True, timeout=120, stdout=subprocess.DEVNULL,
                   env={**terraform_env, "TF_CLI_CONFIG_FILE": str(aws_home / "terraform.rc")})


def configure(config, bundle, user):
    aws_home = STATE / "private"
    private_directory(STATE, 0o750, gid=user.pw_gid)
    private_directory(STATE / "inbox", 0o700, user.pw_uid, user.pw_gid)
    private_directory(aws_home, 0o700)
    shutil.copytree(bundle / "python", aws_home / "python", dirs_exist_ok=True)
    install_controller_files(bundle)
    pins = json.loads((bundle / "release.json").read_bytes())
    install_module(bundle, aws_home, pins["module_commit"])
    with ThreadPoolExecutor(max_workers=1) as tasks:
        provider = tasks.submit(prepare_provider, aws_home)
        document, host_config, manifest = configure_installation(config, bundle, pins, aws_home)
        provider.result()
    initialize_installation(config, document, host_config, manifest)


def pin_runtime_fleet(deployment, config, pins):
    limit = pins.get("fleet_max_nodes")
    if limit is None:
        if any(key in config for key in ("fleet_types", "fleet_hostnames", "fleet_validation_names")):
            raise ValueError("the controller bundle does not support a fleet topology")
        return deployment, [config["instance_type"]]
    if (type(limit) is not int or not 2 <= limit <= 8 or config["endpoint_mode"] != "managed"
            or deployment["region"] != "us-east-2" or deployment["purchase"] != "on-demand"
            or not deployment.get("pin_agent_capacity") or pins.get("test_private_endpoint") or not pins.get("aws_transport")):
        raise ValueError("fleet controllers require a scoped, scaled Ohio On-Demand release")
    kinds = config["fleet_types"].split(",")
    modes = pins["instance_types"]
    hardware = pins["hardware_capacity"]
    if (not 1 <= len(kinds) <= limit or kinds[0] != deployment["instance_type"]
            or any(kind not in modes or kind not in hardware or not supported_instance(kind, modes[kind]) for kind in kinds)):
        raise ValueError("the stack selects an unsupported fleet type or node count")
    extras = {f"n{index:02}": {"instance_type": kind, "virtualization": modes[kind],
                             **{field: hardware[kind][field] for field in CAPACITY}}
              for index, kind in enumerate(kinds[1:], start=2)}
    fleet = deployment | {"contract_version": 2, "fleet_identity": config["attempt"], "host_count": len(kinds),
                          "additional_nodes": extras}
    nodes = ordered_nodes(fleet)
    hostnames = [node["hostname"] for node in nodes]
    if (hostnames != config["fleet_hostnames"].split(",")
            or [f"_*.{name}" for name in hostnames] != config["fleet_validation_names"].split(",")
            or nodes[0]["virtualization"] != modes[kinds[0]]):
        raise ValueError("fleet hostnames or virtualization do not match the stack pins")
    return fleet, sorted(set(kinds))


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
    slots = json.loads(trust).get("max_sandboxes")
    hardware = pins.get("hardware_capacity")
    if hardware is not None:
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

    deployment = pins["deployment"] | storage | {
        "name": name, "owner": config["console_account"], "account_id": account, "region": region,
        "max_sandboxes": slots,
        "instance_type": config["instance_type"], "virtualization": config["virtualization"], "vpc_cidr": config["vpc_cidr"],
        "ami_id": pins["runtime_amis"][region], "ssh_public_key": ssh_public_key,
        "availability_zones": config["zones"].split(","),
        "runtime_permissions_boundary_arn": config["runtime_boundary"],
        "endpoint": {"mode": "public", "hostname": config["hostname"], "certificate_mode": "acm-dns",
                     "public_zone_id": config["zone_id"]},
        "state": {"bucket": config["state_bucket"], "key": f"installations/{name}/terraform.tfstate",
                  "region": region, "use_lockfile": True},
    }
    private = pins.get("test_private_endpoint")
    if config["endpoint_mode"] == "private":
        if not private or private["hostname"] != config["hostname"] or config["zone_id"] or not config.get("gateway_ca"):
            raise ValueError("private acceptance endpoint does not match the release bundle")
        deployment["endpoint"] = {"mode": "private", "hostname": config["hostname"], "certificate_mode": "customer-tls"}
    if "release_signing_keys" in pins and not pins["release_signing_keys"]:
        raise ValueError("guided setup requires release signing keys")
    managed_dns = config["endpoint_mode"] == "managed"
    if managed_dns:
        deployment["endpoint"]["managed_public_zone"] = True
    deployment, instance_types = pin_runtime_fleet(deployment, config, pins)
    document = {
        **({"release_signing_keys": pins["release_signing_keys"]} if "release_signing_keys" in pins else {}),
        "account_id": config["console_account"], "pilot_id": config["attempt"], "stack_arn": config["stack_arn"],
        "host_id": name, "profile_ref": pins["profile_ref"], "starter_profile": pins["starter_profile"],
        "module_commit": pins["module_commit"], "bundled_module": True, "python": "/usr/bin/python3.12",
        "sandbox_internet": slots <= SANDBOX_INTERNET_MAX_SLOTS and pins.get("sandbox_internet") is True,
        "sandbox_internet_toggle": slots <= SANDBOX_INTERNET_MAX_SLOTS and pins.get("sandbox_internet_toggle") is True,
        "teardown_parameter": config["teardown_parameter"],
        "deployment": deployment, "authority": authority, "aws_home": str(aws_home), "passkeys": str(passkeys),
        "host_helper": str(LIB / "fleet_host.py"),
        "host_document": config["host_document"],
        "aws_transport": pins["aws_transport"],
        "aws_guard": {
            "regions": [region], "instance_types": instance_types,
            "max_hosts": deployment["host_count"] if deployment.get("contract_version") == 2 else 1,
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
    manifest = aws_home / "installation.json"
    write_json(manifest, {"deployment": deployment})
    return document, host_config, manifest


def initialize_installation(config, document, host_config, manifest):
    sys.path.insert(0, str(LIB))
    from fleet_gate import Gate
    from fleet_host import Host
    from aws_transport import isolated_command

    # systemd can ignore IP filtering when the kernel cannot load the cgroup program.
    # Probe the known-local metadata address from both sides before enrolling a runner.
    with socket.create_connection(("169.254.169.254", 80), timeout=2):
        pass
    probe = ("import socket,sys; s=socket.socket(); s.settimeout(1); "
             "sys.exit(1 if s.connect_ex(('169.254.169.254', 80)) == 0 else 0)")
    subprocess.run(isolated_command([sys.executable, "-c", probe]), check=True, timeout=10)

    gate = Gate(document, caller="controller")
    env = gate.environment("plan")
    gate.runtime(env, "compile-manifest", manifest)
    bootstrap_env = gate.environment("bootstrap")
    gate.runtime(bootstrap_env, "seed-state", manifest)
    gate.aws_transport(bootstrap_env).seed_control()
    host = Host(document, host_config, caller="controller")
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
        install_release(bundle)
        configure(config, bundle, user)
        if not (CONF / "pilot.toml").exists():
            install_identity(config, release_installer=lambda _origin: None, operations=OPERATIONS)
        drop_in = UNITS / "pilot.service.d"
        private_directory(drop_in, 0o755)
        atomic_write(drop_in / "controller.conf", b"[Unit]\nRequires=pilot-controller-imds.service\nAfter=pilot-controller-imds.service\n", 0o644)
        atomic_write(CONF / "fleet-enabled", b"", 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "pilot-fleet-gate.service", "pilot-fleet-diagnostics.service", "pilot.service")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit("Provisioner bootstrap failed running " + Path(error.cmd[0]).name)

