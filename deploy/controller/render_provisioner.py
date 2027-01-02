"""Build the versioned v2 AWS provisioner template and its checksum-pinned bundle."""
import argparse
import base64
import gzip
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener
from zipfile import ZipFile

from aws_guard import supported_instance
from bootstrap import request
from cleanup_inventory import CONTROL_DEFAULTS, CONTROLLER_STACK_TAG, state_identities
from guided_backup import BUCKET_NAME, CLEANUP_RUNTIME_COMMIT, CREATE_BUCKET, PREFIX, RETENTION_DAYS, SLEEP_STORAGE
from provisioner_artifact import ARCHIVE, ReleaseRedirects, download, pin_from
from render import HERE, ORIGIN, getatt, ref, render, resource, sub

REVISION = "pilot-controller-v2"
ESTABLISHED_TYPES = {"c8i.2xlarge", "c8i.4xlarge"}
CAPACITY_FIELDS = {
    "RuntimeMaxSandboxes": "max_sandboxes",
    "RuntimeSandboxVolumeGiB": "sandbox_volume_gib",
    "RuntimeSandboxVolumeIops": "sandbox_volume_iops",
    "RuntimeSandboxVolumeThroughput": "sandbox_volume_throughput",
}
READINESS_LOCATION = b"""    location ^~ /data/v1/fleet-readiness/ {
        alias /run/paperplanes-fleet-readiness/;
        autoindex off;
        default_type text/plain;
        add_header Cache-Control no-store always;
    }
"""
NAME = "ppr-runtime-marker"
ACCOUNT = "111122223333"
REGION = "us-west-9"
BUCKET = "provisioner-state-bucket-marker"
ZONE = "ZPUBLICZONEMARKER"
HOST = "endpoint-name.invalid"
OWNER = "local-owner-marker"
AMI = "ami-aabcdef"
INSTANCE_TYPE = "ppr-instance-type-marker"
STACK = "ppr-controller-stack-marker"
DNS_TAGS = ("PprRuntimeHostname", "PprRuntimeZone")
EC2_READS = ["DescribeAddresses", "DescribeAddressesAttribute", "DescribeAvailabilityZones",
             "DescribeImages", "DescribeInstances",
             "DescribeInstanceAttribute", "DescribeInstanceCreditSpecifications", "DescribeInstanceStatus",
             "DescribeInstanceTypeOfferings", "DescribeInstanceTypes", "DescribeInternetGateways", "DescribeKeyPairs",
             "DescribeLaunchTemplates", "DescribeLaunchTemplateVersions", "DescribeNatGateways",
             "DescribeNetworkAcls", "DescribeNetworkInterfaces", "DescribeRouteTables", "DescribeSecurityGroupRules", "DescribeSecurityGroups",
             "DescribeSpotInstanceRequests", "DescribeSpotPriceHistory", "DescribeSubnets", "DescribeTags",
             "DescribeVolumes", "DescribeVpcAttribute", "DescribeVpcs"]
ELB_READS = ["DescribeCapacityReservation", "DescribeListeners", "DescribeListenerAttributes", "DescribeListenerCertificates", "DescribeLoadBalancers",
             "DescribeLoadBalancerAttributes", "DescribeRules", "DescribeSSLPolicies", "DescribeTags",
             "DescribeTargetGroups", "DescribeTargetGroupAttributes", "DescribeTargetHealth"]
FILES = (
    "bootstrap.py", "provisioner_bootstrap.py", "provisioner_enrollment.py", "provisioner_terraform.py", "provisioner_artifact.py", "aws_guard.py", "aws_transport.py", "cleanup_inventory.py", "interrupted_launch.py", "guided_backup.py",
    "early_stack.py", "fleet_gate.py", "fleet_diagnostics.py", "fleet_host.py",
    "fleet_host_remote.py", "fleet_host_bootstrap.sh", "provisioner_summary.py", "ssm_transport.py", "managed_dns.py", "pilot-controller-imds.service",
    "pilot-fleet-gate.service", "pilot-fleet-diagnostics.service",
    "automatic_capacity.py", "automatic_capacity_plan.py", "automatic_capacity_worker.py", "automatic_capacity_aws.py",
    "automatic_capacity_enroll.py", "automatic_capacity_setup.py", "automatic_capacity_service.py", "elastic_receipt.py",
    "pilot-automatic-capacity.service",
    "sleep_storage.py", "backup_cleanup.py", "backup_cleanup_review.py", "pilot-backup-cleanup.service", "pilot-backup-cleanup.timer",
    "pilot-backup-cleanup-review.service", "pilot-backup-cleanup-review.timer",
)

LOADER = """#!/bin/bash
set -eu
umask 077
install -d -m 0700 /opt/pilot-provisioner
cd /opt/pilot-provisioner
cat >config.json <<'PILOT_CONFIG'
@CONFIG@
PILOT_CONFIG
cat >bootstrap.service <<'PILOT_SERVICE'
[Unit]
Description=Install the Paperplanes fleet provisioner
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=900
WorkingDirectory=/opt/pilot-provisioner
ExecStart=/bin/bash /opt/pilot-provisioner/install.sh
PILOT_SERVICE
cat >install.sh <<'PILOT_INSTALL'
#!/bin/bash
set -eu
milestone() { printf '{"milestone":"%s","time_ms":%s}\\n' "$1" "$(date +%s%3N)"; }
milestone bootstrap_started
trap 'milestone bootstrap_failed' ERR
if [[ ! -f release/verified ]]; then
  curl --fail --silent --show-error --proto '=https' --max-time 120 --max-filesize @SIZE@ '@URL@' -o release.tar.gz
  test "$(wc -c <release.tar.gz)" -eq @SIZE@
  echo '@SHA@  release.tar.gz' | sha256sum --check --status
  mkdir -p release
  tar -xzf release.tar.gz -C release --no-same-owner
  milestone release_unpacked
  if ! getent passwd pilot >/dev/null; then
    useradd --system --user-group --home-dir /var/lib/pilot --shell /sbin/nologin pilot
  fi
  systemctl start --no-block pilot-controller-enrollment.service
  systemctl start --no-block pilot-controller-terraform.service
  dnf install -y --setopt=install_weak_deps=False awscli-2 python3.12 bind-utils openssh-clients iptables-nft ./release/session-manager-plugin.rpm
  milestone packages_installed
  touch release/verified
fi
python3.12 release/provisioner_bootstrap.py config.json
milestone bootstrap_finished
systemctl disable --now pilot-controller-bootstrap.timer
PILOT_INSTALL
cat >enrollment.service <<'PILOT_ENROLLMENT'
[Unit]
Description=Enroll the Paperplanes fleet provisioner
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=900
UMask=0077
WorkingDirectory=/opt/pilot-provisioner
ExecStart=/usr/bin/python3 release/provisioner_enrollment.py config.json
PILOT_ENROLLMENT
cat >terraform.service <<'PILOT_TERRAFORM'
[Unit]
Description=Prepare the pinned fleet provisioner Terraform
After=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=480
UMask=0077
WorkingDirectory=/opt/pilot-provisioner
ExecStart=/usr/bin/python3 release/provisioner_terraform.py
PILOT_TERRAFORM
cat >bootstrap.timer <<'PILOT_TIMER'
[Unit]
Description=Retry provisioner bootstrap
[Timer]
OnActiveSec=1s
OnUnitInactiveSec=30s
AccuracySec=1s
[Install]
WantedBy=timers.target
PILOT_TIMER
install -m 0644 bootstrap.service /etc/systemd/system/pilot-controller-bootstrap.service
install -m 0644 enrollment.service /etc/systemd/system/pilot-controller-enrollment.service
install -m 0644 terraform.service /etc/systemd/system/pilot-controller-terraform.service
install -m 0644 bootstrap.timer /etc/systemd/system/pilot-controller-bootstrap.timer
for unit in sshd.service amazon-ssm-agent.service dnf-makecache.timer; do
  if systemctl cat "$unit" >/dev/null 2>&1; then systemctl mask --now "$unit"; fi
done
systemctl daemon-reload
systemctl enable --now pilot-controller-bootstrap.timer
"""


def allow(actions, resources, condition=None):
    return {"Effect": "Allow", "Action": actions, "Resource": resources,
            **({"Condition": condition} if condition else {})}


def policy(statements):
    return {"Version": "2012-10-17", "Statement": statements}


def external_module(root, commit):
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("use a full runtime module commit")
    return subprocess.check_output(["git", "-C", str(root), "archive", commit, "deploy/terraform/aws"])


def with_guided_backup(module):
    root = "deploy/terraform/aws/"
    updates = {
        root + "root/main.tf": (
            b'module "host" {',
            b'variable "guided_backup" {\n  type = any\n  default = null\n}\n\n'
            b'module "host" {\n  guided_backup = var.guided_backup',
        ),
        root + "compute.tf": (
            b'write_files = concat([',
            b'write_files = concat(local.backup_files, [',
        ),
    }
    output = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(module)) as supplied, tarfile.open(fileobj=output, mode="w") as archive:
        for entry in supplied:
            data = supplied.extractfile(entry).read() if entry.isfile() else None
            if entry.name in updates:
                before, after = updates.pop(entry.name)
                if data.count(before) != 1:
                    raise ValueError("the pinned runtime module changed its guided host layout")
                data = data.replace(before, after, 1)
                if entry.name == root + "compute.tf":
                    before = b'depends_on = [aws_iam_role_policy.session, aws_vpc_security_group_egress_rule.host_https]'
                    if data.count(before) != 1:
                        raise ValueError("the pinned runtime module changed its instance dependencies")
                    data = data.replace(before, before[:-1] + b', aws_iam_role_policy.guided_backup, aws_vpc_endpoint.guided_backup]')
                entry.size = len(data)
            if entry.name.endswith(".tf") and data and b'resource "aws_vpc_endpoint"' in data:
                raise ValueError("review the runtime's existing VPC endpoint before enabling guided backups")
            archive.addfile(entry, io.BytesIO(data) if data is not None else None)
        if updates:
            raise ValueError("the pinned runtime module does not support guided backups")
        data = (HERE / "guided-backup.tf").read_bytes()
        entry = tarfile.TarInfo(root + "guided-backup.tf")
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def supports_sandbox_internet(module_tar, runtime_tree, runtime_commit):
    with tarfile.open(fileobj=io.BytesIO(module_tar)) as supplied:
        module_schema = json.load(supplied.extractfile("deploy/terraform/aws/deployment-v1.schema.json"))
    egress = module_schema["properties"]["deployment"]["properties"]["guest_egress"]
    if "internet" not in egress.get("enum", []):
        return False
    profile_schema = json.loads(subprocess.check_output([
        "git", "-C", str(runtime_tree), "show", runtime_commit + ":contracts/profile/v0/profile.schema.json",
    ]))
    return "internet" in profile_schema["$defs"]["EgressMode"].get("enum", [])


def with_node_settings(deployment, module_tar):
    """A new server always tells the runtime what its sandbox volume can do, and allows sleep where the module can."""
    with tarfile.open(fileobj=io.BytesIO(module_tar)) as supplied:
        schema = json.load(supplied.extractfile("deploy/terraform/aws/deployment-v1.schema.json"))
    fields = schema["properties"]["deployment"]["properties"]
    if "sandbox_disk_limits" not in fields:
        raise ValueError("the runtime module has no sandbox_disk_limits setting; pin runtime alpha.28 or later")
    return deployment | {"sandbox_disk_limits": True} | ({"sleep_enabled": True} if "sleep_enabled" in fields else {})


def with_small_profile(module_tar, default_profile):
    profile = json.loads(default_profile)
    if profile["id"] != "agent" or profile["start"]["mode"] != "warm":
        raise ValueError("the pinned runtime must supply the warm agent profile")
    profile["start"]["pool_size"] = 2
    marker = b'      ], var.deployment.purchase == "spot" ? ['
    insert = b'''    ], var.deployment.instance_type == "c8i.2xlarge" ? [{
      path        = "/etc/paperplanes/profiles/agent.json"
      permissions = "0644"
      encoding    = "b64"
      content     = filebase64("${path.module}/host/agent-16gib.json")
    }] : [], var.deployment.purchase == "spot" ? ['''
    result = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(module_tar)) as supplied, tarfile.open(fileobj=result, mode="w") as bundle:
        modified = False
        for entry in supplied:
            payload = supplied.extractfile(entry).read() if entry.isfile() else None
            if entry.name == "deploy/terraform/aws/compute.tf":
                if payload.count(marker) != 1:
                    raise ValueError("the pinned compute template changed its cloud-init structure")
                payload = payload.replace(marker, insert)
                entry.size = len(payload)
                modified = True
            bundle.addfile(entry, io.BytesIO(payload) if payload is not None else None)
        if not modified:
            raise ValueError("the pinned module lacks its compute template")
        document = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
        entry = tarfile.TarInfo("deploy/terraform/aws/host/agent-16gib.json")
        entry.size = len(document)
        bundle.addfile(entry, io.BytesIO(document))
    return result.getvalue()


def with_private_test_endpoint(module_tar, run):
    return replace_module_files(module_tar, {
        "endpoint.tf": [
            (b'count = !local.public && var.deployment.endpoint.private_zone_id == null ? 1 : 0', b'count = 0'),
            (b'count   = local.public ? 0 : 1', b'count   = 0'),
        ],
        "outputs.tf": [(b'aws_route53_record.private[0].zone_id', b'null')],
        "network.tf": [
            (b'{ PaperplanesDeployment = local.name }', b'{ PaperplanesDeployment = local.name, "ppr.test" = "' + run.encode() + b'" }'),
        ],
        "compute.tf": [
            (b'[["/usr/local/sbin/paperplanes-bootstrap"]]',
             b'[["sh", "-c", "echo 127.0.0.1 ${local.hostname} >> /etc/hosts"], ["/usr/local/sbin/paperplanes-bootstrap"]]'),
        ],
        "deployment.py": [
            (b'for zone in aws(region, "route53", "list-hosted-zones")["HostedZones"]}',
             b'for zone in aws(region, "route53", "list-hosted-zones")["HostedZones"]} if ids.get("aws_route53_zone") or before["records"] else set()'),
        ],
    })


def with_public_readiness(module_tar):
    marker = b"    location /data/v1/ {\n"
    return replace_module_files(module_tar, {"host/enroll.sh": [(marker, READINESS_LOCATION + marker)]})


def replace_module_files(module_tar, changes):
    result = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(module_tar)) as source, tarfile.open(fileobj=result, mode="w") as target:
        for item in source:
            payload = source.extractfile(item).read() if item.isfile() else None
            path = item.name.removeprefix("deploy/terraform/aws/")
            for before, after in changes.pop(path, ()):
                if payload.count(before) != 1:
                    raise ValueError(f"the reviewed runtime module file {path} has changed")
                payload = payload.replace(before, after)
                item.size = len(payload)
            target.addfile(item, io.BytesIO(payload) if payload is not None else None)
    if changes:
        raise ValueError("the reviewed runtime module lacks expected files")
    return result.getvalue()


REMOVAL_CHECK = """
import contextlib, io, json, sys
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import deployment as runtime
kinds = set(sys.argv[2:]) - runtime.NON_OBJECT_RESOURCES | {"aws_ebs_volume"}
receipt = {"schema_version": 2, "backend": {}, "lineage": "package", "serial": 1, "name": "package", "region": "us-east-2",
           "account_id": "123456789012", "instance_id": None, "records": [], "ids": {kind: ["package"] for kind in kinds}}
class Nothing(dict):
    def __missing__(self, key):
        return []
def aws(region, service, operation, *args):
    return {"Account": receipt["account_id"]} if service == "sts" else Nothing()
with patch.multiple(runtime, aws=aws, current_backend=dict, certificate_exists=lambda *args: False,
                    deployed_state=lambda: {"lineage": "package", "serial": 2, "resources": []}), \\
        contextlib.redirect_stdout(io.StringIO()) as output:
    try:
        runtime.verify_empty(SimpleNamespace(), receipt)
    except ValueError as error:
        sys.exit(str(error))
if json.loads(output.getvalue())["empty"] is not True:
    sys.exit("The removal check did not accept an empty account.")
"""


def module_kinds(module):
    """Every kind of resource that the files of this open archive declare."""
    names = module.getnames()
    if any(name.endswith(".tf.json") for name in names):
        raise ValueError("the runtime module has a .tf.json file, which this check cannot read")
    return {kind for name in names if name.endswith(".tf")
            for kind in re.findall(r'^[ \t]*resource\s+"?(\w+)', module.extractfile(name).read().decode(), re.M)}


def require_role_actions(module_tar, operations, pins):
    """Refuse a package whose roles can't create and later delete everything in the module."""
    with tarfile.open(fileobj=io.BytesIO(module_tar)) as module:
        kinds = module_kinds(module)
        listed = json.load(module.extractfile("deploy/terraform/aws/tests/required-actions.json"))["resource_actions"]
    listed = listed | {"aws_vpc_endpoint": ["ec2:CreateVpcEndpoint", "ec2:DescribeVpcEndpoints", "ec2:DeleteVpcEndpoints"]}
    # A guided setup never creates a zone with this module.
    kinds -= {"terraform_data", "aws_route53_zone"}
    if pins.get("extra_server") is not True:
        kinds -= {"aws_network_interface", "aws_lb_listener_certificate"}
    if pins["deployment"]["purchase"] != "spot" and pins.get("early_stack") is not True:
        kinds -= {"aws_cloudwatch_log_group", "aws_cloudwatch_log_stream"}
    if pins.get("test_private_endpoint"):
        kinds = {kind for kind in kinds if not kind.startswith(("aws_lb", "aws_acm_", "aws_route53_"))}
    missing = []
    for kind in sorted(kinds):
        if kind not in listed:
            raise ValueError(f"the runtime does not list the AWS actions for {kind}")
        for action in listed[kind]:
            verb = action.partition(":")[2]
            deletes = verb.startswith(("Cancel", "Delete", "Deregister", "Detach", "Disassociate", "Release", "Remove",
                                       "Revoke", "Terminate"))
            reads = verb.startswith(("Describe", "Get", "List"))
            missing += [f"{role} {action}" for role, needed in (("apply", not deletes), ("teardown", deletes or reads))
                        if needed and action not in operations[role]]
    if missing:
        raise ValueError("a role of this package lacks AWS actions: " + ", ".join(sorted(set(missing))))


def require_removal_checks(module_tar):
    """Refuse a package that can create a kind of resource that the runtime or the manager cannot check after a removal."""
    with tempfile.TemporaryDirectory() as scratch:
        with tarfile.open(fileobj=io.BytesIO(module_tar)) as module:
            kinds = sorted(module_kinds(module))
            module.extractall(scratch, filter="data")
        # The manager reads every saved state with its own list of kinds.
        try:
            for kind in kinds:
                list(state_identities({"version": 4, "resources": [{"mode": "managed", "type": kind, "instances": []}]}))
        except ValueError as error:
            raise ValueError(f"a removal of this package could not finish: {error}") from error
        checked = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", REMOVAL_CHECK,
                                  str(Path(scratch) / "deploy/terraform/aws"), *kinds], capture_output=True, text=True, timeout=60)
    if checked.returncode:
        raise ValueError("a removal of this package could not finish: " + (checked.stderr.strip().splitlines() or ["no reason"])[-1][:300])


def load_policy(module_tar):
    with tarfile.open(fileobj=io.BytesIO(module_tar)) as module:
        source = module.extractfile("deploy/terraform/aws/provisioning_policy.py").read()
    spec = importlib.util.spec_from_loader("runtime_policy", loader=None)
    runtime = importlib.util.module_from_spec(spec)
    exec(compile(source, spec.name, "exec"), runtime.__dict__)
    return runtime.policies


def vendor_python(target):
    subprocess.run([
        sys.executable, "-m", "pip", "--isolated", "download", "--disable-pip-version-check",
        "--index-url", "https://pypi.org/simple", "--only-binary=:all:", "--no-deps",
        "--require-hashes", "--platform", "manylinux2014_x86_64",
        "--python-version", "3.12", "--dest", str(target),
        "-r", str(HERE / "provisioner-python.txt"),
    ], check=True)
    files = {}
    for wheel in sorted(target.glob("*.whl")):
        with ZipFile(wheel) as package:
            for member in package.infolist():
                if member.is_dir():
                    continue
                if (not re.fullmatch(r"[A-Za-z0-9_.+/-]+", member.filename)
                        or any(part in ("", ".", "..") or part.endswith(".data") for part in member.filename.split("/"))
                        or f"python/{member.filename}" in files):
                    raise ValueError(f"Unexpected wheel member in {wheel.name}: {member.filename}")
                files[f"python/{member.filename}"] = package.read(member)
    return files


def bundle(output, module_tar, pins, pilot, plugin, gateway_ca=None, runtime_certificate=None, cleanup_binary=None):
    files = {name: (HERE / name).read_bytes() for name in FILES}
    files["pilot-fleet-gate.service"] = files["pilot-fleet-gate.service"].replace(
        b"/usr/bin/python3 ", b"/usr/bin/python3.12 ").replace(
            b"[Unit]\n", b"[Unit]\nRequires=pilot-controller-imds.service\nAfter=pilot-controller-imds.service\n", 1)
    # Receipts attest to the bundle bytes, so they cannot themselves be part of the bundle.
    release = {key: value for key, value in pins.items()
               if key not in {"enabled_setup_regions", "regional_setup_acceptance"}}
    files.update({"runtime-module.tar": module_tar, "release.json": json.dumps(release, sort_keys=True).encode(),
                  ARCHIVE: pilot, "session-manager-plugin.rpm": plugin.read_bytes()})
    if cleanup_binary is not None:
        files["paperplanes-backup-cleanup"] = cleanup_binary
    if gateway_ca is not None:
        files["gateway-ca.pem"] = gateway_ca
    if runtime_certificate is not None:
        files["runtime-certificate.pem"] = runtime_certificate
    if pins.get("early_stack") is True:
        files["early-stack-prices.json"] = (HERE / "early-stack-prices.json").read_bytes()
    with tempfile.TemporaryDirectory() as scratch:
        files.update(vendor_python(Path(scratch)))
    with output.open("wb") as destination, gzip.GzipFile(fileobj=destination, filename="", mode="wb", mtime=0) as archive:
        with tarfile.open(fileobj=archive, mode="w") as package:
            for name, data in sorted(files.items()):
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mode = 0o600
                package.addfile(item, io.BytesIO(data))
    return output.read_bytes()


def installation_name():
    parts = {"Fn::Split": ["-", ref("SetupAttemptId")]}
    return {"Fn::Join": ["", ["ppr-", *({"Fn::Select": [index, parts]} for index in range(3))]]}


def role_policies(runtime_policies, pins):
    private = pins.get("test_private_endpoint")
    early = pins.get("early_stack") is True
    deployment = pins["deployment"] | {
        "name": NAME, "owner": OWNER, "account_id": ACCOUNT, "region": REGION, "ami_id": AMI,
        "runtime_permissions_boundary_arn": f"arn:aws:iam::{ACCOUNT}:policy/{NAME}-runtime-boundary",
        "endpoint": ({"mode": "private", "hostname": HOST, "certificate_mode": "customer-tls"} if private else
                     {"mode": "public", "hostname": HOST, "certificate_mode": "acm-dns", "public_zone_id": ZONE}),
        "state": {"bucket": BUCKET, "key": f"installations/{NAME}/terraform.tfstate", "region": REGION, "use_lockfile": True},
        # The apply role also prepares the slot: a second address, certificate and network interface.
        **({"extra_server": {"types": {}}} if pins.get("extra_server") is True else {}),
    }

    def substitute(value):
        if isinstance(value, list):
            return [substitute(item) for item in value]
        if isinstance(value, dict):
            return {key: substitute(item) for key, item in value.items()}
        if not isinstance(value, str):
            return value
        if value == INSTANCE_TYPE:
            return {"Fn::FindInMap": ["RegionalInstanceTypes", ref("AWS::Region"), "Types"]} if early else ref("RuntimeInstanceType")
        if value == STACK:
            return ref("AWS::StackId")
        replacements = {
            NAME: "${Installation}", ACCOUNT: "${AWS::AccountId}", REGION: "${AWS::Region}",
            BUCKET: "${StateBucket}", ZONE: "${RuntimePublicZoneId}", HOST: "${RuntimeHostname}",
            OWNER: "${ConsoleAccountId}", AMI: "${RuntimeAmi}",
            "ppr-host-document-fixture": "${AWS::StackName}-runtime-host",
        }
        rendered = value
        for sample, variable in replacements.items():
            if early and sample in (HOST, ZONE):
                tag = DNS_TAGS[0 if sample == HOST else 1]
                rendered = rendered.replace(sample, "${aws:PrincipalTag/" + tag + "}")
                continue
            rendered = rendered.replace(sample, variable)
        if rendered == value:
            return value
        if not re.search(r"\$\{[A-Z]", rendered):
            return rendered
        rendered = rendered.replace("${aws:userid}", "${!aws:userid}")
        if early:
            rendered = rendered.replace("${aws:PrincipalTag/", "${!aws:PrincipalTag/")
        if not any("${" + name + "}" in rendered for name in ("Installation", "RuntimeAmi", "RuntimePublicZoneId")):
            return sub(rendered)
        names = {
            "Installation": installation_name(),
            "RuntimeAmi": {"Fn::FindInMap": ["RuntimeImages", ref("AWS::Region"), "ImageId"]},
            "RuntimePublicZoneId": {"Fn::If": ["ManagedDns", ref("ManagedRuntimeZone"), ref("PublicZoneId")]},
        }
        return {"Fn::Sub": [rendered, {name: ref_value for name, ref_value in names.items() if "${" + name + "}" in rendered}]}

    def actions(statement):
        value = statement["Action"]
        return [value] if isinstance(value, str) else value

    def subset(statements, predicate):
        expansions = {"ec2:Describe*": ["ec2:" + op for op in EC2_READS],
                      "elasticloadbalancing:Describe*": ["elasticloadbalancing:" + op for op in ELB_READS]}
        return [dict(statement, Action=[op for action in selected for op in expansions.get(action, [action])])
                for statement in statements if (selected := [action for action in actions(statement) if predicate(action)])]

    def compact(statements, max_chars=5300):
        # Account/region substitution expands some identifiers. Leave headroom
        # below AWS's 6,144-character managed policy limit.
        part = []
        for statement in statements:
            if part and len(json.dumps(policy(part + [statement]), separators=(",", ":"))) > max_chars:
                yield substitute(policy(part))
                part = []
            part.append(statement)
        if part:
            yield substitute(policy(part))

    def reads(action):
        return re.fullmatch(r"[^:]+:(Get.*|List.*|Describe.*)", action) is not None

    rendered = runtime_policies(deployment)
    if early and deployment["purchase"] != "spot":
        spot = runtime_policies(deployment | {"purchase": "spot"})
        for section in ("provisioner", "public_endpoint"):
            rendered[section]["Statement"] += [statement for statement in spot[section]["Statement"]
                                               if statement not in rendered[section]["Statement"]]
    runner = rendered["provisioner"]["Statement"] + [
        allow("iam:ListRoleTags", f"arn:aws:iam::{ACCOUNT}:role/{NAME}-runtime"),
        allow("iam:ListInstanceProfileTags", f"arn:aws:iam::{ACCOUNT}:instance-profile/{NAME}-runtime"),
    ]
    if private:
        runner = subset(runner, lambda action: not action.startswith("route53:"))
    endpoint = rendered["public_endpoint"]["Statement"]
    backend = rendered["backend"]["Statement"]
    state_arn = f"arn:aws:s3:::{BUCKET}/{deployment['state']['key']}"
    plan_backend = subset(backend, reads) + subset(
        [statement for statement in backend if statement["Resource"] == state_arn + ".tflock"],
        lambda action: action in {"s3:PutObject", "s3:DeleteObject"},
    )
    bootstrap = [allow("s3:PutObject", state_arn, {"StringEquals": {"s3:if-none-match": "*"}})]
    regional_reads = {"StringEquals": {"aws:RequestedRegion": REGION}}
    host_access = [allow(["ec2:DescribeAvailabilityZones", "ec2:DescribeInstances", "ec2:DescribeInstanceTypeOfferings",
                          "ec2:DescribeInstanceTypes", "ec2:DescribeSpotPriceHistory", "ec2:DescribeVpcs",
                          "ec2:DescribeInternetGateways", "ec2:DescribeAddresses", "ec2:DescribeNatGateways",
                          "ec2:DescribeSubnets"], "*", regional_reads),
                   allow(["servicequotas:GetServiceQuota", "servicequotas:GetAWSDefaultServiceQuota"], "*", regional_reads),
                   allow(["s3:GetBucketVersioning", "s3:GetEncryptionConfiguration", "s3:GetBucketPublicAccessBlock",
                          "s3:GetBucketPolicy"], f"arn:aws:s3:::{BUCKET}"),
                   allow("s3:GetObject", f"arn:aws:s3:::{BUCKET}/{deployment['state']['key']}"),
                   allow("s3:ListBucket", f"arn:aws:s3:::{BUCKET}",
                         {"StringEquals": {"s3:prefix": deployment["state"]["key"] + ".tflock"}}),
                   allow("ssm:SendCommand", f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/*",
                         {"StringEquals": {"ssm:resourceTag/PaperplanesDeployment": NAME}}),
                   allow("ssm:SendCommand", f"arn:aws:ssm:{REGION}:{ACCOUNT}:document/ppr-host-document-fixture"),
                   allow("ssm:GetCommandInvocation", "*", {"StringEquals": {"aws:RequestedRegion": REGION}})]
    session_actions = ["ssm:TerminateSession", "ssmmessages:OpenDataChannel"]
    host_access += subset(runner, lambda action: action.startswith(("ssm:", "ssmmessages:")) and action not in session_actions)
    host_access.append(allow(session_actions, f"arn:aws:ssm:{REGION}:{ACCOUNT}:session/*", {
        "StringEquals": {"ssm:resourceTag/aws:ssmmessages:session-id": "${aws:userid}"},
    }))
    if private:
        host_access.append(allow("ssm:GetParameter", f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter{private['key_parameter']}"))
    else:
        host_access.append(allow("route53:GetHostedZone", f"arn:aws:route53:::hostedzone/{ZONE}"))
    plan = plan_backend + subset(runner + endpoint, reads)
    destroy_actions = {
        "ec2:TerminateInstances", "ec2:CancelSpotInstanceRequests", "ec2:ReleaseAddress",
        "ec2:DetachInternetGateway", "ec2:DisassociateRouteTable", "ec2:DeleteRoute", "ec2:DeleteSubnet",
        "ec2:DeleteVpc", "ec2:DeleteRouteTable", "ec2:DeleteInternetGateway", "ec2:DeleteNatGateway",
        "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress", "ec2:DeleteSecurityGroup",
        "ec2:DeleteKeyPair", "ec2:DeleteLaunchTemplate", "iam:DeleteRole", "iam:DeleteRolePolicy",
        "iam:RemoveRoleFromInstanceProfile", "iam:DeleteInstanceProfile", "route53:ChangeResourceRecordSets",
        "logs:DeleteLogGroup", "logs:DeleteLogStream", "elasticloadbalancing:DeregisterTargets",
        "elasticloadbalancing:DeleteLoadBalancer", "elasticloadbalancing:DeleteTargetGroup",
        "elasticloadbalancing:DeleteListener", "elasticloadbalancing:DeleteRule",
        "elasticloadbalancing:RemoveListenerCertificates", "ec2:DeleteNetworkInterface",
    }
    def restrict_record_actions(statement, actions):
        conditions = {operator: dict(values) for operator, values in statement["Condition"].items()}
        expected = conditions.setdefault("ForAllValues:StringEquals", {})
        key = "route53:ChangeResourceRecordSetsActions"
        expected[key] = actions
        conditions.setdefault("Null", {})[key] = "false"
        statement["Condition"] = conditions

    teardown_mutations = subset(runner + endpoint, lambda action: action in destroy_actions)
    for statement in teardown_mutations:
        if any(action.startswith("iam:") and action in destroy_actions for action in statement["Action"]):
            statement["Condition"] = {"StringEquals": {"aws:ResourceTag/PaperplanesDeployment": NAME}}
        if statement["Action"] == ["route53:ChangeResourceRecordSets"]:
            restrict_record_actions(statement, ["DELETE"])
    teardown = backend + subset(runner + endpoint, reads) + teardown_mutations
    state_prefix = deployment["state"]["key"].rsplit("/", 1)[0] + "/"
    teardown += [
        allow(["cloudformation:DescribeStacks", "cloudformation:ListStackResources"], STACK),
        allow("s3:ListBucketVersions", f"arn:aws:s3:::{BUCKET}", {"StringEquals": {"s3:prefix": state_prefix}}),
        allow("s3:GetObjectVersion", [state_arn, *(f"arn:aws:s3:::{BUCKET}/{state_prefix}controller-{ledger}.json"
                                                 for ledger in (*CONTROL_DEFAULTS, *(("zone",) if early else ())))]),
        allow("acm:ListCertificates", "*", regional_reads),
        allow("acm:DescribeCertificate", f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/*", regional_reads),
    ]
    apply = backend + subset(runner + endpoint, lambda action: not action.startswith(("ssm:", "ssmmessages:"))
                             and action != "ec2:ModifyInstanceAttribute"
                             and (action not in destroy_actions or action in {
                                 "ec2:RevokeSecurityGroupEgress", "route53:ChangeResourceRecordSets",
                             }))
    for statement in apply:
        if statement["Action"] == ["route53:ChangeResourceRecordSets"]:
            restrict_record_actions(statement, ["CREATE", "UPSERT"])
    linked_roles = []
    if not private:
        teardown.append(allow("acm:DeleteCertificate", f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/*",
                              {"StringEquals": {"aws:ResourceTag/PaperplanesDeployment": NAME,
                                                "aws:ResourceTag/Name": NAME, "aws:ResourceTag/ppr.owner": OWNER}}))
        linked_roles.append(("elasticloadbalancing.amazonaws.com", "AWSServiceRoleForElasticLoadBalancing"))
    if deployment["purchase"] == "spot" or early:
        linked_roles.append(("spot.amazonaws.com", "AWSServiceRoleForEC2Spot"))
    for service, role_name in linked_roles:
        apply.append(allow("iam:CreateServiceLinkedRole", f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/{service}/{role_name}",
                           {"StringEquals": {"iam:AWSServiceName": service}}))
    # The EC2 permission is pinned to the only instance type this release accepts.
    for statement in apply:
        if statement["Action"] != ["ec2:RunInstances"]:
            continue
        if f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/*" in statement["Resource"]:
            # Separate instance-type condition from the volume resource.
            instance_arn, volume_arn = statement["Resource"]
            statement["Resource"] = [volume_arn]
            tags = statement["Condition"]["StringEquals"]
            apply.append(allow("ec2:RunInstances", instance_arn, {"StringEquals": {
                **tags, "aws:RequestTag/ppr.owner": OWNER, "aws:RequestTag/Name": NAME,
                "aws:RequestedRegion": REGION, "ec2:InstanceType": INSTANCE_TYPE}}))
    extra = {"Extra": list(compact(extra_server_access(regional_reads, sorted(
        kind for kind, mode in offered_instance_types(pins).items() if mode == "nested"))))} if pins.get("extra_server") is True else {}
    return {**extra, "Plan": list(compact(plan)), "Bootstrap": list(compact(bootstrap)), "Apply": list(compact(apply)),
            "Teardown": list(compact(teardown)), "Host": list(compact(host_access)),
            "Boundary": substitute(rendered["runtime_boundary"])}


def extra_server_access(regional_reads, types):
    """Start and end one more server through the slot that Terraform prepared, and nothing else.

    A server always needs one of the slot's launch templates and its one network interface. AWS lets one server at a
    time use that interface.
    """
    def arn(kind):
        return f"arn:aws:ec2:{REGION}:{ACCOUNT}:{kind}/*"

    slot = {"PaperplanesDeployment": NAME, "PaperplanesElasticSlot": NAME}
    existing = {f"aws:ResourceTag/{key}": value for key, value in slot.items()}
    created = {f"aws:RequestTag/{key}": value for key, value in slot.items()}
    region = {"aws:RequestedRegion": REGION}
    return [
        allow(["ec2:DescribeInstances", "ec2:DescribeVolumes"], "*", regional_reads),
        allow("pricing:GetProducts", "*"),
        allow("ec2:RunInstances", [arn("launch-template"), arn("network-interface")], {"StringEquals": existing | region}),
        allow("ec2:RunInstances", arn("instance"), {
            "StringEquals": created | region | {"ec2:InstanceMarketType": "on-demand", "ec2:InstanceType": types},
            "Null": {"aws:RequestTag/PaperplanesElasticAttempt": "false", "aws:RequestTag/PaperplanesStopAt": "false"}}),
        allow("ec2:RunInstances", arn("volume"), {"StringEquals": created | region, "Bool": {"ec2:Encrypted": "true"}}),
        # The image and the key can only come from the template.
        allow("ec2:RunInstances", [f"arn:aws:ec2:{REGION}::image/*", arn("key-pair")],
              {"StringEquals": region, "Bool": {"ec2:IsLaunchTemplateResource": "true"}}),
        # The template names only the interface, so AWS does not count the interface's own subnet and security group as
        # part of it. They must be this setup's. Their IDs are not known yet when the stack creates this role.
        allow("ec2:RunInstances", [arn("subnet"), arn("security-group")],
              {"StringEquals": region | {"aws:ResourceTag/PaperplanesDeployment": NAME}}),
        allow("ec2:CreateTags", [arn("instance"), arn("volume")],
              {"StringEquals": created | region | {"ec2:CreateAction": "RunInstances"}}),
        allow("ec2:TerminateInstances", arn("instance"), {"StringEquals": existing | region}),
        allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/{NAME}-runtime",
              {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}),
    ]


def backup_endpoint_policies(installation):
    region = {"aws:RequestedRegion": ref("AWS::Region")}
    tag = {"aws:ResourceTag/PaperplanesDeployment": installation}
    request_tag = {"aws:RequestTag/PaperplanesDeployment": installation}
    service = {"ec2:VpceServiceName": sub("com.amazonaws.${AWS::Region}.s3")}
    ec2 = "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:"
    endpoint = sub(ec2 + "vpc-endpoint/*")
    read = allow(["ec2:DescribeVpcEndpoints", "ec2:DescribeVpcEndpointServices", "ec2:DescribePrefixLists"], "*",
                 {"StringEquals": region})
    return {
        "Plan": [read],
        "Apply": [read,
                  allow("ec2:CreateVpcEndpoint", [sub(ec2 + "vpc/*"), sub(ec2 + "route-table/*")],
                        {"StringEquals": region | tag}),
                  allow("ec2:CreateVpcEndpoint", endpoint, {"StringEquals": region | request_tag | service}),
                  allow("ec2:CreateTags", endpoint, {"StringEquals": region | request_tag | {"ec2:CreateAction": "CreateVpcEndpoint"}}),
                  allow("ec2:ModifyVpcEndpoint", [endpoint, sub(ec2 + "route-table/*")], {"StringEquals": region | tag}),
                  allow("ec2:CreateTags", endpoint, {"StringEquals": region | tag,
                        "StringEqualsIfExists": request_tag | {"aws:RequestTag/ppr.owner": ref("ConsoleAccountId")}}),
                  allow("ec2:DeleteTags", endpoint, {"StringEquals": region | tag,
                        "ForAllValues:StringEquals": {"aws:TagKeys": ["Name", "PaperplanesTestExpiresAt"]},
                        "Null": {"aws:TagKeys": "false"}})],
        "Teardown": [read, allow("ec2:DeleteVpcEndpoints", endpoint, {"StringEquals": region | tag | service})],
    }


def transport_operations(policies, backups=False):
    def actions(statement):
        values = statement["Action"]
        return values if isinstance(values, list) else [values]

    extra = backup_endpoint_policies(installation_name()) if backups else {}
    return {
        role.lower(): sorted({action for document in policies[role] for statement in document["Statement"]
                              for action in actions(statement)}
                             | {action for statement in extra.get(role, []) for action in actions(statement)})
        for role in ("Plan", "Bootstrap", "Apply", "Teardown", "Host")
    }


def attach_backups(result, config, substitutions, cleanup_enabled=False, cleanup_runtime_tag=None, sleep_storage=None):
    """One bucket for backups and sleeping sandboxes. `sleep_storage` is the default of its setting, None if it is not offered."""
    parameters, conditions, resources, outputs = (result[name] for name in ("Parameters", "Conditions", "Resources", "Outputs"))
    enabled = "BackupsEnabled"

    def when_enabled(value, otherwise=ref("AWS::NoValue")):
        return {"Fn::If": [enabled, value, otherwise]} if enabled else value

    def part(value):
        return dict(value, Condition=enabled) if enabled else value

    if sleep_storage is not None:
        if not cleanup_enabled or sleep_storage not in ("on", "off"):
            raise ValueError("sleeping sandboxes in S3 need the daily cleanup and a default of on or off")
        # CloudFormation can't know whether the setting was ever on. So the bucket and the rights on it don't depend on it:
        # after "off", sandboxes in S3 still wake and are cleaned up.
        enabled = None
        parameters["SandboxSleepStorage"] = {
            "Type": "String", "Default": sleep_storage, "AllowedValues": list(SLEEP_STORAGE),
            "Description": "Keep sleeping sandboxes in S3, with their memory. Choose this when you create the stack. A later "
                           "change doesn't reach a running server and stops the daily cleanup of the bucket. The stack "
                           "has the bucket and its cleanup role also with off. AWS keeps the bucket when you delete the stack."}
        outputs["SandboxSleepStorage"] = {"Value": ref("SandboxSleepStorage")}
        config["sandbox_sleep_storage"] = "${SandboxSleepStorage}"
    parameters.update(
        SandboxBackups={"Type": "String", "Default": "off", "AllowedValues": ["on", "off"]},
        ExistingSandboxBackupBucket={"Type": "String", "Default": CREATE_BUCKET, "AllowedPattern": BUCKET_NAME},
    )
    if sleep_storage is not None:
        parameters["ExistingSandboxBackupBucket"]["Description"] = (
            "Don't change this once the stack has a server. Sandboxes and backups in the old bucket can't be reached until "
            "you enter its name here.")
    new_bucket = {"Fn::Equals": [ref("ExistingSandboxBackupBucket"), CREATE_BUCKET]}
    if enabled:
        conditions[enabled] = {"Fn::Equals": [ref("SandboxBackups"), "on"]}
        new_bucket = {"Fn::And": [{"Condition": enabled}, new_bucket]}
    conditions["CreateSandboxBackupBucket"] = new_bucket
    bucket = {"Fn::If": ["CreateSandboxBackupBucket", ref("SandboxBackupBucket"), ref("ExistingSandboxBackupBucket")]}
    security = resources["StateBucket"]["Properties"]
    resources["SandboxBackupBucket"] = resource("S3::Bucket", **{
        key: security[key] for key in ("BucketEncryption", "PublicAccessBlockConfiguration", "OwnershipControls")
    })
    resources["SandboxBackupBucketPolicy"] = resource(
        "S3::BucketPolicy", Bucket=ref("SandboxBackupBucket"), PolicyDocument=policy([
            allow("s3:*", [getatt("SandboxBackupBucket", "Arn"), sub("${SandboxBackupBucket.Arn}/*")],
                  {"Bool": {"aws:SecureTransport": "false"}}) | {"Effect": "Deny", "Principal": "*"},
        ]))
    for name in ("SandboxBackupBucket", "SandboxBackupBucketPolicy"):
        resources[name].update(Condition="CreateSandboxBackupBucket", DeletionPolicy="RetainExceptOnCreate", UpdateReplacePolicy="Retain")
    namespace = f"{PREFIX}/hosted/${{ConsoleAccountId}}/v1/*"
    bucket_arn = {"Fn::Sub": ["arn:${AWS::Partition}:s3:::${BackupBucket}", {"BackupBucket": bucket}]}
    object_arn = {"Fn::Sub": ["arn:${AWS::Partition}:s3:::${BackupBucket}/" + namespace, {"BackupBucket": bucket}]}
    status_policy = resources["StatusRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    status_policy.append(when_enabled(allow("s3:GetBucketLocation", bucket_arn)))
    boundary = resources["RuntimeBoundary"]["Properties"]["PolicyDocument"]["Statement"]
    account = {"StringEquals": {"s3:ResourceAccount": ref("AWS::AccountId")}}
    for statement in (allow("s3:ListBucket", bucket_arn, account | {"StringLike": {"s3:prefix": sub(namespace)}}),
                      allow(["s3:GetObject", "s3:PutObject"], object_arn, account)):
        boundary.append(when_enabled(statement))
    for phase, statements in backup_endpoint_policies(installation_name()).items():
        logical = phase + "BackupEndpointPolicy"
        resources[logical] = part(resource("IAM::ManagedPolicy", PolicyDocument=policy(statements)))
        resources[phase + "Role"]["Properties"]["ManagedPolicyArns"].append(
            when_enabled(ref(logical)))
    if cleanup_enabled:
        scope = object_arn["Fn::Sub"][0][:-1]
        journal_key = "maintenance/cleanup-chunks-v1.json"
        control_keys = ["coordination.json", "maintenance/cleanup-started", "maintenance/cleanup-policy.json", journal_key]

        def cleanup_objects(*keys):
            return [{"Fn::Sub": [scope + key, {"BackupBucket": bucket}]} for key in keys]

        self_test_keys = [f"self-test/?*/{name}" for name in ("manifest.json", "chunk", "lease")]
        # A bucket that ever had sleeping sandboxes needs these rights for good. Without them all cleanup stops.
        sleep_keys = ["sleep/*"] if sleep_storage is not None else []
        delete_keys = ("manifests/*", "chunks/*", *sleep_keys, *self_test_keys, journal_key)
        read_keys = dict.fromkeys((*delete_keys, *control_keys))
        resources["BackupCleanupRole"] = part(resource(
            "IAM::Role", AssumeRolePolicyDocument=policy([allow_trust(getatt("ControllerRole", "Arn"))]),
            Policies=[{"PolicyName": "BackupCleanup", "PolicyDocument": policy([
                allow("s3:ListBucket", bucket_arn, account | {"StringLike": {"s3:prefix": sub(namespace)}}),
                allow("s3:GetBucketVersioning", bucket_arn, account),
                allow("s3:GetObject", cleanup_objects(*read_keys), account),
                allow("s3:DeleteObject", cleanup_objects(*delete_keys), account),
                allow("s3:PutObject", cleanup_objects(*control_keys), account),
                # An ARN wildcard also matches slashes. Keep self-tests one level below the host directory.
                allow(["s3:GetObject", "s3:DeleteObject"], cleanup_objects("self-test/*/*/*"), account) | {"Effect": "Deny"},
                allow("s3:GetObjectVersion", cleanup_objects("chunks/*"), account) | {"Effect": "Deny"},
            ])}]))
        resources["ControllerAssume"]["Properties"]["PolicyDocument"]["Statement"].append(
            when_enabled(allow("sts:AssumeRole", getatt("BackupCleanupRole", "Arn"))))
        config["backup_cleanup_role"] = "${BackupCleanupRoleArn}"
        substitutions["BackupCleanupRoleArn"] = when_enabled(getatt("BackupCleanupRole", "Arn"), "")
        outputs["SandboxBackupCleanupRuntime"] = part({"Value": CLEANUP_RUNTIME_COMMIT})
        if cleanup_runtime_tag is not None:
            outputs["SandboxBackupCleanupRuntimeTag"] = part({"Value": cleanup_runtime_tag})
    outputs["SandboxBackups"] = {"Value": ref("SandboxBackups")}
    outputs["SandboxBackupBucket"] = part({"Value": bucket})
    outputs["SandboxBackupRetentionDays"] = part({"Value": str(RETENTION_DAYS)})
    config["sandbox_backups"] = "${SandboxBackups}"
    config["sandbox_backup_bucket"] = "${GuidedBackupBucket}"
    substitutions["GuidedBackupBucket"] = when_enabled(bucket, "")


def offered_instance_types(pins):
    deployment = pins["deployment"]
    baseline = deployment["instance_type"]
    defaults = {baseline: deployment.get("virtualization", "nested")}
    if baseline in ESTABLISHED_TYPES and deployment["purchase"] == "on-demand":
        defaults.update({"c8i.2xlarge": "nested", "c8i.4xlarge": "nested"})
    return pins.get("instance_types", defaults)


def unaccepted_slowdown(record, decisions, runtime):
    """List the slower timings that no decision accepts for exactly this runtime release."""
    accepted = {
        line for decision in decisions
        if all(isinstance(decision.get(field), str) and decision[field].strip() for field in ("accepted_at", "accepted_by", "reason"))
        and all(decision.get("runtime_" + field) == runtime[field] for field in ("commit", "checksums_sha256"))
        for line in decision.get("slower", {}).get(record["instance_type"], [])
    }
    return [line for line in record.get("slower") or [] if line not in accepted]


def qualified_capacity(pins):
    """Bind every offered size to completed AWS qualification for these pins."""
    from capacity_acceptance import comparison_complete, disk_limits

    selected = offered_instance_types(pins)
    candidates = json.loads((HERE / "runtime-capacity-candidates.json").read_bytes())
    results = pins.pop("runtime_capacity_acceptance", [])
    if not isinstance(results, list) or any(not isinstance(result, dict) for result in results):
        raise ValueError("runtime_capacity_acceptance must contain completed test reports")
    decisions = pins.pop("runtime_capacity_accepted_slowdown", [])
    if not isinstance(decisions, list) or any(not isinstance(decision, dict) for decision in decisions):
        raise ValueError("runtime_capacity_accepted_slowdown must be a list of decisions")
    regions = {}
    for kind in sorted(selected):
        candidate = candidates.get(kind)
        if not candidate or candidate["virtualization"] != selected[kind] or "hardware_capacity" not in pins:
            raise ValueError(f"{kind} requires a guided hardware capacity profile")
        capacity = {field: candidate[field] for field in CAPACITY_FIELDS.values()}
        if kind in pins["hardware_capacity"] and pins["hardware_capacity"][kind] != capacity:
            raise ValueError(f"{kind} differs from the capacity pinned by the runtime module")
        limited = pins["deployment"].get("sandbox_disk_limits") is True
        limits = {"release_files_verified": True, "sandbox_disk_limits": True,
                  "node_disk_settings": disk_limits(capacity)} if limited else {}
        if pins["deployment"].get("sleep_enabled") is True:
            limits["sleep_enabled"] = True
        hardware_amis = ({"us-east-2": pins["hardware_test_ami"]}
                         if pins.get("early_stack") else pins["runtime_amis"])
        passed = [
            (region, record) for region, ami in hardware_amis.items() for record in results
            if (record.get("purchase") in ("spot", "on-demand")
                   and (not limited or comparison_complete(record) and isinstance(record.get("slower"), list))
                   and all(record.get(field) == value for field, value in {
                **capacity, **limits, "instance_type": kind, "virtualization": selected[kind], "region": region, "ami_id": ami,
                "sandbox_creation": "sequential_and_burst", "over_limit_refused": True,
                "sandboxes_verified": capacity["max_sandboxes"],
                "sequential_sandboxes_verified": capacity["max_sandboxes"],
                "burst_sandboxes_verified": capacity["max_sandboxes"],
                "filesystem": "xfs", "filesystem_reflink": True, "terraform_module_commit": pins["module_commit"],
                "runtime_commit": pins["deployment"]["runtime"]["commit"],
                "runtime_checksums_sha256": pins["deployment"]["runtime"]["checksums_sha256"], "cleanup_verified": True,
            }.items()))
        ]
        if not passed:
            raise ValueError(f"{kind} requires a passing AWS capacity test for the pinned region, AMI, runtime and Terraform module")
        open_lines = [(region, unaccepted_slowdown(record, decisions, pins["deployment"]["runtime"])) for region, record in passed]
        approved = list(dict.fromkeys(region for region, lines in open_lines if not lines))
        if not approved:
            raise ValueError(f"{kind} is slower than the margins, and runtime_capacity_accepted_slowdown does not accept "
                             "that for this runtime release: " + "; ".join(open_lines[0][1]))
        pins["hardware_capacity"][kind] = capacity
        regions[kind] = approved
    return regions


def regional_capacity(pins):
    from decimal import Decimal
    from early_stack import REGIONS

    metadata = pins["early_stack_regions"]
    rates = json.loads((HERE / "early-stack-prices.json").read_bytes())["regions"]
    if not metadata or not set(metadata) <= set(REGIONS):
        raise ValueError("early setup requires explicitly reviewed AWS regions")
    zone_prefixes = {"us-east-2": "use2", "us-east-1": "use1", "us-west-2": "usw2", "eu-west-1": "euw1"}
    catalog = {}
    for region, entry in sorted(metadata.items()):
        runtime_ami = pins["runtime_amis"][region]
        controller_ami = entry["controller_ami"]
        if any(not re.fullmatch(r"ami-[a-f0-9]{17}", ami) for ami in (runtime_ami, controller_ami)):
            raise ValueError(f"{region} requires pinned runtime and controller AMIs")
        if not re.fullmatch(zone_prefixes[region] + r"-az[1-9][0-9]?", entry.get("manager_zone_id", "")):
            raise ValueError(f"{region} requires a verified t3.small management zone ID")
        types = entry["instance_types"]
        if not types or not set(types) <= set(offered_instance_types(pins)):
            raise ValueError(f"{region} has no independently qualified instance types")
        if not {*types, "t3.small"} <= rates[region]["instances"].keys():
            raise ValueError(f"{region} requires current prices for each offered size and the manager")
        catalog[region] = {}
        for kind in sorted(types):
            markets = types[kind]
            if markets not in (["on-demand"], ["on-demand", "spot"]):
                raise ValueError(f"{kind} has invalid reviewed purchase options in {region}")
            catalog[region][kind] = pins["hardware_capacity"][kind] | {
                "purchase_options": markets, "virtualization": offered_instance_types(pins)[kind],
            }
            if "spot" in markets:
                # On-Demand is a circuit-breaker ceiling. Spot price and
                # available capacity still have to pass the live AZ checks.
                prices = rates[region]["instances"][kind]
                regional = Decimal(prices["on_demand"])
                if Decimal(prices.get("spot", "0")) != regional:
                    raise ValueError(f"{kind} in {region} requires its On-Demand rate as the Spot ceiling")
                pins.setdefault("regional_spot_ceiling", {}).setdefault(region, {})[kind] = float(regional)
    pins["regional_capacity"] = catalog


def enabled_setup_regions(pins):
    enabled = pins.get("enabled_setup_regions")
    if (not isinstance(enabled, list) or not enabled or
            any(not isinstance(region, str) or region not in pins["regional_capacity"] for region in enabled) or
            len(enabled) != len(set(enabled))):
        raise ValueError("enabled_setup_regions must list distinct qualified AWS regions")
    return sorted(enabled)


# Only these runtime module files are changed by the isolated private endpoint.
PRIVATE_MODULE_DIFFS = frozenset(
    "deploy/terraform/aws/" + name
    for name in ("compute.tf", "deployment.py", "endpoint.tf", "network.tf", "outputs.tf")
)
BUNDLE_HASH = re.compile(r"[a-f0-9]{64}")


def archive_files(payload):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        for member in archive:
            if member.isdir():
                continue
            if (not member.isfile() or member.name in files or "\\" in member.name or
                    any(part in {"", ".", ".."} for part in member.name.split("/"))):
                raise ValueError("controller archive has an unsupported or duplicate member")
            files[member.name] = archive.extractfile(member).read()
    return files


def bundle_receipt(payload, expected_private_transport=None):
    files = archive_files(payload)
    runtime = archive_files(files["runtime-module.tar"])
    release = json.loads(files["release.json"])
    release.pop("test_private_endpoint", None)
    comparable = {
        "controller_bundle_sha256": sha256(payload).hexdigest(),
        "controller_bundle_files": {name: sha256(value).hexdigest() for name, value in sorted(files.items())},
        "runtime_module_files": {name: sha256(value).hexdigest() for name, value in sorted(runtime.items())},
        "comparable_release_sha256": sha256(json.dumps(release, sort_keys=True).encode()).hexdigest(),
    }
    if expected_private_transport is not None:
        expected = {**release, "aws_transport": expected_private_transport}
        comparable["expected_private_release_sha256"] = sha256(
            json.dumps(expected, sort_keys=True).encode()
        ).hexdigest()
    return comparable


def receipt_differences(production, receipt, endpoint):
    checksum = receipt.get("controller_bundle_sha256")
    files = receipt.get("controller_bundle_files")
    runtime = receipt.get("runtime_module_files")
    if not (isinstance(checksum, str) and BUNDLE_HASH.fullmatch(checksum)
            and all(isinstance(values, dict) and values and all(
                isinstance(key, str) and isinstance(value, str) and BUNDLE_HASH.fullmatch(value)
                for key, value in values.items()) for values in (files, runtime))):
        raise ValueError("receipt is missing the controller bundle checksum or individual file digests")
    expected = production["controller_bundle_files"]
    expected_runtime = production["runtime_module_files"]
    allowed_extra = {"gateway-ca.pem"}
    if endpoint == "private":
        allowed_extra.add("runtime-certificate.pem")
    differences = set()
    for name in sorted(expected.keys() | files.keys()):
        if expected.get(name) == files.get(name):
            continue
        if name in allowed_extra and name in files and name not in expected:
            differences.add(name)
        elif (endpoint == "private" and name == "release.json" and name in files and
                production.get("expected_private_release_sha256") and
                receipt.get("comparable_release_sha256") == production["expected_private_release_sha256"]):
            differences.add("release.json (private endpoint and its exact transport actions)")
        elif not (endpoint == "private" and name == "runtime-module.tar" and name in files):
            raise ValueError(f"receipt differs from the production controller bundle at {name}")
    if expected_runtime.keys() != runtime.keys():
        raise ValueError("receipt includes missing or extra runtime module files")
    for name in sorted(expected_runtime):
        if expected_runtime[name] == runtime[name]:
            continue
        if endpoint != "private" or name not in PRIVATE_MODULE_DIFFS:
            raise ValueError(f"receipt differs from the production runtime module at {name}")
        differences.add("runtime-module.tar:" + name)
    if (expected["runtime-module.tar"] != files.get("runtime-module.tar")) != any(
            name.startswith("runtime-module.tar:") for name in differences):
        raise ValueError("receipt module archive checksum and file differences are inconsistent")
    if (checksum == production["controller_bundle_sha256"]) != (not differences):
        raise ValueError("receipt controller checksum and file differences are inconsistent")
    return sorted(differences)


def require_regional_setup_receipts(pins, production):
    receipts = pins.get("regional_setup_acceptance", [])
    enabled = enabled_setup_regions(pins)
    checks = [(region, "private") for region in enabled] + [("us-east-2", "public-managed")]
    validated = []
    for region, endpoint in checks:
        required = {
            "region": region, "runtime_ami": pins["runtime_amis"][region],
            "controller_ami": pins["early_stack_regions"][region]["controller_ami"],
            "runtime_commit": pins["deployment"]["runtime"]["commit"], "module_commit": pins["module_commit"],
            "template_mode": "plan", "test_endpoint": endpoint, "pilot_version": pins["pilot_artifact"]["version"],
            "pilot_sha256": pins["pilot_artifact"]["sha256"], "manager_enrolled": True, "passkey_approved": True,
            "sandbox_verified": True, "cleanup_verified": True,
        }
        if endpoint == "public-managed":
            required.update(managed_dns_verified=True, public_tls_verified=True, parent_ns_cleanup_verified=True)
        errors = []
        for receipt in receipts:
            if not (all(receipt.get(key) == value for key, value in required.items()) and
                    receipt.get("instance_type") in pins["regional_capacity"][region]):
                continue
            try:
                differences = receipt_differences(production, receipt, endpoint)
            except ValueError as error:
                errors.append(str(error))
                continue
            validated.append({"region": region, "test_endpoint": endpoint, "allowed_bundle_differences": differences})
            break
        else:
            reason = f". {errors[0]}" if errors else ""
            raise ValueError(f"{region} requires a passing {endpoint} AWS setup, approval, sandbox and teardown receipt for this controller bundle{reason}")
    return validated


def template(runtime_policies, pins, bundle_url, bundle_sha, bundle_size, origin=ORIGIN, *, qualified_regions=None):
    private = pins.get("test_private_endpoint")
    early = pins.get("early_stack") is True
    url = urlsplit(bundle_url)
    if (url.scheme != "https" or not url.hostname or url.username or url.fragment
            or not re.fullmatch(r"[A-Za-z0-9._~/%?=+&:-]+", bundle_url)
            or not re.fullmatch(r"[0-9a-f]{64}", bundle_sha)
            or not 0 < bundle_size <= 100_000_000):
        raise ValueError("provide the exact HTTPS release bundle URL, SHA-256 and size")
    if not re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]{1,5})?", origin):
        raise ValueError("use an HTTPS gateway origin with no path or user info")
    result = render()
    # A verified enrollment can discover the account when the caller omitted it.
    result["Parameters"]["ExpectedAccountId"].update(Default="", AllowedPattern="([0-9]{12})?")
    result["Rules"]["ExpectedLocation"]["Assertions"][0]["Assert"] = {"Fn::Or": [
        {"Fn::Equals": [ref("ExpectedAccountId"), ""]},
        {"Fn::Equals": [ref("ExpectedAccountId"), ref("AWS::AccountId")]},
    ]}
    result["Description"] = "Paperplanes Pilot controller v2 with a customer-owned fleet provisioner"
    params = {
        "ApprovalPasskey": "[A-Za-z0-9+/=]{32,4096}", "HostedTrust": "[A-Za-z0-9+/=]{32,4096}",
        "HostedTrustSha256": "[0-9a-f]{64}", "RuntimeHostname": "[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?",
        "PublicZoneId": "(Z[A-Z0-9]+)?", "RuntimeZones": "us-east-[12][a-z],us-east-[12][a-z]",
    }
    result["Parameters"].update({name: {"Type": "String", "AllowedPattern": rule} for name, rule in params.items()})
    baseline = pins["deployment"]["instance_type"]
    instance_types = offered_instance_types(pins)
    if baseline not in instance_types or any(not supported_instance(kind, mode) for kind, mode in instance_types.items()):
        raise ValueError("configure reviewed nested c8i/m8i/r8i or metal instance types")
    result["Parameters"].update({
        "RuntimeInstanceType": {"Type": "String", "Default": "c8i.2xlarge" if "c8i.2xlarge" in instance_types else baseline,
                                "AllowedValues": sorted(instance_types)},
        "ControllerCpuCredits": {"Type": "String", "Default": "unlimited", "AllowedValues": ["standard", "unlimited"],
                                 "Description": "Unlimited lets the controller burst from first boot and can incur surplus CPU charges."},
        "AllowedAmiOwners": {"Type": "CommaDelimitedList", "Default": "099720109477", "AllowedPattern": "[0-9]{12}"},
        "MaxAppliesPerHour": {"Type": "Number", "Default": 2, "MinValue": 1, "MaxValue": 10},
        "MaxAwsMutationsPerMinute": {"Type": "Number", "Default": 300, "MinValue": 1, "MaxValue": 300},
        "AuditRetentionDays": {"Type": "Number", "Default": 30, "AllowedValues": [14, 30, 90, 180, 365]},
        "RuntimeVpcCidr": {"Type": "String", "Default": pins["deployment"].get("vpc_cidr", "10.40.0.0/16"),
                           "AllowedPattern": r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}/(?:1[6-9]|2[0-8])"},
    })
    result["Parameters"]["PublicZoneId"].update(
        Default="", Description="Leave empty for a managed endpoint. For BYO, enter the public Route 53 zone ID.")
    result["Parameters"]["RuntimeEndpointMode"] = {"Type": "String", "Default": "managed",
                                                    "AllowedValues": ["managed", "byo"],
                                                    "Description": "Managed creates the runtime zone. BYO uses your existing public zone."}
    result["Conditions"] = {"ManagedDns": {"Fn::Equals": [ref("RuntimeEndpointMode"), "managed"]}}
    result["Rules"]["Endpoint"] = {"Assertions": [{
        "Assert": {"Fn::Or": [
            {"Fn::And": [{"Fn::Equals": [ref("RuntimeEndpointMode"), "managed"]}, {"Fn::Equals": [ref("PublicZoneId"), ""]}]},
            {"Fn::And": [{"Fn::Equals": [ref("RuntimeEndpointMode"), "byo"]}, {"Fn::Not": [{"Fn::Equals": [ref("PublicZoneId"), ""]}]}]},
        ]},
        "AssertDescription": "Supply a Route 53 public zone ID only for the BYO endpoint.",
    }]}
    for index, (kind, regions) in enumerate(sorted(({} if early else qualified_regions or {}).items())):
        result["Rules"][f"QualifiedRuntimeRegion{index}"] = {
            "RuleCondition": {"Fn::Equals": [ref("RuntimeInstanceType"), kind]},
            "Assertions": [{"Assert": {"Fn::Contains": [regions, ref("AWS::Region")]},
                            "AssertDescription": f"{kind} is qualified only in the listed AWS regions."}],
        }
    result["Mappings"]["RuntimeImages"] = {region: {"ImageId": ami} for region, ami in pins["runtime_amis"].items()}
    result["Mappings"]["RuntimeTypes"] = {kind: {"Virtualization": mode} for kind, mode in instance_types.items()}
    if hardware := pins.get("hardware_capacity"):
        if not set(instance_types) <= set(hardware):
            raise ValueError("each guided instance type needs an immutable hardware capacity entry")
        for kind in instance_types:
            result["Mappings"]["RuntimeTypes"][kind].update({
                output: str(hardware[kind][field]) for output, field in CAPACITY_FIELDS.items()
            })
    resources = result["Resources"]
    resources["ControllerAuditLog"] = resource("Logs::LogGroup", LogGroupName=sub("/paperplanes/${AWS::StackName}/audit"),
                                                RetentionInDays=ref("AuditRetentionDays"))
    resources["ControllerAuditStream"] = resource("Logs::LogStream", LogGroupName=ref("ControllerAuditLog"), LogStreamName="controller")
    for name in ("ControllerAuditLog", "ControllerAuditStream"):
        resources[name].update(DeletionPolicy="RetainExceptOnCreate", UpdateReplacePolicy="Retain")
    host_commands = Path(__file__).with_name("fleet_host_bootstrap.sh").read_text()
    resources["RuntimeHostDocument"] = resource("SSM::Document", Name=sub("${AWS::StackName}-runtime-host"),
        DocumentType="Command", DocumentFormat="JSON", Content={
            "schemaVersion": "2.2",
            "parameters": {"Operation": {"type": "String", "allowedValues": ["Bootstrap", "RetrySetup", "HostKey"],
                                         "description": "Approved runtime host operation"}},
            "mainSteps": [{"name": "runtimeHost", "action": "aws:runShellScript", "inputs": {
                "timeoutSeconds": "400", "runCommand": [sub(host_commands)],
            }}],
        })
    resources["ManagedRuntimeZone"] = dict(resource("Route53::HostedZone",
        Name=ref("RuntimeHostname"), HostedZoneTags=[{"Key": "PaperplanesSetup", "Value": ref("SetupAttemptId")}]),
        Condition="ManagedDns")
    status_policy = resources["StatusRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    status_policy[0]["Action"] = ["cloudformation:DescribeStacks", "cloudformation:DescribeStackResource"]
    # The verifier also checks the previously saved zone ID after a BYO update or replacement.
    status_policy.append(allow("route53:GetHostedZone", sub("arn:${AWS::Partition}:route53:::hostedzone/*")))
    regional = {"StringEquals": {"aws:RequestedRegion": ref("AWS::Region")}}
    status_policy.append(allow(["ec2:DescribeInstanceStatus", "ec2:DescribeInstances", "ec2:DescribeSubnets", "ec2:DescribeVpcs", "cloudtrail:LookupEvents"], "*", regional))
    policies = role_policies(runtime_policies, pins)
    installation = installation_name()
    boundary_name = {"Fn::Join": ["", [installation, "-runtime-boundary"]]}
    # A runtime role outside the stack prevents this policy from being deleted.
    # Keep the whole manager and its status role available when that happens.
    # Its bootstrap can start while IAM creates the boundary. Enrollment waits
    # for CloudFormation to finish before the manager can take fleet requests.
    resources["RuntimeBoundary"] = dict(resource("IAM::ManagedPolicy", ManagedPolicyName=boundary_name,
                                                 PolicyDocument=policies.pop("Boundary")),
                                        DependsOn=["Controller", "ControllerProfile", "StatusRole"])
    role_arns, tagged_role_arns = [], []
    for phase, documents in policies.items():
        role = phase + "Role"
        role_arns.append(getatt(role, "Arn"))
        managed = []
        for index, document in enumerate(documents):
            logical = phase + "Policy" + str(index)
            resources[logical] = resource("IAM::ManagedPolicy", PolicyDocument=document)
            managed.append(ref(logical))
        needs_dns_tags = early and not private and phase not in ("Bootstrap", "Extra")
        trust = allow_trust(getatt("ControllerRole", "Arn"), needs_dns_tags)
        if needs_dns_tags:
            tagged_role_arns.append(getatt(role, "Arn"))
            trust["Condition"] = {"ForAllValues:StringEquals": {"aws:TagKeys": list(DNS_TAGS)}}
        resources[role] = resource("IAM::Role", ManagedPolicyArns=managed, AssumeRolePolicyDocument=policy([trust]))
    # Attach after role creation to avoid a cycle in the trust dependency graph.
    records = [{"Fn::Sub": [f"${{StateBucket.Arn}}/installations/${{Installation}}/controller-{name}.json",
                           {"Installation": installation}]} for name in (*CONTROL_DEFAULTS, *(("zone",) if early else ()))]
    assume = [allow("sts:AssumeRole", role_arns)]
    if tagged_role_arns:
        assume.append(allow("sts:TagSession", tagged_role_arns, {"ForAllValues:StringEquals": {"aws:TagKeys": list(DNS_TAGS)}}))
    resources["ControllerAssume"] = resource("IAM::Policy", PolicyName="AssumeFleetRoles", Roles=[ref("ControllerRole")],
                                            PolicyDocument=policy([*assume,
                                                allow("logs:PutLogEvents", sub("arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:${ControllerAuditLog}:log-stream:controller")),
                                                allow("s3:GetObject", records),
                                                allow("s3:PutObject", records, {"StringEquals": {"s3:if-none-match": "*"}}),
                                                allow("s3:PutObject", records, {"Null": {"s3:if-match": "false"}})]))
    resources["StateBucket"] = resource("S3::Bucket", BucketEncryption={
        "ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}],
    }, PublicAccessBlockConfiguration={
        name: True for name in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")
    }, VersioningConfiguration={"Status": "Enabled"},
        OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]})
    deny_http = allow("s3:*", [getatt("StateBucket", "Arn"), sub("${StateBucket.Arn}/*")],
                     {"Bool": {"aws:SecureTransport": "false"}}) | {"Effect": "Deny", "Principal": "*"}
    resources["StateBucketPolicy"] = resource("S3::BucketPolicy", Bucket=ref("StateBucket"), PolicyDocument=policy([deny_http]))
    config = {
        "origin": origin, "aws_account": "${AWS::AccountId}", "region": "${AWS::Region}",
        "console_account": "${ConsoleAccountId}", "attempt": "${SetupAttemptId}", "external_id": "${ExternalId}",
        "stack_arn": "${AWS::StackId}", "state_bucket": "${StateBucket}", "name": "${Installation}",
        "plan_role": "${PlanRole.Arn}", "apply_role": "${ApplyRole.Arn}", "host_role": "${HostRole.Arn}",
        "bootstrap_role": "${BootstrapRole.Arn}", "teardown_role": "${TeardownRole.Arn}",
        "host_document": "${RuntimeHostDocument}",
        "runtime_boundary": "${RuntimeBoundaryArn}", "approval_passkey": "${ApprovalPasskey}",
        "host_trust": "${HostedTrust}", "host_trust_sha256": "${HostedTrustSha256}", "hostname": "${RuntimeHostname}",
        "zone_id": "${RuntimePublicZoneId}", "zones": "${RuntimeZones}", "endpoint_mode": "${RuntimeEndpointMode}",
        "instance_type": "${RuntimeInstanceType}", "virtualization": "${RuntimeVirtualization}", "audit_log": "${ControllerAuditLog}",
        "ami_owners": "${AmiOwners}", "applies_per_hour": "${MaxAppliesPerHour}", "vpc_cidr": "${RuntimeVpcCidr}",
        "mutations_per_minute": "${MaxAwsMutationsPerMinute}",
    }
    substitutions = {
        "Installation": installation,
        "RuntimeBoundaryArn": {"Fn::Sub": ["arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/${BoundaryName}",
                                         {"BoundaryName": boundary_name}]},
        "RuntimePublicZoneId": {"Fn::If": ["ManagedDns", ref("ManagedRuntimeZone"), ref("PublicZoneId")]},
        "RuntimeVirtualization": {"Fn::FindInMap": ["RuntimeTypes", ref("RuntimeInstanceType"), "Virtualization"]},
        "AmiOwners": {"Fn::Join": [",", ref("AllowedAmiOwners")]},
    }
    if early:
        config["selection_mode"] = "plan"
        for key in ("zones", "endpoint_mode", "instance_type", "virtualization"):
            del config[key]
        substitutions["RuntimePublicZoneId"] = ref("ManagedRuntimeZone")
        del substitutions["RuntimeVirtualization"]
    if pins.get("extra_server") is True:
        config["extra_role"] = "${ExtraRole.Arn}"
    if "sandbox_sleep_storage" in pins and pins["sandbox_sleep_storage"] not in SLEEP_STORAGE:
        raise ValueError("sandbox_sleep_storage needs a default of on or off")
    if pins.get("sandbox_backups") is True:
        attach_backups(result, config, substitutions, cleanup_enabled="backup_cleanup_binary_sha256" in pins,
                       cleanup_runtime_tag=pins["deployment"].get("runtime", {}).get("tag"),
                       sleep_storage=pins.get("sandbox_sleep_storage"))
    elif "sandbox_sleep_storage" in pins:
        raise ValueError("sleeping sandboxes in S3 use the backup bucket, so the release needs sandbox_backups")
    script = LOADER.replace("@CONFIG@", json.dumps(config)).replace("@URL@", bundle_url)
    script = script.replace("@SHA@", bundle_sha).replace("@SIZE@", str(bundle_size))
    launch = resources["ControllerLaunch"]["Properties"]["LaunchTemplateData"]
    # EC2 starts after the controller's policies are attached. The stack owns
    # the named profile and still waits for its IAM stabilization, while the
    # instance can boot as soon as EC2 can resolve its name.
    del launch["IamInstanceProfile"]
    profile_name = sub("${AWS::StackName}-profile")
    resources["ControllerProfile"]["Properties"]["InstanceProfileName"] = profile_name
    resources["Controller"]["Properties"]["IamInstanceProfile"] = profile_name
    launch["InstanceType"] = "t3.small"
    launch["CreditSpecification"] = {"CpuCredits": ref("ControllerCpuCredits")}
    tags = [{"Key": CONTROLLER_STACK_TAG, "Value": ref("AWS::StackId")},
            {"Key": "PaperplanesDeployment", "Value": installation}]
    launch["TagSpecifications"] = [{"ResourceType": kind, "Tags": tags}
                                   for kind in ("volume", "network-interface")]
    launch["BlockDeviceMappings"][0]["Ebs"]["VolumeSize"] = 16
    # User data changes must produce a new launch template version and replace
    # the manager. Updating instance-level user data only restarts cloud-init's
    # existing instance without applying the new bootstrap configuration.
    launch["UserData"] = {"Fn::Base64": {"Fn::Sub": [script, substitutions]}}
    resources["Controller"]["DependsOn"] += ["ControllerAssume", "StateBucketPolicy", "ControllerAuditStream"]
    result["Outputs"].update({
        "ControllerBootstrapRevision": {"Value": REVISION}, "StateBucket": {"Value": ref("StateBucket")},
        "Installation": {"Value": installation},
        "RuntimeHostname": {"Value": ref("RuntimeHostname")},
        "RuntimeInstanceType": {"Value": ref("RuntimeInstanceType")},
        "RuntimeVpcCidr": {"Value": ref("RuntimeVpcCidr")},
        "RuntimeSandboxVolumeGiB": {"Value": str(pins["deployment"].get("sandbox_volume_gib", 128))},
        "ControllerAuditLogGroup": {"Value": ref("ControllerAuditLog")},
        "RuntimeAmiId": {"Value": {"Fn::FindInMap": ["RuntimeImages", ref("AWS::Region"), "ImageId"]}},
        "ManagedRuntimeZoneId": {"Condition": "ManagedDns", "Value": ref("ManagedRuntimeZone")},
    })
    if hardware:
        result["Outputs"].update({
            output: {"Value": {"Fn::FindInMap": ["RuntimeTypes", ref("RuntimeInstanceType"), output]}}
            for output in CAPACITY_FIELDS
        })
    if early:
        regions = pins["regional_capacity"]
        enabled = enabled_setup_regions(pins)
        result["Parameters"]["ExpectedRegion"] = {"Type": "String", "AllowedValues": enabled}
        result["Rules"]["EnabledSetupRegion"] = {"Assertions": [{
            "Assert": {"Fn::Contains": [enabled, ref("AWS::Region")]},
            "AssertDescription": "This AWS region has not been enabled for guided setup.",
        }]}
        result["Parameters"]["RuntimeHostname"]["AllowedPattern"] = r"[a-z0-9-]+(?:\.[a-z0-9-]+)+"
        result["Parameters"]["RuntimeHostname"]["MaxLength"] = 64
        if private:
            result["Parameters"]["RuntimeHostname"]["AllowedValues"] = [private["hostname"]]
        for name in ("RuntimeInstanceType", "RuntimeZones", "RuntimeEndpointMode", "PublicZoneId"):
            del result["Parameters"][name]
        del result["Rules"]["Endpoint"], result["Conditions"]["ManagedDns"], resources["ManagedRuntimeZone"]["Condition"]
        if not result["Conditions"]:
            del result["Conditions"]
        del result["Mappings"]["RuntimeTypes"]
        result["Mappings"]["ControllerImages"] = {
            region: {"ImageId": pins["early_stack_regions"][region]["controller_ami"],
                     "ZoneId": pins["early_stack_regions"][region]["manager_zone_id"]} for region in regions
        }
        resources["ManagementSubnet"]["Properties"]["AvailabilityZoneId"] = {
            "Fn::FindInMap": ["ControllerImages", ref("AWS::Region"), "ZoneId"]}
        result["Mappings"]["RegionalInstanceTypes"] = {region: {"Types": sorted(types)} for region, types in regions.items()}
        for output in {"RuntimeInstanceType", *CAPACITY_FIELDS}:
            result["Outputs"].pop(output, None)
        result["Outputs"].update(RuntimeSelectionMode={"Value": "plan"}, ManagedRuntimeZoneId={"Value": ref("ManagedRuntimeZone")})
    elif private:
        result["Parameters"]["RuntimeHostname"] = {"Type": "String", "AllowedValues": [private["hostname"]]}
        result["Parameters"]["RuntimeEndpointMode"] = {"Type": "String", "Default": "private", "AllowedValues": ["private"]}
        result["Parameters"]["RuntimeZones"]["AllowedPattern"] = "us-east-2[a-z]"
        del result["Parameters"]["PublicZoneId"]
        result["Parameters"]["RuntimeInstanceType"]["AllowedValues"] = ["c8i.2xlarge"]
        del result["Rules"]["Endpoint"], result["Conditions"]["ManagedDns"], resources["ManagedRuntimeZone"]
        if not result["Conditions"]:
            del result["Conditions"]
        del result["Outputs"]["ManagedRuntimeZoneId"]
        status_policy[:] = [statement for statement in status_policy if statement.get("Action") != "route53:GetHostedZone"]
        substitutions["RuntimePublicZoneId"] = ""
    return result


def allow_trust(principal, tagged=False):
    return {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": (
        ["sts:AssumeRole", "sts:TagSession"] if tagged else "sts:AssumeRole")}


def release_signing_keys(paths):
    if not 1 <= len(paths) <= 8:
        raise ValueError("Supply one to eight release signing public keys")
    prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
    keys = []
    for path in paths:
        key = path.read_bytes()
        if (len(key) != 91 or not key.startswith(prefix) or key in keys
                or subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-pubcheck", "-noout"],
                                  input=key, capture_output=True, timeout=5).returncode):
            raise ValueError("Expected distinct ECDSA P-256 release public keys in DER SPKI format")
        keys.append(key)
    return [base64.b64encode(key).decode("ascii") for key in keys]


def download_cleanup_binary(pins):
    runtime = pins["deployment"]["runtime"]
    if not pins.get("sandbox_backups") or runtime["commit"] != CLEANUP_RUNTIME_COMMIT:
        raise ValueError("the cleanup binary requires the reviewed runtime and guided backups")
    base = f"https://github.com/Lasdw6/Paperplanes/releases/download/{runtime['tag']}"
    opener = build_opener(ProxyHandler({}), ReleaseRedirects())

    def asset(name, limit):
        with opener.open(f"{base}/{name}", timeout=30) as response:
            payload = response.read(limit + 1)
        if len(payload) > limit:
            raise ValueError("the cleanup release asset exceeds its size limit")
        return payload

    checksums = asset("SHA256SUMS", 16_384)
    if sha256(checksums).hexdigest() != runtime["checksums_sha256"]:
        raise ValueError("the cleanup release checksums changed")
    matches = re.findall(rb"^([a-f0-9]{64})  paperplanes$", checksums, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError("the release does not pin one Paperplanes binary")
    data = asset("paperplanes", 100_000_000)
    digest = matches[0].decode("ascii")
    if not data.startswith(b"\x7fELF") or sha256(data).hexdigest() != digest:
        raise ValueError("the cleanup binary differs from the reviewed release")
    return data, digest


def require_sleep_cleaner(data):
    """A package offers sleeping sandboxes in S3 only together with a cleaner that knows them."""
    from sleep_storage import LAYOUT, cleaner_layout

    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "paperplanes"
        binary.write_bytes(data)
        binary.chmod(0o700)
        if cleaner_layout(binary) < LAYOUT:
            raise ValueError("the pinned runtime can't clean up sleeping sandboxes in S3, so sandbox_sleep_storage can't be offered")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-tree", type=Path, required=True)
    parser.add_argument("--runtime-commit", required=True)
    parser.add_argument("--release-pins", type=Path, required=True)
    parser.add_argument("--release-signing-key", action="append", type=Path, required=True,
                        help="Release-signing public key in DER SPKI format (repeat to add a key)")
    parser.add_argument("--session-plugin-rpm", type=Path, required=True)
    parser.add_argument("--bundle-url", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--test-origin", default=ORIGIN)
    parser.add_argument("--test-gateway-ca", type=Path)
    parser.add_argument("--test-private-runtime-certificate", type=Path)
    parser.add_argument("--test-run")
    parser.add_argument("--test-early-stack", action="store_true", help="render an unpublished early qualification candidate")
    parser.add_argument("--publish-template", metavar="s3://BUCKET/KEY")
    args = parser.parse_args()
    ca = None
    if args.test_gateway_ca:
        if args.test_origin == ORIGIN or args.publish_template:
            parser.error("a test gateway CA requires a separate origin and a local template")
        ca = args.test_gateway_ca.read_bytes()
        if len(ca) > 16_384 or not re.fullmatch(rb"(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+", ca):
            parser.error("use a PEM bundle containing only CA certificates")
    pins = json.loads(args.release_pins.read_bytes()) | {"module_commit": args.runtime_commit}
    if args.test_early_stack and (not pins.get("early_stack") or args.publish_template):
        parser.error("early-stack qualification requires early-stack pins and an unpublished template")
    try:
        pins["release_signing_keys"] = release_signing_keys(args.release_signing_key)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.error(f"invalid release signing keys: {error}")
    if "test_private_endpoint" in pins:
        parser.error("test endpoint settings must come from the dedicated acceptance flags")
    runtime = pins["deployment"]["runtime"]
    host_pilot = pins["deployment"]["pilot"]
    if (not re.fullmatch(r"v[0-9][A-Za-z0-9.-]{0,78}", runtime["tag"])
            or not re.fullmatch(r"[0-9a-f]{64}", runtime["checksums_sha256"])
            or host_pilot["tag"] != pins["pilot_artifact"]["version"]
            or host_pilot["archive_sha256"] != pins["pilot_artifact"]["sha256"]):
        parser.error("pin the reviewed runtime and the exact same Pilot archive for controller and host")
    for field in ("profile_revision", "build_digest"):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", pins["deployment"].get(field, "")):
            parser.error(f"{field} must be a lowercase SHA-256 pin")
    resources = pins.get("starter_profile", {}).get("resources", {})
    if (set(resources) != {"slots", "cpu_millis", "memory_bytes", "disk_bytes"}
            or any(type(value) is not int or not 0 <= value <= (1 << 53) - 1 for value in resources.values())):
        parser.error("starter profile resources require integer slots, CPU, memory and disk")
    # A build cannot substitute authenticated draft assets or locally built binaries.
    pilot = download(pin_from(pins))
    module = external_module(args.runtime_tree, args.runtime_commit)
    runtime_policies = load_policy(module)
    if not re.fullmatch(r"[0-9a-f]{40}", runtime["commit"]):
        parser.error("the runtime release requires a full commit pin")
    profile = subprocess.check_output(["git", "-C", str(args.runtime_tree), "show", runtime["commit"] + ":profiles/agent.json"])
    pins["sandbox_internet"] = supports_sandbox_internet(module, args.runtime_tree, runtime["commit"])
    try:
        pins["deployment"] = with_node_settings(pins["deployment"], module)
    except ValueError as error:
        parser.error(str(error))
    with tarfile.open(fileobj=io.BytesIO(module)) as archive:
        control_path = "deploy/terraform/aws/host/sandbox-internet.sh"
        pins["sandbox_internet_toggle"] = (pins["sandbox_internet"] and control_path in archive.getnames()
            and b"# Paperplanes managed guest access: kernel trial lease v1" in archive.extractfile(control_path).read().splitlines())
    if pins.pop("scale_with_hardware", False):
        if pins["starter_profile"]["profile_id"] != "agent" or resources != {
            "slots": 1, "cpu_millis": 1000, "memory_bytes": 1024 ** 3, "disk_bytes": 4 * 1024 ** 3,
        }:
            parser.error("hardware capacity requires the reviewed 1-vCPU, 1-GiB, 4-GiB agent profile")
        with tarfile.open(fileobj=io.BytesIO(module)) as archive:
            pins["hardware_capacity"] = json.load(archive.extractfile("deploy/terraform/aws/guided-capacity-v1.json"))
    else:
        module = with_small_profile(module, profile)
    try:
        qualified_regions = qualified_capacity(pins)
        if pins.get("early_stack") is True:
            regional_capacity(pins)
            enabled_setup_regions(pins)
    except ValueError as error:
        parser.error(str(error))
    runtime_certificate = None
    if args.test_private_runtime_certificate or args.test_run:
        if (ca is None or not args.test_private_runtime_certificate or not args.test_run
                or not re.fullmatch(r"ppr-accept-[0-9a-f]{8}", args.test_run)
                or pins["deployment"]["purchase"] != "on-demand"
                or pins["deployment"]["instance_type"] not in {"c8i.2xlarge", "c8i.4xlarge"}
                or "c8i.2xlarge" not in pins.get("instance_types", {"c8i.2xlarge": "nested"})
                or not (pins.get("early_stack") or "us-east-2" in pins["runtime_amis"])):
            parser.error("private acceptance needs a run ID, a separate gateway CA, a runtime certificate and Ohio On-Demand pins")
        hostname = f"runtime.{args.test_run}.test"
        subprocess.run(["openssl", "verify", "-CAfile", str(args.test_gateway_ca), "-verify_hostname", hostname,
                        str(args.test_private_runtime_certificate)], check=True)
        runtime_certificate = args.test_private_runtime_certificate.read_bytes()
        pins["test_private_endpoint"] = {"hostname": hostname, "key_parameter": f"/paperplanes/acceptance/{args.test_run}/tls-key",
                                         "tag": args.test_run}
        module = with_private_test_endpoint(module, args.test_run)
    module = with_public_readiness(module)
    policies = role_policies(runtime_policies, pins)
    backups = pins.get("sandbox_backups") is True
    if backups:
        subprocess.run(["git", "-C", str(args.runtime_tree), "cat-file", "-e",
                        runtime["commit"] + ":docs/state-backup.md"], check=True)
        module = with_guided_backup(module)
    try:
        require_removal_checks(module)
        require_role_actions(module, transport_operations(policies, backups), pins)
    except ValueError as error:
        parser.error(str(error))
    cleanup_binary = None
    if pins.pop("backup_cleanup", False) is True:
        tag_commit = subprocess.check_output(["git", "-C", str(args.runtime_tree), "rev-parse", "--verify",
                                              f"refs/tags/{runtime['tag']}^{{commit}}"], text=True).strip()
        if tag_commit != runtime["commit"]:
            parser.error("the cleanup release tag must resolve to the reviewed runtime commit")
        cleanup_binary, pins["backup_cleanup_binary_sha256"] = download_cleanup_binary(pins)
        if "sandbox_sleep_storage" in pins:
            require_sleep_cleaner(cleanup_binary)
    elif "backup_cleanup_binary_sha256" in pins:
        parser.error("the cleanup binary checksum must come from the verified runtime release")
    pins["aws_transport"] = transport_operations(policies, backups)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    payload = bundle(args.output_dir / (REVISION + ".tar.gz"), module, pins, pilot, args.session_plugin_rpm, ca, runtime_certificate, cleanup_binary)
    bundle_sha256 = sha256(payload).hexdigest()
    if pins.get("early_stack"):
        private_transport = None
        if not pins.get("test_private_endpoint"):
            # The test parameter is scoped in CloudFormation. Only the API
            # action names derived from the reviewed private policies go here.
            private_pins = {**pins, "test_private_endpoint": {"key_parameter": "/paperplanes/acceptance/reference/tls-key"}}
            private_transport = transport_operations(role_policies(runtime_policies, private_pins), backups)
        fingerprints = bundle_receipt(payload, private_transport)
        if args.test_early_stack:
            (args.output_dir / "bundle-file-digests.json").write_text(
                json.dumps(fingerprints, indent=2) + "\n", encoding="utf-8", newline="\n")
        else:
            try:
                receipt_checks = require_regional_setup_receipts(pins, fingerprints)
            except ValueError as error:
                parser.error(str(error))
            for check in receipt_checks:
                print(json.dumps(check, sort_keys=True))
        (args.output_dir / "console-settings.json").write_text(
            json.dumps({"PPR_AWS_SETUP_REGIONS": ",".join(enabled_setup_regions(pins))}, indent=2) + "\n",
            encoding="utf-8", newline="\n")
    manifest = template(runtime_policies, pins, args.bundle_url, bundle_sha256, len(payload), args.test_origin,
                        qualified_regions=qualified_regions)
    output = args.output_dir / "controller.json"
    output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.publish_template:
        target = urlsplit(args.publish_template)
        if target.scheme != "s3" or not target.netloc or not target.path.strip("/") or target.query or target.fragment:
            parser.error("--publish-template must be an S3 bucket and object key")
        if request(args.bundle_url, len(payload)) != payload:
            parser.error("the public controller bundle does not match the generated template")
        versioning = subprocess.check_output(["aws", "s3api", "get-bucket-versioning", "--bucket", target.netloc,
                                              "--output", "json"]).strip()
        if not versioning or json.loads(versioning).get("Status") != "Enabled":
            parser.error("enable versioning on the template bucket before publishing")
        subprocess.run(["aws", "s3api", "put-object", "--bucket", target.netloc, "--key", target.path[1:],
                        "--body", str(output), "--content-type", "application/json"], check=True)


if __name__ == "__main__":
    main()

