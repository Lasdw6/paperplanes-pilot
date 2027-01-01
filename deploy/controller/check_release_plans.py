#!/usr/bin/env python3
"""Plan every server that a setup package offers, without AWS. Run this on Linux before each release.

    python3 check_release_plans.py pilot-controller-v2.tar.gz --prices prices.json --output results

Real: the package's own code and Terraform module, the pinned Terraform and AWS provider, the approval check, the price, the
manifest and the guard's check of the saved plan. Not real: every answer from AWS (roles, state, quotas, inventory).
Nothing is created, and no credentials are used. It does not show that AWS accepts the plan.

`--prices` holds the Console's monthly limit for each size, which is its price plus 1% and at least one dollar more:
{"us-east-2 c8i.4xlarge": {"off": 630.24, "on": 701.06}}, with sandbox backups off and on. The manager refuses a plan above the limit.
Less than 1% left means that this package is dearer than the Console says. Without the file, only the plans and the guard are checked.
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from unittest.mock import Mock, patch
import urllib.request
import uuid
import zipfile

AWS_ACCOUNT, OWNER, NAME = "123456789012", "a" * 55, "ppr-0123456789abcdef"
SETTINGS = {"backups-off": None, "backups-on": {}}
# Packages with storage for sleeping sandboxes. The last one is a setup that turned both off while sandboxes still sleep.
SLEEP_SETTINGS = {"backups-and-sleep-on": {"sleep": "on"}, "sleep-on": {"backups": False, "sleep": "on"},
                  "both-off-but-used": {"backups": False}}
MINIMUM_MARGIN = 0.01


def environment(work):
    return {"PATH": f"{work}/bin:/usr/bin:/bin", "HOME": str(work), "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1",
            "AWS_EC2_METADATA_DISABLED": "true", "TF_CLI_CONFIG_FILE": str(work / "terraform.rc"),
            "PYTHONPATH": str(work / "bundle/python"), "PYTHONDONTWRITEBYTECODE": "1",
            # If anything asks AWS after all, it fails at once.
            **{f"AWS_ENDPOINT_URL_{name}": "http://127.0.0.1:1" for name in
               ("EC2", "STS", "IAM", "ROUTE_53", "ACM", "S3", "SSM", "ELASTIC_LOAD_BALANCING_V2")}}


def prepare(work, package):
    """Unpack the package and the Terraform that it pins, and take the AWS account check out of the provider."""
    bundle, module = work / "bundle", work / "module"
    with tarfile.open(package) as archive:
        archive.extractall(bundle, filter="data")
    with tarfile.open(bundle / "runtime-module.tar") as archive:
        archive.extractall(module, filter="data")
    sys.path[:0] = [str(bundle), str(bundle / "python")]
    from provisioner_terraform import TF_SHA256, TF_URL

    data = urllib.request.urlopen(TF_URL, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != TF_SHA256:
        raise ValueError("Terraform checksum mismatch")
    (work / "bin").mkdir()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        archive.extract("terraform", work / "bin")
    (work / "bin/terraform").chmod(0o755)
    root = module / "deploy/terraform/aws/root"
    (work / "terraform.rc").write_text(f'provider_installation {{\n  filesystem_mirror {{ path = "{work}/mirror" }}\n}}\n')
    entry, source = root / "main.tf", (root / "main.tf").read_text()
    for before, after in (
            ('  backend "s3" {\n    encrypt = true\n  }\n', ""),
            ("  allowed_account_ids = [var.deployment.account_id]",
             '  access_key = "fixture"\n  secret_key = "fixture"\n  skip_credentials_validation = true\n'
             "  skip_requesting_account_id = true\n  skip_metadata_api_check = true\n  skip_region_validation = true")):
        if source.count(before) != 1:
            raise ValueError("the runtime module changed its provider or backend")
        source = source.replace(before, after)
    entry.write_text(source)
    # The only lookup that a plan makes in AWS: the name of the managed DNS zone.
    (root / "zone.py").write_text('import json\nprint(json.dumps({"name": "fixture.example.org", "private": "false"}))\n')
    (root.parent / "zone_override.tf").write_text(
        f'data "external" "managed_public_zone" {{\n  program = {json.dumps([sys.executable, str(root / "zone.py")])}\n}}\n')
    online = {key: value for key, value in environment(work).items() if key != "TF_CLI_CONFIG_FILE"}
    for command, env in ((["get"], online), (["providers", "mirror", "-platform=linux_amd64", str(work / "mirror")], online),
                         (["init", "-input=false", "-lockfile=readonly"], environment(work))):
        subprocess.run(["terraform", *command], cwd=root, env=env, check=True, stdout=subprocess.DEVNULL)


def installation(pins, region, mode, storage):
    """What the package's installer writes for a new setup."""
    types, private = pins["regional_capacity"][region], mode == "private"
    hostname = "fixture.example.org"
    deployment = {key: value for key, value in pins["deployment"].items() if key not in {
        "instance_type", "virtualization", "max_sandboxes", "availability_zones", "purchase",
        "sandbox_volume_gib", "sandbox_volume_iops", "sandbox_volume_throughput"}} | {
        "name": NAME, "owner": OWNER, "account_id": AWS_ACCOUNT, "region": region, "vpc_cidr": "10.40.0.0/16",
        "ami_id": pins["runtime_amis"][region],
        "ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGbNm9sYk6spqwGe5/J0KLGK1QmRSOKJ7TEBC6P6SfoC",
        "runtime_permissions_boundary_arn": f"arn:aws:iam::{AWS_ACCOUNT}:policy/{NAME}-runtime-boundary",
        "endpoint": {"mode": "private", "hostname": hostname, "certificate_mode": "customer-tls"} if private else {
            "mode": "public", "hostname": hostname, "certificate_mode": "acm-dns", "public_zone_id": "ZMANAGED1",
            "managed_public_zone": True},
        "state": {"bucket": "fixture-state", "key": f"installations/{NAME}/terraform.tfstate", "region": region,
                  "use_lockfile": True}}
    return {
        "early_stack": {"hostname": hostname, "managed_zone_id": "ZMANAGED1", "types": types,
                        "spot_ceiling": pins.get("regional_spot_ceiling", {}).get(region, {})},
        **({} if storage is None else {"backup_cleanup": {}, "sandbox_backup": {
            "bucket": "fixture-backups", "account": OWNER, "region": region, "cleanup_manager": True, **storage}}),
        **({"test_runtime_key_parameter": "/fixture"} if private else {}),
        "account_id": OWNER, "pilot_id": str(uuid.uuid4()), "host_id": NAME, "bundled_module": True, "python": sys.executable,
        "stack_arn": f"arn:aws:cloudformation:{region}:{AWS_ACCOUNT}:stack/fixture/1",
        "profile_ref": pins["profile_ref"], "starter_profile": pins["starter_profile"], "module_commit": pins["module_commit"],
        "sandbox_internet": pins.get("sandbox_internet") is True,
        "sandbox_internet_toggle": pins.get("sandbox_internet_toggle") is True,
        "deployment": deployment, "aws_transport": pins["aws_transport"],
        "aws_guard": {"regions": [region], "instance_types": sorted(types), "max_hosts": 1, "vpc_cidr": "10.40.0.0/16",
                      "ami_owners": ["099720109477"], "applies_per_hour": 2, "mutations_per_minute": 300, "log_group": "fixture",
                      "required_tags": {"PaperplanesDeployment": NAME, "Name": NAME, "ppr.owner": OWNER}}}


def check(job):
    work, output, region, size, mode, internet, setting, limit = job
    sys.path[:0] = [str(work / "bundle"), str(work / "bundle/python")]
    from aws_guard import check_plan
    from early_stack import scoped
    import fleet_gate
    import guided_backup

    label = f"{region} {size} {mode} internet-{'on' if internet else 'off'} {setting}"
    result = {"case": label, "reviewed": limit}
    base, env = output / label.replace(" ", "_"), environment(work)
    for directory in ("private", "inbox"):
        (base / directory).mkdir(parents=True)
    pins = json.loads((work / "bundle/release.json").read_bytes())
    config = installation(pins, region, mode, (SETTINGS | SLEEP_SETTINGS)[setting])
    gate = fleet_gate.Gate(config, base, verify_paths=False)
    gate.root = work / "module/deploy/terraform/aws/root"
    for name in ("pin_module", "check_iam", "check_sleep_storage", "hook", "clear_terraform_lock", "init_backend", "verify_relaunch"):
        setattr(gate, name, Mock())
    gate.environment, gate.state_version = Mock(return_value=env | {"AWS_PROFILE": "plan"}), Mock(return_value=(None, 0))
    errors = []

    def command(_env, *args, **_options):
        args = [str(value) for value in args]
        if "backend" in args:
            return ""
        if args[:2] == ["terraform", "plan"]:
            args = [*args[:2], "-lock=false", "-refresh=false", *(value for value in args[2:] if not value.startswith("-lock-timeout"))]
        done = subprocess.run(args, cwd=gate.root, env=env, capture_output=True, text=True, timeout=600)
        if done.returncode:
            errors.append(done.stderr[-2000:])
            done.check_returncode()
        return done.stdout

    gate.run_terraform_command = command
    row, storage = config["early_stack"]["types"][size], config.get("sandbox_backup")
    sleep = getattr(guided_backup, "review_sleep_storage", lambda _storage: None)(storage)
    revision = {
        "host": {"type": {"metal": "bare-metal"}.get(row["virtualization"], row["virtualization"]), "count": 1, "market": "on-demand",
                 "region": region, "instance": size, "zones": [region + "a"] if mode == "private" else [region + "a", region + "b"]},
        "endpoint": {"mode": "private" if mode == "private" else "public", "clientReachable": True,
                     "domain": "customer.example.net" if mode == "customer" else config["early_stack"]["hostname"],
                     "publicZoneId": "ZCUSTOMER1" if mode == "customer" else None},
        "network": {"mode": "new-vpc", "vpcCidr": "10.40.0.0/16", "egress": "nat-with-sandbox-internet" if internet else "nat"},
        "mappings": [{"peak": row["max_sandboxes"], "imageDigest": config["deployment"]["build_digest"], "profile": config["profile_ref"]}],
        "aws": {"aws_account_id": AWS_ACCOUNT, "stack_arn": config["stack_arn"], "region": region}, "blockers": [],
        "awsChecksConfirmed": True, "estimates": {"selected": {"high": limit if limit is not None else 1_000_000}},
        "sandbox_backups": guided_backup.review_backup(storage) or False, **({"sandbox_sleep_storage": sleep} if sleep else {})}
    text = fleet_gate.encoded(revision)
    frame = {"operation_id": str(uuid.uuid4()), "account_id": OWNER, "pilot_id": config["pilot_id"],
             "revision_sha256": fleet_gate.digest(text),
             "command": {"kind": "prepare", "action": "apply", "revision": 1, "revision_json": text}}
    try:
        # A bucket that still holds sleeping sandboxes. The real question goes to S3.
        in_use = patch("sleep_storage.unused", return_value=False) if (work / "bundle/sleep_storage.py").is_file() else patch.dict({})
        with in_use:
            gate.step(frame)
        if gate.current["phase"] != "prepared":
            denial = base / "private/aws-guard-denial.json"
            raise ValueError("refused: " + (denial.read_text() if denial.exists() else "; ".join(errors) or gate.current["phase"]))
        manifest = json.loads(gate.current["manifest"])
        plan = json.loads(command(None, "terraform", "show", "-json", base / "private" / frame["operation_id"] / "plan.tfplan"))
        bound = scoped(config, fleet_gate.deployment_for(revision, config)["deployment"])
        check_plan(plan, bound["deployment"], bound["aws_guard"])
        result.update(estimated=manifest["estimated_monthly_cents"] / 100,
                      resources=sorted(change["address"] for change in manifest["changes"]))
        if (storage is not None) != any("aws_vpc_endpoint" in address for address in result["resources"]):
            raise ValueError("the S3 endpoint must be in the plan exactly when the server has storage")
        # The Console checks this answer too, with its own code.
        (base / "answer.json").write_text(json.dumps({"frame": frame, "manifest": gate.current["manifest"]}))
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"[:2000]
    for path in (base / "private").rglob("*.tfplan"):
        path.unlink()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("package", type=Path)
    parser.add_argument("--prices", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="a new directory for the results")
    parser.add_argument("--workers", type=int, default=4, help="each one needs about one CPU core and 1 GB of memory")
    parser.add_argument("--only", action="append", default=[], help="part of the case name, such as us-east-2 or backups-on")
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    prices = json.loads(args.prices.read_bytes()) if args.prices else None
    with tempfile.TemporaryDirectory(prefix="release-plans-") as scratch:
        work = Path(scratch)
        prepare(work, args.package)
        pins = json.loads((work / "bundle/release.json").read_bytes())
        settings = dict(SETTINGS if pins.get("sandbox_backups") else {"backups-off": None})
        if "sandbox_sleep_storage" in pins:
            settings |= SLEEP_SETTINGS
        jobs = []
        for region, sizes in pins["regional_capacity"].items():
            for size, mode, internet, (setting, storage) in itertools.product(
                    sizes, ("managed", "customer", "private"), (True, False), settings.items()):
                label = f"{region} {size} {mode} internet-{'on' if internet else 'off'} {setting}"
                if all(part in label.split() for part in args.only):
                    paid = storage is not None and storage.get("backups") is not False
                    limit = prices[f"{region} {size}"]["on" if paid else "off"] if prices else None
                    jobs.append((work, args.output.resolve(), region, size, mode, internet, setting, limit))
        if not jobs:
            parser.error("no offered server matches --only")
        with ProcessPoolExecutor(args.workers) as pool:
            results = list(pool.map(check, jobs))
    (args.output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    failed = [result for result in results if "error" in result]
    for result in failed:
        print(f"FAILED {result['case']}: {result['error']}", file=sys.stderr)
    tight = [result for result in results if prices and "estimated" in result
             and result["reviewed"] < result["estimated"] * (1 + MINIMUM_MARGIN)]
    for result in tight:
        print(f"small price margin: {result['case']}: {result['estimated']} of {result['reviewed']}", file=sys.stderr)
    print(f"{len(results) - len(failed)} of {len(results)} plans passed, {len(tight)} with less than {MINIMUM_MARGIN:.0%} price margin")
    return 1 if failed else 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
