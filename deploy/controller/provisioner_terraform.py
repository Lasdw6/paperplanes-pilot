"""Prepare the checksum-pinned Terraform tools independently of OS packages."""
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile

from bootstrap import atomic_write, digest, request
from provisioner_enrollment import milestone


STATE = Path("/var/lib/paperplanes-fleet-ops")
ROOT = STATE / "private/release/deploy/terraform/aws/root"
TF_URL = "https://releases.hashicorp.com/terraform/1.14.3/terraform_1.14.3_linux_amd64.zip"
TF_SHA256 = "178b2a602251bb68b94732aceca2cc1023d87597cb83dba92cab31b6689edb4d"


def install_terraform():
    binary = Path("/usr/local/bin/terraform")
    if not binary.is_file():
        milestone("terraform_download_started")
        archive = request(TF_URL, 64 * 1024 * 1024)
        if digest(archive) != TF_SHA256:
            raise ValueError("Terraform checksum mismatch")
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            atomic_write(binary, package.read("terraform"), 0o755)
        milestone("terraform_binary_installed")


def install_module(bundle, aws_home, module_commit):
    module = aws_home / "release"
    if not module.exists():
        with tempfile.TemporaryDirectory(dir=aws_home) as scratch:
            with tarfile.open(bundle / "runtime-module.tar") as package:
                package.extractall(scratch, filter="data")
            os.rename(scratch, module)
    atomic_write(aws_home / "release.json", json.dumps(module_commit).encode())


def prepare_provider(aws_home):
    milestone("terraform_provider_started")
    mirror = aws_home / "terraform-provider-mirror"
    terraform_env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "TF_IN_AUTOMATION": "1",
                     "AWS_EC2_METADATA_DISABLED": "true", "CHECKPOINT_DISABLE": "1", "HOME": str(aws_home)}
    if not mirror.exists():
        # Resolve the bundled local child module before asking Terraform for its providers.
        subprocess.run(["/usr/local/bin/terraform", "get", "-no-color"], cwd=ROOT, check=True,
                       timeout=60, stdout=subprocess.DEVNULL, env=terraform_env)
        with tempfile.TemporaryDirectory(dir=aws_home) as scratch:
            target = Path(scratch) / "mirror"
            subprocess.run(["/usr/local/bin/terraform", "providers", "mirror", "-platform=linux_amd64", str(target)],
                           cwd=ROOT, check=True, timeout=300, stdout=subprocess.DEVNULL, env=terraform_env)
            os.rename(target, mirror)
    atomic_write(aws_home / "terraform.rc", f'provider_installation {{\n  filesystem_mirror {{ path = "{mirror}" }}\n}}\n'.encode())
    # Verify and unpack the pinned provider before the first guarded plan.
    subprocess.run(["/usr/local/bin/terraform", "init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color"],
                   cwd=ROOT, check=True, timeout=120, stdout=subprocess.DEVNULL,
                   env={**terraform_env, "TF_CLI_CONFIG_FILE": str(aws_home / "terraform.rc")})
    milestone("terraform_provider_ready")


if __name__ == "__main__":
    os.umask(0o077)
    bundle = Path(__file__).resolve().parent
    aws_home = STATE / "private"
    aws_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    install_terraform()
    install_module(bundle, aws_home, json.loads((bundle / "release.json").read_bytes())["module_commit"])
    prepare_provider(aws_home)
