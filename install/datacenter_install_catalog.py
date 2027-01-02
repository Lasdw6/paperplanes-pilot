#!/usr/bin/env python3
"""Writes the install catalog of one Pilot release: the versions and checksums that Pilot may install.

Download both releases first. The Pilot archive has to be the final one, because the catalog names its checksum.

  gh release download v0.1.0-alpha.19 -R Lasdw6/paperplanes-pilot -D pilot
  gh release download v0.1.0-alpha.31 -R Lasdw6/Paperplanes -D runtime
  gh release download v2.11.9 -R caddyserver/caddy -p caddy_2.11.9_linux_amd64.tar.gz -D caddy
  python3 install/datacenter_install_catalog.py --pilot pilot --pilot-tag v0.1.0-alpha.19 \\
      --runtime runtime --runtime-tag v0.1.0-alpha.31 --caddy caddy --ca staging --output datacenter-install-catalog.json

Every checksum is computed from these files. The result is the same every time. Do not reformat it: its name on a
server is the SHA-256 of its exact bytes.
"""

import argparse
import base64
import hashlib
import json
import re
import ssl
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "datacenter-install-catalog.json"
PILOT = "pilot-linux-x86_64.tar.gz"
SOURCE = "paperplanes-datacenter-source.tar.gz"
# From the release of Caddy. The Console refuses any other version than the one in its settings.
CADDY = {"version": "2.11.9", "archive_sha256": "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb"}
X1 = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
X2 = "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470"
# https://letsencrypt.org/docs/staging-environment/: Pretend Pear X1, Bogus Broccoli X2, Root YE and Root YR.
STAGING = ("e70570a989f8565aabdf7cae27abd1621872d6a3f811e3fef27e3dba02912198",
           "9b2a339fe6a3e85585c4cd75536cb8c1cf7cd603b9a64bec2521858ae48da85d",
           "b59bfc0ba52daf849853b7324a91e82f031db3397f35644157352cde6384b56c",
           "ef115fb59e040ff39d15fd8f3ef54063c704321d83cb081213272f77d3091672")
# The staging system answers with a public certificate, so it needs X1 as well.
AUTHORITIES = {"production": ("https://acme-v02.api.letsencrypt.org/directory", (X1, X2)),
               "staging": ("https://acme-staging-v02.api.letsencrypt.org/directory", (X1, *STAGING))}
ROOTS = ("crates/pilot/tests/fixtures/isrg-roots.pem", "install/letsencrypt-staging-roots.pem")
# Memory that the runtime keeps for itself on every server.
RESERVE = 1 << 30
LIMIT = 64 * 1024


class Refused(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    need(path.is_file(), f"{path.name} is missing from {path.parent}")
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def text64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def listed(folder):
    """The names and checksums in SHA256SUMS, after checking every file."""
    sums = folder / "SHA256SUMS"
    need(sums.is_file(), f"SHA256SUMS is missing from {folder}")
    entries = {}
    for line in sums.read_text(encoding="ascii").splitlines():
        found = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_-][A-Za-z0-9._-]{0,127})", line)
        need(found and found[2] not in entries, f"unexpected line in {sums}: {line!r}")
        entries[found[2]] = found[1]
    need(entries, f"{sums} is empty")
    for name, digest in entries.items():
        need(file_sha256(folder / name) == digest, f"{name} does not match SHA256SUMS")
    return entries


def members(archive, names):
    """The named files of an archive. It may put ./ in front of them, but holds each one once."""
    found = {}
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if name in names:
                need(member.isfile() and name not in found, f"{name} is not one plain file in {archive.name}")
                found[name] = (tar.extractfile(member).read(), member.mode)
    for name in names:
        need(name in found, f"{name} is missing from {archive.name}")
    return found


def root_certificates(wanted):
    text = "".join((ROOT / name).read_text(encoding="ascii") for name in ROOTS)
    found = {sha256(ssl.PEM_cert_to_DER_cert(pem)): pem + "\n" for pem in
             re.findall(r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----", text)}
    need(all(digest in found for digest in wanted), "a root certificate is missing or changed")
    return "".join(found[digest] for digest in wanted)


def tag(value):
    need(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?", value), f"{value!r} is not a release tag")
    return value


def pilot_release(folder, version):
    need(PILOT in listed(folder), f"SHA256SUMS does not name {PILOT}")
    binary, mode = members(folder / PILOT, ["pilot-linux-x86_64/pilot"])["pilot-linux-x86_64/pilot"]
    # Pilot runs part of itself as an ordinary user.
    need(mode & 0o777 == 0o755, "pilot does not have mode 0755 in its archive")
    with tempfile.TemporaryDirectory() as temporary:
        program = Path(temporary) / "pilot"
        program.write_bytes(binary)
        program.chmod(0o755)
        said = subprocess.run([program, "--version"], check=True, capture_output=True, text=True, timeout=20).stdout.strip()
    need(said == "pilot " + version.removeprefix("v"), f"the archive holds {said!r}, not {version}")
    return {"tag": version, "archive_sha256": file_sha256(folder / PILOT)}


def catalog(options):
    pilot = pilot_release(options.pilot, tag(options.pilot_tag))
    listed(options.runtime)
    source = options.runtime / SOURCE
    digest = file_sha256(source)
    files = {name: data for name, (data, _) in members(source, [
        "Cargo.toml", "images/manifest.json", "install/install.sh", "install/datacenter-guard.sh",
        "install/datacenter-hosted.sh", "profiles/agent.json"]).items()}
    version = re.search(r'^\[workspace\.package\]\nversion = "([^"]+)"$', files["Cargo.toml"].decode(), re.M)
    need(version and "v" + version[1] == tag(options.runtime_tag), f"{SOURCE} is not the source of {options.runtime_tag}")
    firecracker = json.loads(files["images/manifest.json"])["firecracker"]
    need(firecracker["url"].startswith("https://") and re.fullmatch(r"[0-9a-f]{64}", firecracker["sha256"]),
         "images/manifest.json does not name Firecracker")
    caddy = options.caddy / f"caddy_{CADDY['version']}_linux_amd64.tar.gz"
    need(file_sha256(caddy) == CADDY["archive_sha256"], f"{caddy.name} is not the reviewed one")
    agent = json.loads(files["profiles/agent.json"])
    need(agent["id"] == "agent", "profiles/agent.json is not the agent profile")
    on, off = (compact([agent | {"egress": {"mode": mode, "allowlist": []}}]) for mode in ("internet", "deny_by_default"))
    directory, roots = AUTHORITIES[options.ca]
    body = {
        "pilot": pilot,
        "runtime": {"tag": options.runtime_tag, "installer_sha256": sha256(files["install/install.sh"]),
                    "checksums_sha256": file_sha256(options.runtime / "SHA256SUMS"), "source_archive_sha256": digest},
        "profiles_sha256": sha256(on), "profiles_off_sha256": sha256(off),
        "profiles_bytes": text64(on), "profiles_off_bytes": text64(off),
        "runtime_reserve_bytes": str(RESERVE),
        "guard_sha256": sha256(files["install/datacenter-guard.sh"]),
        "proxy_sha256": sha256(files["install/datacenter-hosted.sh"]),
        "managed_address": {"caddy": CADDY, "ca_directory": directory,
                            "ca_root_pem": root_certificates(roots)},
    }
    data = compact(body)
    need(len(data) <= LIMIT, "the catalog is too large")
    return body, data


def settings(body, data):
    """What the Console needs, from the same run, so the two cannot differ."""
    release = f"https://github.com/Lasdw6/paperplanes-pilot/releases/download/{body['pilot']['tag']}/"
    reviewed = ("pilot", "runtime", "profiles_sha256", "profiles_off_sha256", "proxy_sha256", "guard_sha256")
    return {
        "PPR_DATACENTER_PILOT_ARCHIVE_URL": release + PILOT,
        "PPR_DATACENTER_PILOT_ARCHIVE_SHA256": body["pilot"]["archive_sha256"],
        "PPR_DATACENTER_PILOT_VERSION": body["pilot"]["tag"].removeprefix("v"),
        "PPR_DATACENTER_INSTALL_CATALOG_URL": release + NAME,
        "PPR_DATACENTER_INSTALL_CATALOG_SHA256": sha256(data),
        "PPR_DATACENTER_INSTALL_RELEASE_JSON": compact({name: body[name] for name in reviewed}).decode(),
        "PPR_DATACENTER_CADDY_JSON": compact(body["managed_address"]["caddy"]).decode(),
        "PPR_DATACENTER_ACME_DIRECTORY": body["managed_address"]["ca_directory"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("pilot", "runtime", "caddy", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--pilot-tag", required=True)
    parser.add_argument("--runtime-tag", required=True)
    parser.add_argument("--ca", choices=sorted(AUTHORITIES), required=True)
    options = parser.parse_args()
    try:
        body, data = catalog(options)
        need(options.output.name == NAME, f"the output has to be called {NAME}")
        with open(options.output, "xb") as file:
            file.write(data)
    except (Refused, OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit(f"No catalog was written: {error}")
    for name, value in settings(body, data).items():
        print(f"{name}={value}")


if __name__ == "__main__":
    main()
