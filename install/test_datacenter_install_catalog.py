import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import datacenter_install_catalog as generator  # noqa: E402

TAG = "v0.1.0-alpha.17"
RUNTIME = "v0.1.0-alpha.28"
AGENT = {"schema_version": "v0", "id": "agent", "resources": {"vcpu": 1}, "egress": {"mode": "deny_by_default", "allowlist": []}}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive(path, files, prefix=""):
    with tarfile.open(path, "w:gz") as tar:
        for name, (data, mode) in files.items():
            member = tarfile.TarInfo(prefix + name)
            member.size, member.mode = len(data), mode
            tar.addfile(member, io.BytesIO(data))


def sums(folder, *names):
    (folder / "SHA256SUMS").write_bytes("".join(f"{digest((folder / name).read_bytes())}  {name}\n" for name in names).encode())


@unittest.skipIf(os.name == "nt", "runs the packed program")
class Catalog(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ("pilot", "runtime", "caddy"):
            (self.root / name).mkdir()
        self.pack_pilot()
        self.source = {"Cargo.toml": b'[workspace]\nmembers = []\n\n[workspace.package]\nversion = "0.1.0-alpha.28"\n',
                       "images/manifest.json": json.dumps({"firecracker": {"url": "https://example.test/f.tgz", "sha256": "a" * 64}}).encode(),
                       "install/install.sh": b"installer", "install/datacenter-guard.sh": b"guard",
                       "install/datacenter-hosted.sh": b"proxy", "profiles/agent.json": json.dumps(AGENT).encode()}
        self.pack_source()
        (self.root / "runtime/rootfs").write_bytes(b"rootfs")
        sums(self.root / "runtime", "rootfs")
        (self.root / "caddy/caddy_2.11.9_linux_amd64.tar.gz").write_bytes(b"caddy")
        patched = mock.patch.dict(generator.CADDY, archive_sha256=digest(b"caddy"))
        patched.start()
        self.addCleanup(patched.stop)

    def pack_pilot(self, says="0.1.0-alpha.17", mode=0o755):
        folder = self.root / "pilot"
        archive(folder / generator.PILOT, {"pilot-linux-x86_64/pilot": (f"#!/bin/sh\necho pilot {says}\n".encode(), mode)})
        sums(folder, generator.PILOT)

    def pack_source(self, prefix=""):
        archive(self.root / "runtime" / generator.SOURCE, {name: (data, 0o644) for name, data in self.source.items()}, prefix)

    def run_generator(self, **changed):
        output = self.root / generator.NAME
        arguments = {"pilot": self.root / "pilot", "runtime": self.root / "runtime", "caddy": self.root / "caddy",
                     "pilot-tag": TAG, "runtime-tag": RUNTIME, "ca": "staging", "output": output} | changed
        text = io.StringIO()
        with mock.patch.object(sys, "argv", ["generator", *(f"--{name}={value}" for name, value in arguments.items() if value)]), \
                contextlib.redirect_stdout(text), contextlib.redirect_stderr(io.StringIO()):
            generator.main()
        return output.read_bytes(), dict(line.split("=", 1) for line in text.getvalue().splitlines())

    def refused(self, reason, **changed):
        with self.assertRaises(SystemExit) as stopped:
            self.run_generator(**changed)
        self.assertIn(reason, str(stopped.exception.code))
        self.assertFalse((self.root / generator.NAME).exists())

    def test_names_the_files_it_was_given(self):
        data, settings = self.run_generator()
        body = json.loads(data)
        packed = digest((self.root / "pilot" / generator.PILOT).read_bytes())
        self.assertEqual(body["pilot"], {"tag": TAG, "archive_sha256": packed})
        self.assertEqual(body["runtime"], {
            "tag": RUNTIME, "installer_sha256": digest(b"installer"),
            "checksums_sha256": digest((self.root / "runtime/SHA256SUMS").read_bytes()),
            "source_archive_sha256": digest((self.root / "runtime" / generator.SOURCE).read_bytes())})
        self.assertEqual((body["guard_sha256"], body["proxy_sha256"]), (digest(b"guard"), digest(b"proxy")))
        for field, mode in (("profiles", "internet"), ("profiles_off", "deny_by_default")):
            raw = base64.urlsafe_b64decode(body[field + "_bytes"] + "==")
            self.assertEqual(digest(raw), body[field + "_sha256"])
            self.assertEqual(json.loads(raw), [AGENT | {"egress": {"mode": mode, "allowlist": []}}])
        self.assertEqual(body["managed_address"]["ca_directory"], "https://acme-staging-v02.api.letsencrypt.org/directory")
        self.assertEqual(body["managed_address"]["ca_root_pem"].count("BEGIN CERTIFICATE"), 5)
        self.assertEqual(settings["PPR_DATACENTER_INSTALL_CATALOG_SHA256"], digest(data))
        self.assertEqual(settings["PPR_DATACENTER_PILOT_ARCHIVE_SHA256"], packed)
        self.assertEqual(settings["PPR_DATACENTER_INSTALL_CATALOG_URL"],
                         f"https://github.com/Lasdw6/paperplanes-pilot/releases/download/{TAG}/{generator.NAME}")
        release = json.loads(settings["PPR_DATACENTER_INSTALL_RELEASE_JSON"])
        self.assertEqual(release, {name: body[name] for name in release})
        (self.root / generator.NAME).unlink()
        self.assertEqual(self.run_generator()[0], data)

    def test_the_certificate_authority_has_to_be_chosen(self):
        with self.assertRaises(SystemExit) as stopped:
            self.run_generator(ca=None)
        self.assertEqual(stopped.exception.code, 2)
        body = json.loads(self.run_generator(ca="production")[0])
        self.assertEqual(body["managed_address"]["ca_directory"], "https://acme-v02.api.letsencrypt.org/directory")
        self.assertEqual(body["managed_address"]["ca_root_pem"].count("BEGIN CERTIFICATE"), 2)
        (self.root / generator.NAME).unlink()
        with mock.patch.object(generator, "ROOTS", generator.ROOTS[:1]):
            self.refused("a root certificate is missing or changed")

    def test_refuses_files_that_do_not_belong_together(self):
        self.refused("not a release tag", **{"pilot-tag": "latest"})
        self.refused("not v0.1.0-alpha.18", **{"pilot-tag": "v0.1.0-alpha.18"})
        self.refused("is not the source of", **{"runtime-tag": "v0.1.0-alpha.27"})
        self.pack_pilot(mode=0o700)
        self.refused("mode 0755")
        self.pack_pilot()
        with open(self.root / "pilot" / generator.PILOT, "ab") as file:
            file.write(b"changed")
        self.refused("does not match SHA256SUMS")
        self.pack_pilot()
        (self.root / "runtime/rootfs").write_bytes(b"changed")
        self.refused("rootfs does not match SHA256SUMS")
        (self.root / "runtime/rootfs").write_bytes(b"rootfs")
        (self.root / "caddy/caddy_2.11.9_linux_amd64.tar.gz").write_bytes(b"changed")
        self.refused("not the reviewed one")

    def test_refuses_an_incomplete_runtime_release(self):
        (self.root / "runtime/rootfs").unlink()
        self.refused("rootfs is missing")
        (self.root / "runtime/rootfs").write_bytes(b"rootfs")
        # A folder around the files would hide them from Pilot.
        self.pack_source("Paperplanes/")
        self.refused("is missing from " + generator.SOURCE)
        (self.root / "runtime" / generator.SOURCE).unlink()
        self.refused(generator.SOURCE + " is missing")

    def test_keeps_an_existing_catalog(self):
        self.run_generator()
        with self.assertRaises(SystemExit) as stopped:
            self.run_generator()
        self.assertIn("exists", str(stopped.exception.code))


if __name__ == "__main__":
    unittest.main()
