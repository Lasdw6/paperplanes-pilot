import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import render_provisioner
from render_provisioner import check_public_tag


TAG = "v0.1.0-alpha.21"
COMMIT = "c" * 40
OLD = "d" * 40


def listing(commit, peeled=None):
    lines = [f"{commit}\trefs/tags/{TAG}"] + ([f"{peeled}\trefs/tags/{TAG}^{{}}"] if peeled else [])
    return "\n".join(lines) + "\n"


class RuntimeTagTests(unittest.TestCase):
    def check(self, output):
        with patch("render_provisioner.subprocess.check_output", return_value=output) as run:
            check_public_tag(TAG, COMMIT)
        return run

    def test_accepts_lightweight_and_annotated_tags(self):
        run = self.check(listing(COMMIT))
        self.assertIn("https://github.com/Lasdw6/Paperplanes.git", run.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.check(listing(OLD, COMMIT))

    def test_refuses_moved_missing_and_unreadable_tags(self):
        for output, message in ((listing(OLD), f"is {OLD}, not the pinned commit {COMMIT}"),
                                (listing(COMMIT, OLD), f"is {OLD}, not the pinned commit"),
                                ("", "does not exist")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.check(output)
        for error in (subprocess.CalledProcessError(128, "git"), subprocess.TimeoutExpired("git", 60), OSError()):
            with (self.subTest(error=error), patch("render_provisioner.subprocess.check_output", side_effect=error),
                  self.assertRaisesRegex(ValueError, "could not read the public runtime tag")):
                check_public_tag(TAG, COMMIT)

    def test_renderer_stops_before_it_builds_anything(self):
        sha = "a" * 64
        pins = {
            "pilot_artifact": {"version": "v0.1.0-alpha.10", "bytes": 1, "sha256": sha},
            "starter_profile": {"resources": dict.fromkeys(("slots", "cpu_millis", "memory_bytes", "disk_bytes"), 1)},
            "deployment": {
                "runtime": {"tag": TAG, "commit": COMMIT, "checksums_sha256": sha},
                "pilot": {"tag": "v0.1.0-alpha.10", "archive_sha256": sha},
                "profile_revision": "sha256:" + sha, "build_digest": "sha256:" + sha,
            },
        }
        with tempfile.TemporaryDirectory() as scratch:
            path, output = Path(scratch) / "pins.json", Path(scratch) / "output"
            path.write_text(json.dumps(pins))
            arguments = ["render_provisioner.py", "--runtime-tree", scratch, "--runtime-commit", COMMIT,
                         "--release-pins", str(path), "--release-signing-key", "key.der", "--session-plugin-rpm", "plugin.rpm",
                         "--bundle-url", "https://release.example/v2.tar.gz", "--output-dir", str(output)]
            errors = io.StringIO()
            with (patch.object(sys, "argv", arguments), contextlib.redirect_stderr(errors),
                  patch("render_provisioner.release_signing_keys", return_value=["key"]),
                  patch("render_provisioner.subprocess.check_output", return_value=listing(OLD)),
                  patch("render_provisioner.download") as download, self.assertRaises(SystemExit)):
                render_provisioner.main()
            self.assertIn(f"the public runtime tag {TAG} is {OLD}", errors.getvalue())
            download.assert_not_called()
            self.assertFalse(output.exists())

    @unittest.skipUnless(os.environ.get("PPR_TEST_PUBLIC_RUNTIME_TAG"), "TAG=COMMIT and network access required")
    def test_public_tag_matches_the_supplied_commit(self):
        tag, commit = os.environ["PPR_TEST_PUBLIC_RUNTIME_TAG"].split("=")
        check_public_tag(tag, commit)
        with self.assertRaisesRegex(ValueError, "not the pinned commit"):
            check_public_tag(tag, OLD)


if __name__ == "__main__":
    unittest.main()
