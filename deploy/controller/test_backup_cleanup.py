import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from aws_guard import GuardDenied
from backup_cleanup import BINARY, EMPTY, cleanup_scope, run_cleanup
from fleet_gate import write
from guided_backup import CLEANUP_RUNTIME_COMMIT
from render_provisioner import download_cleanup_binary


class BackupCleanupTests(unittest.TestCase):
    def setUp(self):
        self.settings = {
            "bucket": "backup-fixture", "account": "test-account", "region": "us-east-2", "manager": "manager-fixture",
            "role": "arn:aws:iam::123456789012:role/backup-cleanup",
        }
        self.versioning = Mock(return_value=False)
        self.preview = {
            "version": 1, "bucket": self.settings["bucket"], "prefix": "paperplanes/hosted/test-account/v1/",
            "policy": {"retention_days": 7, "tiered_retention": False},
            "safety_stop": None, "totals": {"bytes": 999, "snapshots": 1, "chunks": 4, "self_test_objects": 2},
            "objects": [{"private": "never included in the customer events"}],
        }

    def test_uses_exact_preview_and_shared_time_budget(self):
        called = []
        now = 12
        events = []

        def command(args, env, output, timeout):
            nonlocal now
            called.append(args)
            self.assertEqual(env["PP_BACKUP_BUCKET"], self.settings["bucket"])
            self.assertNotIn("AWS_ACCESS_KEY_ID", env)
            self.assertIn(self.settings["role"], Path(env["AWS_CONFIG_FILE"]).read_text())
            if "--apply" not in args:
                self.assertEqual(timeout, 1800)
                now += 15
                output.write_text(json.dumps(self.preview))
            else:
                self.assertEqual(timeout, 1785)
                self.assertEqual(events, [self.preview["totals"]])
                apply = [str(BINARY), "backup-gc", "--retain-days", "7", "--apply", "--host-id", "manager-fixture"]
                self.assertEqual(args[:len(apply)], apply)
                self.assertEqual(args[-4:], ["--lock-seconds", "60", "--max-run-seconds", "1785"])
                saved = Path(args[args.index("--preview") + 1])
                self.assertEqual(json.loads(saved.read_text()), self.preview)
                output.write_text(json.dumps({"status": "complete", "reason": None, "deleted": self.preview["totals"],
                                              "remaining": EMPTY, "skipped": EMPTY}))
            return 0

        result = run_cleanup(self.settings, events.append, command=command, versioning=self.versioning, clock=lambda: now)
        self.assertEqual(len(called), 2)
        self.assertEqual(result["deleted"]["bytes"], 999)
        self.assertEqual(result["deleted"]["self_test_objects"], 2)
        self.assertNotIn("never included", json.dumps(result))

    def test_safety_stop_and_wrong_namespace_never_apply(self):
        for updates, status, reason in [
            ({"safety_stop": "last_live_snapshot"}, "safety_stop", "last_live_snapshot"),
            ({"safety_stop": "more_than_half_of_bytes"}, "safety_stop", "more_than_half_of_bytes"),
            ({"bucket": "different-fixture"}, "invalid_preview", "invalid_preview"),
        ]:
            with self.subTest(updates=updates):
                def preview(args, _env, output, _timeout):
                    self.assertNotIn("--apply", args)
                    output.write_text(json.dumps(self.preview | updates))
                    return 0

                audit = Mock()
                result = run_cleanup(self.settings, audit, command=preview, versioning=self.versioning)
                self.assertEqual((result["status"], result["reason"]), (status, reason))
                audit.assert_not_called()

    def test_never_applies_without_customer_audit(self):
        def preview(args, _env, output, _timeout):
            self.assertNotIn("--apply", args)
            output.write_text(json.dumps(self.preview))
            return 0

        audit = Mock(side_effect=GuardDenied("audit_unavailable", "fixture"))
        with self.assertRaises(GuardDenied):
            run_cleanup(self.settings, audit, command=preview, versioning=self.versioning)

    def test_does_not_apply_after_preview_deadline(self):
        now = 12

        def preview(args, _env, output, _timeout):
            nonlocal now
            self.assertNotIn("--apply", args)
            now += 1800
            output.write_text(json.dumps(self.preview))
            return 0

        result = run_cleanup(self.settings, Mock(), command=preview, versioning=self.versioning, clock=lambda: now)
        self.assertEqual(result["reason"], "deadline_reached")

    def test_versioned_buckets_keep_objects_and_report_the_reason(self):
        self.versioning.return_value = True
        command = Mock()
        result = run_cleanup(self.settings, Mock(), command=command, versioning=self.versioning)
        self.assertEqual(result["reason"], "versioned_bucket")
        command.assert_not_called()

    def test_requires_current_verified_dispatched_apply(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            operation = base / "private" / "apply-operation"
            operation.mkdir(parents=True)
            scope = {"account_id": "123456789012", "region": "us-east-2"}
            gate = {"host_id": "fixture-host", "deployment": scope}
            exact = '{"action":"apply"}'
            digest = hashlib.sha256(exact.encode()).hexdigest()
            write(operation / "prepared.json", exact)
            write(operation / "dispatch.json", digest)
            write(operation / "verify-progress.json", {"smoke": True})
            write(operation / "handoff.json", {**scope, "operation_id": operation.name, "manifest_sha256": digest,
                                              "pilot_host_id": gate["host_id"], "host": {"instance_id": "i-fixture"}})
            write(base / "progress.json", {"operation_id": operation.name, "phase": "verified"})
            self.assertEqual(cleanup_scope(gate, base)["manifest_sha256"], digest)
            write(operation / "dispatch.json", "incorrect")
            self.assertIsNone(cleanup_scope(gate, base))
            write(base / "progress.json", {"operation_id": operation.name, "phase": "destroying"})
            self.assertIsNone(cleanup_scope(gate, base))

    def test_release_checksum_and_exact_commit_are_required(self):
        binary = b"\x7fELFfixture"
        digest = hashlib.sha256(binary).hexdigest()
        sums = f"{digest}  paperplanes\n".encode()
        pin = {"commit": CLEANUP_RUNTIME_COMMIT, "checksums_sha256": hashlib.sha256(sums).hexdigest(), "tag": "v0.1.0"}
        pins = {"sandbox_backups": True, "deployment": {"runtime": pin}}
        with patch("render_provisioner.build_opener") as opener:
            opened = opener.return_value.open.return_value.__enter__.return_value
            opened.read.side_effect = [sums, binary]
            self.assertEqual(download_cleanup_binary(pins), (binary, digest))
            opened.read.side_effect = [sums, b"\x7fELFwrong"]
            with self.assertRaisesRegex(ValueError, "differs"):
                download_cleanup_binary(pins)
        pin["commit"] = "a" * 40
        with self.assertRaisesRegex(ValueError, "reviewed runtime"):
            download_cleanup_binary(pins)
