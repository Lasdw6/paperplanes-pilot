import hashlib
import json
import os
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from aws_guard import GuardDenied
from backup_cleanup import (BINARY, CACHE_DIRECTORY, EMPTY, METADATA_LIMIT, PREVIEW_LIMIT, RUN_SECONDS,
                            cleanup_scope, command as run_command, main as cleanup_main, record_backlog, run_cleanup)
from fleet_gate import STATE, write
from guided_backup import CLEANUP_RUNTIME_COMMIT
from render_provisioner import download_cleanup_binary


class BackupCleanupTests(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.cache = Path(scratch) / "persistent-cleanup-cache"
        self.enterContext(patch("backup_cleanup.CACHE_DIRECTORY", self.cache))
        self.settings = {
            "bucket": "backup-fixture", "account": "test-account", "region": "us-east-2", "manager": "manager-fixture",
            "role": "arn:aws:iam::123456789012:role/backup-cleanup",
        }
        self.versioning = Mock(return_value=False)
        self.preview = {
            "version": 1, "bucket": self.settings["bucket"], "prefix": "paperplanes/hosted/test-account/v1/",
            "policy": {"retention_days": 7, "tiered_retention": True},
            "observed_at_ms": 0, "objects": [{"private": "never included in the customer events"}],
            "totals": {"bytes": 999, "snapshots": 1, "chunks": 4, "self_test_objects": 2},
            "safety_stop": None,
        }

    def write_preview(self, output, **updates):
        output.write_text(json.dumps(self.preview | updates, separators=(",", ":")), encoding="ascii")

    def write_result(self, output, status, reason, deleted=EMPTY, **fields):
        output.write_text(json.dumps({"status": status, "reason": reason, "deleted": deleted,
                                      "remaining": EMPTY, "skipped": EMPTY, **fields}), encoding="ascii")

    def test_uses_exact_preview_and_shared_time_budget(self):
        called = []
        now = 12
        events = []

        def command(args, env, output, timeout):
            nonlocal now
            called.append(args)
            self.assertEqual(env["PP_BACKUP_BUCKET"], self.settings["bucket"])
            self.assertEqual(env["PP_BACKUP_RETENTION_DAYS"], "7")
            self.assertEqual(env["PP_BACKUP_TIERED_RETENTION"], "1")
            self.assertNotIn("AWS_ACCESS_KEY_ID", env)
            self.assertIn(self.settings["role"], Path(env["AWS_CONFIG_FILE"]).read_text())
            if "--apply" not in args:
                self.assertEqual(timeout, 1775)
                self.assertEqual(args, [str(BINARY), "backup-gc", "--retain-days", "7", "--tiered-retention"])
                now += 15
                self.write_preview(output)
            else:
                self.assertEqual(timeout, 1760)
                self.assertEqual(events, [self.preview["totals"]])
                apply = [str(BINARY), "backup-gc", "--apply", "--host-id", "manager-fixture"]
                self.assertEqual(args[:len(apply)], apply)
                self.assertEqual(args[-4:], ["--lock-seconds", "60", "--max-run-seconds", "1700"])
                saved = Path(args[args.index("--preview") + 1])
                self.assertEqual(json.loads(saved.read_text()), self.preview)
                self.assertNotIn("--retain-days", args)
                self.assertNotIn("--tiered-retention", args)
                output.write_text(json.dumps({"status": "complete", "reason": None, "deleted": self.preview["totals"],
                                              "remaining": {"bytes": 80, "snapshots": 1, "chunks": 0, "self_test_objects": 0},
                                              "skipped": EMPTY}))
            return 0

        result = run_cleanup(self.settings, events.append, command=command, versioning=self.versioning, clock=lambda: now)
        self.assertEqual(len(called), 2)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["remaining"]["bytes"], 80)
        self.assertEqual(result["deleted"]["bytes"], 999)
        self.assertEqual(result["deleted"]["self_test_objects"], 2)
        self.assertNotIn("never included", json.dumps(result))

    def test_preview_killed_by_signal_is_reported_as_interrupted(self):
        def killed(args, env, output, _timeout):
            self.assertNotIn("--apply", args)
            self.assertEqual(Path(env["TMPDIR"]), output.parent.parent)
            output.touch()
            return -signal.SIGKILL

        result = run_cleanup(self.settings, Mock(), command=killed, versioning=self.versioning)
        self.assertEqual((result["status"], result["reason"]), ("cancelled", "interrupted"))
        self.assertEqual(result["deleted"], EMPTY)

    def test_safety_stop_and_wrong_namespace_never_apply(self):
        for updates, status, reason in [
            ({"safety_stop": "last_live_snapshot"}, "safety_stop", "last_live_snapshot"),
            ({"safety_stop": "more_than_half_of_bytes"}, "safety_stop", "more_than_half_of_bytes"),
            ({"safety_stop": "retention_policy_changed"}, "safety_stop", "retention_policy_changed"),
            ({"bucket": "different-fixture"}, "invalid_preview", "invalid_preview"),
            ({"prefix": "paperplanes/hosted/different-fixture/v1/"}, "invalid_preview", "invalid_preview"),
            ({"version": 2}, "invalid_preview", "invalid_preview"),
            ({"policy": {"retention_days": 6, "tiered_retention": True}}, "invalid_preview", "invalid_preview"),
            ({"policy": {"retention_days": 7, "tiered_retention": False}}, "invalid_preview", "invalid_preview"),
            ({"safety_stop": "new_runtime_reason"}, "unconfirmed", "unrecognized_result"),
        ]:
            with self.subTest(updates=updates):
                def preview(args, _env, output, _timeout):
                    self.assertNotIn("--apply", args)
                    self.write_preview(output, **updates)
                    return 0

                audit = Mock()
                result = run_cleanup(self.settings, audit, command=preview, versioning=self.versioning)
                self.assertEqual((result["status"], result["reason"]), (status, reason))
                self.assertEqual(result["deleted"], EMPTY)
                audit.assert_not_called()

    def test_replacement_manager_previews_without_deleting(self):
        def preview(args, _env, output, _timeout):
            self.assertNotIn("--apply", args)
            self.write_preview(output, more_remaining=True)
            return 0

        command = Mock(side_effect=preview)
        result = run_cleanup(self.settings, Mock(), command=command, versioning=self.versioning, preview_only=True)
        self.assertEqual((result["status"], result["deleted"]), ("preview_ready", EMPTY))
        command.assert_called_once()

    def test_daily_cleanup_passes_every_safe_preview_in_a_month(self):
        audit = Mock()
        for day in range(30):
            with self.subTest(day=day):
                def daily(args, env, output, _timeout):
                    self.assertNotIn("--override-preview-digest", args)
                    self.assertEqual(Path(env["PP_BACKUP_DATA_DIR"]), self.cache)
                    if "--apply" not in args:
                        marker = self.cache / "cache-fixture"
                        if day == 0:
                            marker.write_text("persistent", encoding="ascii")
                        self.assertEqual(marker.read_text(encoding="ascii"), "persistent")
                        self.write_preview(output, observed_at_ms=86_400_000 * day)
                    else:
                        self.write_result(output, "complete", None, self.preview["totals"])
                    return 0

                result = run_cleanup(self.settings, audit, command=daily, versioning=self.versioning)
                self.assertEqual(result["status"], "complete")
                self.assertEqual(result["deleted"], self.preview["totals"])
        self.assertEqual(audit.call_count, 30)

    def test_daily_cleanup_can_check_thirty_one_distinct_rounds(self):
        applied = []
        previews = []
        now = 1

        def command(args, _env, output, timeout):
            nonlocal now
            self.assertEqual(timeout, RUN_SECONDS + 1 - now - 25)
            self.assertNotIn("--override-preview-digest", args)
            now += 2
            if "--apply" not in args:
                self.write_preview(output, observed_at_ms=now, more_remaining=len(applied) < 30)
                previews.append(output)
            else:
                saved = Path(args[args.index("--preview") + 1])
                self.assertEqual(saved, previews[-1])
                applied.append(json.loads(saved.read_text())["observed_at_ms"])
                self.write_result(output, "complete", None, self.preview["totals"], more_remaining=len(applied) < 31)
            return 0

        audit = Mock()
        result = run_cleanup(self.settings, audit, command=command, versioning=self.versioning, clock=lambda: now)
        self.assertEqual(len(set(applied)), 31)
        self.assertEqual(len(set(previews)), 31)
        self.assertEqual(self.versioning.call_count, 31)
        self.assertEqual(audit.call_count, 31)
        self.assertEqual(result["status"], "complete")
        self.assertFalse(result["more_remaining"])
        self.assertEqual(result["deleted"]["bytes"], 31 * 999)

    def test_daily_cleanup_reports_backlog_at_deadline_or_without_progress(self):
        for deleted, duration in [(EMPTY, 0), (self.preview["totals"], RUN_SECONDS)]:
            with self.subTest(deleted=deleted, duration=duration):
                now = 10
                calls = []

                def command(args, _env, output, _timeout):
                    nonlocal now
                    calls.append(args)
                    if "--apply" not in args:
                        self.write_preview(output, more_remaining=True)
                    else:
                        now += duration
                        self.write_result(output, "complete", None, deleted, more_remaining=True)
                    return 0

                result = run_cleanup(self.settings, Mock(), command=command, versioning=self.versioning, clock=lambda: now)
                self.assertEqual(len(calls), 2)
                self.assertEqual(result["status"], "complete")
                self.assertTrue(result["more_remaining"])

    def test_a_later_safety_stop_prevents_another_apply(self):
        calls = []

        def command(args, _env, output, _timeout):
            calls.append(args)
            if len(calls) == 1:
                self.write_preview(output, more_remaining=True)
            elif len(calls) == 2:
                self.write_result(output, "complete", None, self.preview["totals"], more_remaining=True)
            else:
                self.assertNotIn("--apply", args)
                self.write_preview(output, safety_stop="last_live_snapshot", more_remaining=True)
            return 0

        result = run_cleanup(self.settings, Mock(), command=command, versioning=self.versioning)
        self.assertEqual(len(calls), 3)
        self.assertEqual((result["status"], result["reason"]), ("safety_stop", "last_live_snapshot"))
        self.assertEqual(result["deleted"], self.preview["totals"])
        self.assertTrue(result["more_remaining"])

    def test_backlog_counts_days_once_and_resets_after_a_completed_scan(self):
        path = self.cache.parent / "backlog.json"
        pending = {"status": "complete", "more_remaining": True}
        day = 21_000
        for offset, expected in [(0, 1), (0, 1), (1, 2), (2, 3), (4, 1)]:
            self.assertEqual(record_backlog(path, self.settings, pending, wall_clock=lambda: (day + offset) * 86_400), expected)
        empty = {"status": "complete", "more_remaining": False}
        self.assertEqual(record_backlog(path, self.settings, empty, wall_clock=lambda: (day + 4) * 86_400), 0)
        self.assertEqual(record_backlog(path, self.settings, pending, wall_clock=lambda: (day + 5) * 86_400), 1)

    def test_a_later_versioning_check_blocks_cleanup_and_preserves_known_backlog(self):
        def command(args, _env, output, _timeout):
            if "--apply" not in args:
                self.write_preview(output, more_remaining=True)
            else:
                self.write_result(output, "complete", None, self.preview["totals"], more_remaining=True)
            return 0

        runtime = Mock(side_effect=command)
        self.versioning.side_effect = [False, True]
        result = run_cleanup(self.settings, Mock(), command=runtime, versioning=self.versioning)
        self.assertEqual(runtime.call_count, 2)
        self.assertEqual((result["status"], result["reason"]), ("storage_error", "versioned_bucket"))
        self.assertEqual(result["deleted"], self.preview["totals"])
        self.assertTrue(result["more_remaining"])

    def test_audit_failure_in_a_later_round_preserves_confirmed_deletions(self):
        def command(args, _env, output, _timeout):
            if "--apply" not in args:
                self.write_preview(output, more_remaining=True)
            else:
                self.write_result(output, "complete", None, self.preview["totals"], more_remaining=True)
            return 0

        runtime = Mock(side_effect=command)
        audit = Mock(side_effect=[None, GuardDenied("audit_unavailable", "fixture")])
        result = run_cleanup(self.settings, audit, command=runtime, versioning=self.versioning)
        self.assertEqual(runtime.call_count, 3)
        self.assertEqual((result["status"], result["reason"]), ("storage_error", "audit_unavailable"))
        self.assertEqual(result["deleted"], self.preview["totals"])
        self.assertTrue(result["more_remaining"])

    @unittest.skipUnless(os.name == "posix", "requires POSIX directory permissions")
    def test_rejects_a_shared_cache_directory(self):
        self.assertEqual(CACHE_DIRECTORY, STATE / "private" / "backup-cleanup-cache")
        self.cache.mkdir()
        self.cache.chmod(0o755)
        command = Mock()
        result = run_cleanup(self.settings, Mock(), command=command, versioning=self.versioning)
        self.assertEqual((result["status"], result["reason"]), ("storage_error", "storage_unavailable"))
        command.assert_not_called()

    def test_metadata_reader_does_not_decode_the_large_objects_array(self):
        self.preview["objects"] *= 2 * METADATA_LIMIT // len(json.dumps(self.preview["objects"]))
        original_decode = json.loads
        def decode(data):
            self.assertLess(len(data), METADATA_LIMIT)
            return original_decode(data)

        def command(args, _env, output, _timeout):
            if "--apply" not in args:
                self.write_preview(output)
                self.assertGreater(output.stat().st_size, METADATA_LIMIT)
            else:
                preview = Path(args[args.index("--preview") + 1])
                self.assertGreater(preview.stat().st_size, METADATA_LIMIT)
                self.write_result(output, "complete", None)
            return 0

        with patch("backup_cleanup.json.loads", side_effect=decode):
            result = run_cleanup(self.settings, Mock(), command=command, versioning=self.versioning)
        self.assertEqual(result["status"], "complete")

    def test_oversized_preview_stops_before_parsing_or_applying(self):
        def oversized(args, _env, output, _timeout):
            self.assertNotIn("--apply", args)
            with output.open("wb") as file:
                file.truncate(PREVIEW_LIMIT + 1)
            return 0

        audit = Mock()
        result = run_cleanup(self.settings, audit, command=oversized, versioning=self.versioning)
        self.assertEqual((result["status"], result["reason"]), ("invalid_preview", "preview_too_large"))
        self.assertEqual(result["deleted"], EMPTY)
        audit.assert_not_called()

    def test_reads_structured_failed_preview_and_fails_closed_on_future_reason(self):
        for code, status, reason, expected in [
            (1, "storage_error", "storage_unavailable", ("storage_error", "storage_unavailable")),
            (2, "invalid_preview", "preview_too_large", ("invalid_preview", "preview_too_large")),
            (2, "invalid_preview", "preview_digest_mismatch", ("invalid_preview", "preview_digest_mismatch")),
            (2, "invalid_preview", "new_runtime_reason", ("unconfirmed", "unrecognized_result")),
            (3, "safety_stop", "retention_policy_changed", ("safety_stop", "retention_policy_changed")),
        ]:
            with self.subTest(reason=reason):
                def failed(args, _env, output, _timeout):
                    self.assertNotIn("--apply", args)
                    self.write_result(output, status, reason)
                    return code

                audit = Mock()
                result = run_cleanup(self.settings, audit, command=failed, versioning=self.versioning)
                self.assertEqual((result["status"], result["reason"]), expected)
                audit.assert_not_called()

    def test_apply_retention_change_is_reported_without_an_override(self):
        def changed(args, _env, output, _timeout):
            self.assertNotIn("--override-preview-digest", args)
            if "--apply" not in args:
                self.write_preview(output)
                return 0
            self.write_result(output, "safety_stop", "retention_policy_changed")
            return 3

        audit = Mock()
        result = run_cleanup(self.settings, audit, command=changed, versioning=self.versioning)
        self.assertEqual((result["status"], result["reason"]), ("safety_stop", "retention_policy_changed"))
        self.assertEqual(result["deleted"], EMPTY)
        audit.assert_called_once_with(self.preview["totals"])

    def test_unknown_reason_on_success_exit_is_unconfirmed(self):
        def newer_runtime(args, _env, output, _timeout):
            if "--apply" not in args:
                self.write_preview(output)
            else:
                self.write_result(output, "complete", "new_runtime_reason")
            return 0

        result = run_cleanup(self.settings, Mock(), command=newer_runtime, versioning=self.versioning)
        self.assertEqual((result["status"], result["reason"]), ("unconfirmed", "unrecognized_result"))
        self.assertIsNone(result["deleted"])

    def test_apply_timeout_and_crash_leave_deletion_count_unknown(self):
        for failure in ("timeout", "crash", "missing result"):
            with self.subTest(failure=failure):
                def runtime(args, _env, output, timeout):
                    if "--apply" not in args:
                        self.write_preview(output)
                        return 0
                    if failure == "timeout":
                        raise subprocess.TimeoutExpired(args, timeout)
                    if failure == "crash":
                        output.write_text("{", encoding="ascii")
                        return -9
                    return 1

                result = run_cleanup(self.settings, Mock(), command=runtime, versioning=self.versioning)
                self.assertEqual((result["status"], result["reason"]), ("unconfirmed", "unconfirmed_delete"))
                self.assertIsNone(result["deleted"])

    def test_apply_reports_confirmed_deletions_on_graceful_cancel(self):
        def runtime(args, _env, output, _timeout):
            if "--apply" not in args:
                self.write_preview(output)
                return 0
            self.write_result(output, "cancelled", "interrupted", self.preview["totals"])
            return 6

        result = run_cleanup(self.settings, Mock(), command=runtime, versioning=self.versioning)
        self.assertEqual((result["status"], result["reason"]), ("cancelled", "interrupted"))
        self.assertEqual(result["deleted"], self.preview["totals"])

    def test_inventory_timeout_preserves_the_runtime_confirmed_counts(self):
        def runtime(args, _env, output, _timeout):
            if "--apply" not in args:
                self.write_preview(output)
                return 0
            self.write_result(output, "time_limit", "inventory_scan_timeout", self.preview["totals"])
            return 5

        result = run_cleanup(self.settings, Mock(), command=runtime, versioning=self.versioning)
        self.assertEqual((result["status"], result["reason"]), ("time_limit", "inventory_scan_timeout"))
        self.assertEqual(result["deleted"], self.preview["totals"])

    def test_command_gives_runtime_time_to_release_the_lock_before_killing(self):
        binary = [str(BINARY), "backup-gc"]
        timeout = subprocess.TimeoutExpired(binary, 60)
        with patch("backup_cleanup.subprocess.Popen") as spawn:
            process = spawn.return_value
            process.wait.side_effect = [timeout, 6]
            self.assertEqual(run_command(binary, {}, self.cache.parent / "graceful.json", 60), 6)
            process.terminate.assert_called_once_with()
            process.wait.assert_called_with(timeout=25)
            process.kill.assert_not_called()
            process.reset_mock()
            process.wait.side_effect = [timeout, subprocess.TimeoutExpired(binary, 25), -9]
            with self.assertRaises(subprocess.TimeoutExpired):
                run_command(binary, {}, self.cache.parent / "killed.json", 60)
            process.terminate.assert_called_once_with()
            process.kill.assert_called_once_with()

    def test_local_safety_stop_refuses_an_apply_lease_even_without_console_state(self):
        stop_path = self.cache.parent / "cleanup-stop.json"
        context = {"operation_id": "operation", "manifest_sha256": "a" * 64, "instance_id": "i-fixture"}
        report = {"status": "safety_stop", "reason": "more_than_half_of_bytes", "deleted": EMPTY}
        gate = {"backup_cleanup": self.settings, "account_id": self.settings["account"], "host_id": "fixture", "passkeys": "fixture"}
        with patch("backup_cleanup.STOP_PATH", stop_path), patch("backup_cleanup.REVIEW_DIRECTORY", stop_path.parent / "review"), patch("backup_cleanup.protected",
                side_effect=lambda path: json.dumps(gate if "fleet-gate" in path else {})), \
                patch("backup_cleanup.cleanup_scope", return_value=context), patch("backup_cleanup.run_cleanup", return_value=report) as cleanup, \
                patch("backup_cleanup.record_backlog", return_value=0), patch("backup_cleanup.AwsGuard"), \
                patch("backup_cleanup.Host") as host:
            host.return_value.console_request.side_effect = lambda action, *_args, **kwargs: {
                "lease_id": kwargs["lease_id"], "preview_only": False,
            }
            cleanup_main()
            self.assertEqual(json.loads(stop_path.read_text()), {"account": self.settings["account"],
                              "bucket": self.settings["bucket"], "reason": "more_than_half_of_bytes"})
            self.assertEqual(host.return_value.console_request.call_args_list[-1].kwargs["result"], report)
            host.reset_mock()
            cleanup.reset_mock()
            with patch("backup_cleanup.time.monotonic", return_value=3 * 86400):
                cleanup_main()
            self.assertTrue(host.return_value.console_request.call_args.kwargs["recover_review"])
            cleanup.assert_not_called()

    def test_refuses_a_console_lease_for_another_manager(self):
        context = {"operation_id": "operation", "manifest_sha256": "a" * 64, "instance_id": "i-fixture"}
        gate = {"backup_cleanup": self.settings, "account_id": self.settings["account"], "host_id": "fixture", "passkeys": "fixture"}
        result = {"status": "complete", "reason": None, "deleted": EMPTY}
        with patch("backup_cleanup.STOP_PATH", self.cache.parent / "no-cleanup-stop.json"), \
                patch("backup_cleanup.REVIEW_DIRECTORY", self.cache.parent / "review"), \
                patch("backup_cleanup.protected", side_effect=lambda path: json.dumps(gate if "fleet-gate" in path else {})), \
                patch("backup_cleanup.cleanup_scope", return_value=context), \
                patch("backup_cleanup.run_cleanup", return_value=result) as cleanup, \
                patch("backup_cleanup.record_backlog", return_value=0), patch("backup_cleanup.AwsGuard"), \
                patch("backup_cleanup.Host") as host:
            host.return_value.console_request.return_value = {"lease_id": "another-lease"}
            cleanup_main()
            host.return_value.console_request.assert_called_once()
            cleanup.assert_not_called()

    def test_only_explicit_apply_permission_can_launch_deletion(self):
        context = {"operation_id": "operation", "manifest_sha256": "a" * 64, "instance_id": "i-fixture"}
        gate = {"backup_cleanup": self.settings, "account_id": self.settings["account"], "host_id": "fixture", "passkeys": "fixture"}
        result = {"status": "preview_ready", "reason": None, "deleted": EMPTY}
        fixture = Path(__file__).parent / "fixtures" / "backup_cleanup_lease.json"
        cases = json.loads(fixture.read_text())
        stop = self.cache.parent / "no-cleanup-stop.json"
        with patch("backup_cleanup.STOP_PATH", stop), patch("backup_cleanup.REVIEW_DIRECTORY", stop.parent / "review"), \
                patch("backup_cleanup.protected", side_effect=lambda path: json.dumps(gate if "fleet-gate" in path else {})), \
                patch("backup_cleanup.cleanup_scope", return_value=context), \
                patch("backup_cleanup.run_cleanup", return_value=result) as cleanup, \
                patch("backup_cleanup.record_backlog", return_value=0), patch("backup_cleanup.AwsGuard"), \
                patch("backup_cleanup.Host") as host:
            for name, response in cases.items():
                with self.subTest(name=name):
                    stop.unlink(missing_ok=True)
                    cleanup.reset_mock()
                    host.return_value.console_request.side_effect = lambda action, *_args, **fields: {
                        "lease_id": fields["lease_id"], **response,
                    }
                    cleanup_main()
                    if name == "no_lease":
                        cleanup.assert_not_called()
                    else:
                        self.assertIs(cleanup.call_args.kwargs["preview_only"], name != "apply")

    def test_never_applies_without_customer_audit(self):
        def preview(args, _env, output, _timeout):
            self.assertNotIn("--apply", args)
            self.write_preview(output)
            return 0

        audit = Mock(side_effect=GuardDenied("audit_unavailable", "fixture"))
        with self.assertRaises(GuardDenied):
            run_cleanup(self.settings, audit, command=preview, versioning=self.versioning)

    def test_does_not_apply_after_preview_deadline(self):
        now = 12

        def preview(args, _env, output, _timeout):
            nonlocal now
            self.assertNotIn("--apply", args)
            now += RUN_SECONDS - 80
            self.write_preview(output)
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
            handoff = {**scope, "operation_id": operation.name, "manifest_sha256": digest,
                       "pilot_host_id": gate["host_id"], "host": {"instance_id": "i-fixture"}}
            write(operation / "handoff.json", handoff)
            write(base / "progress.json", {"operation_id": operation.name, "phase": "verified"})
            self.assertEqual(cleanup_scope(gate, base)["manifest_sha256"], digest)
            write(operation / "dispatch.json", "incorrect")
            self.assertIsNone(cleanup_scope(gate, base))
            write(operation / "dispatch.json", digest)
            for key in ("account_id", "region", "pilot_host_id", "operation_id", "manifest_sha256"):
                with self.subTest(wrong=key):
                    write(operation / "handoff.json", handoff | {key: "wrong"})
                    self.assertIsNone(cleanup_scope(gate, base))
            write(operation / "handoff.json", handoff)
            write(operation / "verify-progress.json", {"smoke": False})
            self.assertIsNone(cleanup_scope(gate, base))
            write(operation / "verify-progress.json", {"smoke": True})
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

    def test_the_example_pins_name_one_complete_runtime_release(self):
        pins = json.loads((Path(__file__).parent / "release-pins.capacity.example.json").read_bytes())["deployment"]
        self.assertEqual(pins["runtime"]["commit"], CLEANUP_RUNTIME_COMMIT)
        self.assertRegex(pins["runtime"]["commit"], r"\A[a-f0-9]{40}\Z")
        self.assertRegex(pins["runtime"]["checksums_sha256"], r"\A[a-f0-9]{64}\Z")
        for field in ("build_digest", "profile_revision"):
            self.assertRegex(pins[field], r"\Asha256:[a-f0-9]{64}\Z")
