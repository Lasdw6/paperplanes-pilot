import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from aws_guard import GuardDenied
from backup_cleanup import EMPTY, expire_review, finish_review, main, process_review, run_cleanup, save_stop, saved_stop
from backup_cleanup_review import ApprovalExpired, PURPOSE, Review, private_directory, review_lock
from fleet_gate import write


CONTRACT = json.loads((Path(__file__).parent / "fixtures" / "backup_cleanup_review.json").read_text())


@unittest.skipUnless(os.name == "posix", "requires the manager's private filesystem")
class CleanupReviewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = self.root / "review"
        private_directory(self.directory)
        self.settings = {"account": "account-fixture", "manager": str(uuid4()), "bucket": "backups-fixture",
                         "aws_account": "123456789012", "region": "us-east-2",
                         "role": "arn:aws:iam::123456789012:role/cleanup-fixture"}
        self.stop = self.root / "cleanup-stop.json"
        self.enterContext(patch("backup_cleanup.STOP_PATH", self.stop))
        write(self.stop, {"bucket": self.settings["bucket"], "account": self.settings["account"], "reason": "retention_policy_changed"})
        self.scope = {"account_id": self.settings["account"], "installation_id": self.settings["manager"],
                      "operation_id": str(uuid4()), "manifest_sha256": "a" * 64, "instance_id": "i-12345678901234567",
                      "host_id": "reviewed-host", "bucket": self.settings["bucket"]}
        self.verified = Mock(side_effect=self.verify)
        self.review = self.manager()
        self.path = self.root / "fixture.json"
        self.prefix = "paperplanes/hosted/account-fixture/v1/"
        self.reason = "retention_policy_changed"
        source = str(uuid4())
        self.entries = [self.entry(source, 500), self.entry(source, 600), self.entry(str(uuid4()), 800)]
        self.totals = {**EMPTY, "snapshots": 3, "bytes": 300}
        document = {"objects": self.entries, "totals": self.totals}
        # The envelope includes the bucket and policy in the actual CLI output.
        document = {"version": 1, "bucket": self.settings["bucket"], "prefix": self.prefix,
                    "policy": {"retention_days": 7, "tiered_retention": True}, **document, "safety_stop": self.reason}
        self.path.write_text(json.dumps(document, separators=(",", ":")))
        self.state = self.review.capture(self.path, self.prefix, self.totals, self.reason)
        self.now = 1_000.0
        self.note = Mock()

    def entry(self, source, timestamp):
        return {"object": {"key": f"{self.prefix}manifests/{source}/{uuid4()}.json", "kind": "snapshot",
                           "bytes": 100, "etag": "fixture", "modified_at_ms": timestamp}, "reason": "retention_schedule"}

    def verify(self, _pilot, operation, flag, path, *, data, timeout):
        self.assertEqual((operation, flag, path, timeout), ("verify-fleet-approval", "--trust", "/local/owner-passkeys", 5))
        if json.loads(data)["assertion"]["signature"] != "valid-owner-fixture":
            raise subprocess.CalledProcessError(1, operation)

    def manager(self):
        review = Review(self.directory, self.scope, "/local/owner-passkeys")
        original = review.decision
        review.decision = lambda state, proof, *, now: original(state, proof, verify=self.verified, now=now)
        return review

    def proof(self, state=None, **updates):
        state = self.state if state is None else state
        document = {**self.scope, "format": PURPOSE, "action": "approve", "decision_id": str(uuid4()),
                    "review_id": state["id"], "preview_sha256": state["digest"], "reason": state["reason"],
                    "issued_at_ms": int(self.now * 1000), "expires_at_ms": int(self.now * 1000) + 10_000, **updates}
        proof = {"manifest": json.dumps(document), "assertion": {"credential_id": "owner", "authenticator_data": "fixture",
                "client_data_json": "fixture", "signature": "valid-owner-fixture"}}
        return document, proof

    def test_keeps_exact_private_bytes_and_only_safe_summary(self):
        self.assertEqual(self.review.preview.read_bytes(), self.path.read_bytes())
        self.assertEqual(self.state["digest"], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(self.review.preview.stat().st_mode & 0o777, 0o400)
        summary = {"backups": 3, "bytes": 300, "sandboxes": 2, "oldest_at_ms": 500, "newest_at_ms": 800}
        self.assertEqual(self.state["summary"], summary)
        self.assertNotIn("manifests/", self.review.state_path.read_text())
        with self.assertRaises(ValueError):
            self.review.capture(self.path, self.prefix, self.totals, self.reason)
        for reason in ("last_live_snapshot", "unconfirmed_delete", "unrecognized_result", "preview_digest_mismatch"):
            self.review.forget()
            with self.assertRaises(ValueError):
                self.review.capture(self.path, self.prefix, self.totals, reason)
            self.assertIsNone(self.review.load())
            self.state = self.review.capture(self.path, self.prefix, self.totals, self.reason)

    def test_manager_requires_exact_scope_review_reason_and_owner_signature(self):
        for name, changed in {"account_id": "other", "installation_id": str(uuid4()), "operation_id": str(uuid4()),
                              "instance_id": "i-1234567890abcdef0", "host_id": "different-host", "bucket": "other-bucket",
                              "manifest_sha256": "c" * 64, "preview_sha256": "f" * 64, "review_id": str(uuid4()),
                              "reason": "more_than_half_of_bytes", "action": "unknown"}.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.review.decision(self.state, self.proof(**{name: changed})[1], now=lambda: self.now)
        self.verified.assert_not_called()
        _, rejected = self.proof()
        rejected["assertion"]["signature"] = "different-credential"
        with self.assertRaises(subprocess.CalledProcessError):
            self.review.decision(self.state, rejected, now=lambda: self.now)

    def test_last_live_snapshot_and_partial_deletion_require_read_only_review(self):
        for reason, partial in (("last_live_snapshot", False), (self.reason, True)):
            with self.subTest(reason=reason):
                self.review.forget()
                events = []

                def invoke(args, _env, output, _timeout):
                    events.append("--apply" in args)
                    if "--apply" not in args:
                        preview = json.loads(self.path.read_text())
                        preview["safety_stop"] = None if partial else reason
                        output.write_text(json.dumps(preview, separators=(",", ":")))
                        return 0
                    output.write_text(json.dumps({"status": "safety_stop", "reason": reason,
                                                  "deleted": self.totals, "remaining": EMPTY, "skipped": EMPTY}))
                    return 3

                with patch("backup_cleanup.CACHE_DIRECTORY", self.root / "cache"):
                    run_cleanup(self.settings, self.note, command=invoke, versioning=lambda *_: False, capture=self.review.capture)
                self.assertEqual(events, [False, True] if partial else [False])
                state = self.review.load()
                self.assertTrue(state["check_only"])
                with self.assertRaises(ValueError):
                    self.review.decision(state, self.proof(state)[1], now=lambda: self.now)
                discard = self.proof(state, action="discard")[1]
                self.assertEqual(self.review.decision(state, discard, now=lambda: self.now)["action"], "discard")

    def test_earlier_round_deletions_make_a_later_stop_read_only(self):
        self.review.forget()
        calls = []
        def invoke(args, _env, output, _timeout):
            calls.append("--apply" in args)
            document = json.loads(self.path.read_text())
            document["more_remaining"] = True
            if "--apply" in args:
                document = {"status": "complete", "reason": None, "deleted": self.totals, "remaining": EMPTY,
                            "skipped": EMPTY, "more_remaining": True}
            elif len(calls) == 1:
                document["safety_stop"] = None
            output.write_text(json.dumps(document, separators=(",", ":")))
            return 0

        with patch("backup_cleanup.CACHE_DIRECTORY", self.root / "cache"):
            result = run_cleanup(self.settings, self.note, command=invoke, versioning=lambda *_: False,
                                 capture=self.review.capture)
        self.assertEqual(calls, [False, True, False])
        self.assertEqual(result["deleted"], self.totals)
        self.assertTrue(self.review.load()["check_only"])

    def test_review_contains_stored_totals_and_each_crossed_threshold(self):
        self.review.forget()
        state = self.review.capture(self.path, self.prefix, self.totals, self.reason, stored=CONTRACT["stored"])
        self.assertEqual(state["summary"]["stored"], CONTRACT["stored"])
        self.assertEqual(state["summary"]["thresholds"], CONTRACT["thresholds"])

    def test_scan_timeout_preserves_the_runtime_outcome(self):
        def invoke(args, _env, output, _timeout):
            self.assertNotIn("--apply", args)
            output.write_text(json.dumps({**CONTRACT["scan_timeout"], "deleted": EMPTY, "remaining": EMPTY, "skipped": EMPTY}))
            return 5

        with patch("backup_cleanup.CACHE_DIRECTORY", self.root / "cache"):
            result = run_cleanup(self.settings, self.note, command=invoke, versioning=lambda *_: False)
        self.assertEqual({key: result[key] for key in CONTRACT["scan_timeout"]}, CONTRACT["scan_timeout"])

    def test_recovers_saved_approval_after_restart_and_consumes_it_once(self):
        document, proof = self.proof()
        self.review.save({**self.state, "phase": "approved", "proof": proof, "decision_id": document["decision_id"]})
        restarted = self.manager()
        def apply(settings, audit, *, approved, before_launch):
            self.assertEqual(approved.preview.read_bytes(), self.path.read_bytes())
            self.assertEqual(before_launch(), self.state["digest"])
            self.assertEqual(restarted.load()["phase"], "applying")
            return {"status": "complete", "reason": None, "deleted": {**EMPTY, "bytes": 300}}

        runner = Mock(side_effect=apply)
        request = Mock(side_effect=lambda _action, *, review: {"recorded": review["phase"] == "applying", "decision": proof,
                       "applying_decision_id": document["decision_id"]})
        for _ in range(2):
            process_review(restarted, restarted.load(), request, self.note, self.settings, cleanup=runner, now=lambda: self.now)
        self.assertEqual(restarted.load()["phase"], "completed")
        runner.assert_called_once()

    def test_apply_requires_the_console_to_record_the_start(self):
        _, proof = self.proof()
        entered = Mock()
        published = []

        def notify(_action, *, review):
            published.append(review["phase"])
            return {"recorded": True, "decision": proof}

        def apply(settings, audit, *, approved, before_launch):
            before_launch()
            entered()

        process_review(self.review, self.state, notify, self.note, self.settings, cleanup=apply, now=lambda: self.now)
        entered.assert_not_called()
        self.assertEqual(published, ["awaiting_review", "applying", "failed"])
        self.assertTrue(self.stop.is_file())

    def test_expiry_at_launch_preserves_preview_and_requires_new_decision(self):
        document, proof = self.proof()
        request = Mock(return_value={"recorded": True, "decision": proof, "applying_decision_id": document["decision_id"]})
        entered = Mock()
        def apply(settings, audit, *, approved, before_launch):
            self.now += 12
            before_launch()
            entered()

        process_review(self.review, self.state, request, self.note, self.settings, cleanup=apply, now=lambda: self.now)
        entered.assert_not_called()
        state = self.review.load()
        self.assertEqual((state["phase"], state["digest"]), ("awaiting_review", self.state["digest"]))
        self.assertTrue(self.review.preview.is_file())
        with self.assertRaises(ValueError):
            self.review.decision(state, self.proof(decision_id=document["decision_id"])[1], now=lambda: self.now)
        with self.assertRaises(ValueError):
            self.review.decision(state, self.proof(issued_at_ms=int(self.now * 1000) + 5001)[1], now=lambda: self.now)
        with self.assertRaises(ApprovalExpired):
            self.review.decision(state, self.proof(issued_at_ms=1, expires_at_ms=2)[1], now=lambda: self.now)
        self.assertEqual(self.review.decision(state, self.proof()[1], now=lambda: self.now)["action"], "approve")

    def test_ambiguous_restart_and_refused_apply_require_a_new_preview(self):
        for phase in ("applying", "approved"):
            with self.subTest(phase=phase):
                document, proof = self.proof()
                self.review.save({**self.state, "phase": phase, "proof": proof, "decision_id": document["decision_id"]})
                request = Mock(return_value={"recorded": True, "decision": proof})
                failed = Mock(return_value={"status": "invalid_preview", "reason": "preview_digest_mismatch"})
                process_review(self.review, self.review.load(), request, self.note, self.settings, cleanup=failed, now=lambda: self.now)
                self.assertEqual(failed.call_count, phase == "approved")
                state = self.review.load()
                self.assertEqual(state["phase"], "failed")
                _, discard = self.proof(state, action="discard")
                request.return_value["decision"] = discard

                def fresh(settings, audit, *, preview_only, capture):
                    self.assertTrue(preview_only)
                    capture(self.path, self.prefix, self.totals, self.reason)
                process_review(self.review, state, request, self.note, self.settings, cleanup=fresh, now=lambda: self.now)
                self.assertNotEqual(self.review.load()["id"], state["id"])
                self.assertEqual(self.review.load()["phase"], "awaiting_review")
                self.state = self.review.load()

    def test_expiry_after_the_start_acknowledgement_requires_a_fresh_preview(self):
        document, proof = self.proof()
        self.review.save({**self.state, "phase": "approved", "proof": proof, "decision_id": document["decision_id"]})
        entered = Mock()
        def notify(_action, *, review):
            if review["phase"] == "applying":
                self.now += 20
                return {"recorded": True, "applying_decision_id": document["decision_id"]}
            return {"recorded": True}

        def apply(settings, audit, *, approved, before_launch):
            before_launch()
            entered()
            return {"status": "complete", "reason": None, "deleted": EMPTY}

        requests = Mock(side_effect=notify)
        process_review(self.review, self.review.load(), requests, self.note, self.settings, cleanup=apply, now=lambda: self.now)
        entered.assert_not_called()
        self.assertEqual({key: self.review.load()[key] for key in CONTRACT["expired_after_ack"]},
                         CONTRACT["expired_after_ack"])
        self.assertTrue(self.stop.exists())

    def test_the_scheduler_only_repeats_a_pending_review(self):
        gate = {"account_id": self.scope["account_id"], "host_id": self.scope["host_id"], "passkeys": "/local/owner-passkeys",
                "backup_cleanup": self.settings}
        context = {key: self.scope[key] for key in ("operation_id", "manifest_sha256", "instance_id")}
        self.now = time.time()
        _, decision = self.proof()
        with (patch("backup_cleanup.REVIEW_DIRECTORY", self.directory), patch("backup_cleanup.protected", return_value=json.dumps(gate)),
              patch("backup_cleanup.cleanup_scope", return_value=context), patch("backup_cleanup.AwsGuard"),
              patch("backup_cleanup.Review", return_value=self.review), patch("backup_cleanup.Host") as host,
              patch("backup_cleanup.run_cleanup") as cleanup):
            host.return_value.console_request.return_value = {"recorded": True, "decision": decision}
            cleanup.return_value = {"status": "complete", "reason": None, "deleted": EMPTY}
            main()
            main()
        cleanup.assert_not_called()
        self.assertEqual([call.args[0] for call in host.return_value.console_request.call_args_list],
                         ["backup-cleanup-review", "backup-cleanup-review"])
        self.assertEqual(self.review.load(), self.state)
        self.assertTrue(self.stop.is_file())

    def test_discard_backs_off_on_failure_and_reviews_even_a_clean_fresh_preview(self):
        _, proof = self.proof(action="discard")

        def respond(_action, *, review):
            if review["phase"] == "awaiting_review":
                return {"recorded": True, "decision": proof}
            return {"recorded": True}

        check = Mock(return_value={"status": "storage_error", "reason": "storage_unavailable"})
        process_review(self.review, self.state, respond, self.note, self.settings, cleanup=check, now=lambda: self.now)
        self.assertEqual(self.review.load()["phase"], "discarded")
        self.assertTrue(self.stop.is_file())
        process_review(self.review, self.review.load(), respond, self.note, self.settings, cleanup=check, now=lambda: self.now)
        check.assert_called_once()
        self.now += 60

        def command(args, _env, output, _timeout):
            self.assertNotIn("--apply", args)
            document = json.loads(self.path.read_text())
            document["safety_stop"] = None
            output.write_text(json.dumps(document, separators=(",", ":")))
            return 0

        invoke = Mock(side_effect=command)
        def fresh(settings, audit, **options):
            return run_cleanup(settings, audit, command=invoke, versioning=lambda *_: False, **options)

        with patch("backup_cleanup.CACHE_DIRECTORY", self.root / "cache"):
            process_review(self.review, self.review.load(), respond, self.note, self.settings, cleanup=fresh, now=lambda: self.now)
        invoke.assert_called_once()
        new_review = self.review.load()
        self.assertNotEqual(new_review["id"], self.state["id"])
        self.assertEqual((new_review["phase"], new_review["reason"]), ("awaiting_review", "fresh_preview"))
        self.assertTrue(self.stop.is_file())
        self.assertEqual(self.review.decision(new_review, self.proof(new_review)[1], now=lambda: self.now)["action"], "approve")

    def test_expired_limits_and_manager_clock_are_reported_without_starting(self):
        start_ms = int(self.now * 1000)
        _, too_long = self.proof(expires_at_ms=start_ms + 300_001)
        _, five_minutes = self.proof(expires_at_ms=start_ms + 300_000)
        with self.assertRaisesRegex(ValueError, "did not match"):
            self.review.decision(self.state, too_long, now=lambda: self.now)
        self.assertEqual(self.review.decision(self.state, five_minutes, now=lambda: self.now)["action"], "approve")

        document, proof = self.proof(issued_at_ms=start_ms + 5_001)
        request = Mock(return_value={"recorded": True, "decision": proof})
        cleanup = Mock()
        process_review(self.review, self.state, request, self.note, self.settings, cleanup=cleanup, now=lambda: self.now)
        self.assertEqual(request.call_args.kwargs["review"]["outcome"], "approval_clock_skew")
        self.assertEqual(request.call_args.kwargs["review"]["decision_id"], document["decision_id"])
        cleanup.assert_not_called()
        self.assertEqual(self.review.load(), self.state)

    def test_unhealthy_server_defers_start_and_preserves_the_approval(self):
        document, proof = self.proof(expires_at_ms=int((self.now + 300) * 1000))
        started = Mock()
        responses = iter([{"recorded": True, "start_deferred": True},
                          {"recorded": True, "applying_decision_id": document["decision_id"]}])

        def request(_action, *, review):
            if review["phase"] == "applying":
                return next(responses)
            return {"recorded": True, "decision": proof}

        def cleanup(_settings, _audit, *, approved, before_launch):
            self.assertIs(approved, self.review)
            before_launch()
            started()
            return {"status": "complete", "reason": None, "deleted": EMPTY}

        process_review(self.review, self.state, request, self.note, self.settings, cleanup=cleanup, now=lambda: self.now)
        started.assert_not_called()
        saved = self.review.load()
        self.assertEqual((saved["phase"], saved["proof"]), ("approved", proof))
        self.now += 60
        process_review(self.review, saved, request, self.note, self.settings, cleanup=cleanup, now=lambda: self.now)
        started.assert_called_once()
        self.assertFalse(self.stop.exists())

    def test_preview_failures_back_off_even_when_saving_state_hits_a_full_disk(self):
        decision, _ = self.proof(action="discard")
        state = self.review.save({**self.state, "phase": "discarded",
                                  "decision_id": decision["decision_id"], "outcome": "discarded"})
        cleanup = Mock(side_effect=OSError("disk full"))
        request = Mock(return_value={"recorded": True})
        with (patch.dict(os.environ, {"RUNTIME_DIRECTORY": str(self.root)}),
              patch.object(self.review, "save", side_effect=OSError("disk full"))):
            for elapsed, attempts in [(0, 1), (59, 1), (1, 2), (119, 2), (1, 3), (239, 3), (1, 4)]:
                self.now += elapsed
                process_review(self.review, self.review.load(), request, self.note, self.settings,
                               cleanup=cleanup, now=lambda: self.now)
                self.assertEqual(cleanup.call_count, attempts)
        self.assertEqual(request.call_args.kwargs["review"]["outcome"], "review_storage_unavailable")
        self.assertTrue(self.stop.is_file())

    def test_console_with_an_unconfirmed_start_leaves_cleanup_paused(self):
        decision, proof = self.proof()
        state = self.review.save({**self.state, "phase": "approved", "proof": proof,
                                  "decision_id": decision["decision_id"], "outcome": "approved"})
        request = Mock(side_effect=[{"recorded": True, "start_unconfirmed": decision["decision_id"]}, {"recorded": True}])
        cleanup = Mock()
        process_review(self.review, state, request, self.note, self.settings, cleanup=cleanup, now=lambda: self.now)
        cleanup.assert_not_called()
        saved = self.review.load()
        self.assertEqual((saved["phase"], saved["outcome"]), ("failed", "unconfirmed_delete"))
        self.assertEqual(request.call_args.kwargs["review"]["phase"], "failed")
        self.assertTrue(self.stop.is_file())

    def test_console_expired_saved_approval_returns_to_review_without_launch(self):
        decision, proof = self.proof()
        state = self.review.save({**self.state, "phase": "approved", "proof": proof,
                                  "decision_id": decision["decision_id"], "outcome": "approved"})
        request = Mock(side_effect=[{"recorded": True, "approval_expired": decision["decision_id"]}, {"recorded": True}])
        cleanup = Mock()
        process_review(self.review, state, request, self.note, self.settings, cleanup=cleanup, now=lambda: self.now)
        cleanup.assert_not_called()
        saved = self.review.load()
        self.assertEqual((saved["phase"], saved["outcome"]), ("awaiting_review", "approval_expired"))
        self.assertNotIn("proof", saved)
        self.assertEqual(request.call_args.kwargs["review"]["outcome"], "approval_expired")
        self.assertTrue(self.stop.is_file())

    def test_full_disk_stop_is_written_and_loaded_by_the_review_timer(self):
        self.review.forget()
        self.stop.unlink()
        stopped = {"bucket": self.settings["bucket"], "account": self.settings["account"], "reason": self.reason}

        def full_disk(path, value):
            if path == self.stop:
                raise OSError(errno.ENOSPC, "No space left on device")
            write(path, value)

        with (patch.dict(os.environ, {"RUNTIME_DIRECTORY": str(self.root)}),
              patch("backup_cleanup.write", side_effect=full_disk)):
            save_stop(stopped)
            self.assertFalse(self.stop.exists())
            self.assertEqual(json.loads((self.root / "stop.json").read_text()), stopped)
            self.assertEqual(saved_stop(), stopped)
            self._check_stopped_preview_schedule([0], [1])

    def test_main_backs_off_a_stopped_bucket_without_a_saved_preview(self):
        self.review.forget()
        with patch.dict(os.environ, {"RUNTIME_DIRECTORY": str(self.root)}):
            self._check_stopped_preview_schedule([0, 59, 1, 119, 1], [1, 1, 2, 2, 3])

    def _check_stopped_preview_schedule(self, elapsed, attempts):
        gate = {"account_id": self.scope["account_id"], "host_id": self.scope["host_id"],
                "passkeys": "/local/owner-passkeys", "backup_cleanup": self.settings}
        context = {key: self.scope[key] for key in ("operation_id", "manifest_sha256", "instance_id")}

        def respond(action, _context, **fields):
            if action == "backup-cleanup-claim":
                self.assertTrue(fields["recover_review"])
                return {"lease_id": fields["lease_id"], "preview_only": True}
            return {"recorded": True}

        with (patch("backup_cleanup.REVIEW_DIRECTORY", self.directory), patch("backup_cleanup.protected", return_value=json.dumps(gate)),
              patch("backup_cleanup.cleanup_scope", return_value=context), patch("backup_cleanup.AwsGuard"),
              patch("backup_cleanup.Host") as host, patch("backup_cleanup.time.time", side_effect=lambda: self.now),
              patch("backup_cleanup.run_cleanup", side_effect=OSError(errno.ENOSPC, "No space left on device")) as cleanup):
            host.return_value.console_request.side_effect = respond
            for seconds, count in zip(elapsed, attempts, strict=True):
                self.now += seconds
                main(review_only=True)
                self.assertEqual(cleanup.call_count, count)
            self.assertTrue(cleanup.call_args.kwargs["preview_only"])
            self.assertEqual(host.return_value.console_request.call_args.kwargs["result"]["reason"], "review_storage_unavailable")

    def test_expired_starts_remain_rejected_after_subsequent_expiry_and_restart(self):
        first, first_proof = self.proof()
        second, second_proof = self.proof()
        request = Mock(return_value={"recorded": True})
        expire_review(self.review, self.state, first["decision_id"], request)
        expire_review(self.review, self.review.load(), second["decision_id"], request)

        restarted = self.manager()
        state = restarted.load()
        for proof in (first_proof, second_proof):
            with self.assertRaises(ValueError):
                restarted.decision(state, proof, now=lambda: self.now)
        self.verified.assert_not_called()
        self.assertTrue(self.stop.exists())

    def test_startup_removes_only_owned_scratch_without_following_links(self):
        stale = self.root / "pilot-backup-cleanup-01234567"
        stale.mkdir()
        outside = self.root / "unrelated"
        outside.mkdir()
        (outside / "keep").write_text("still needed")
        (stale / "link").symlink_to(outside, target_is_directory=True)
        symlink = self.root / "pilot-backup-cleanup-12345678"
        symlink.symlink_to(outside, target_is_directory=True)
        neighboring = self.root / "pilot-backup-cleanup-custom-folder"
        neighboring.mkdir()
        stage = self.directory / "tmp01234567"
        stage.write_bytes(b"unfinished preview copy")
        linked_stage = self.directory / "tmp12345678"
        linked_stage.symlink_to(outside / "keep")
        unrelated = self.directory / "tmp-not-a-stage"
        unrelated.touch()
        gate = {"account_id": self.scope["account_id"], "host_id": self.scope["host_id"],
                "passkeys": "/local/owner-passkeys", "backup_cleanup": self.settings}
        context = {key: self.scope[key] for key in ("operation_id", "manifest_sha256", "instance_id")}
        with (patch("backup_cleanup.REVIEW_DIRECTORY", self.directory), patch("backup_cleanup.protected", return_value=json.dumps(gate)),
              patch("backup_cleanup.cleanup_scope", return_value=context), patch("backup_cleanup.AwsGuard"),
              patch("backup_cleanup.Host")):
            with review_lock(self.directory) as locked:
                self.assertTrue(locked)
                main()
                self.assertTrue(stale.is_dir())
                self.assertTrue(stage.is_file())
            main()
        self.assertFalse(stale.exists())
        self.assertFalse(stage.exists())
        self.assertTrue(linked_stage.is_symlink())
        self.assertTrue(unrelated.is_file())
        self.assertTrue(symlink.is_symlink())
        self.assertTrue(neighboring.is_dir())
        self.assertEqual((outside / "keep").read_text(), "still needed")

    def test_review_service_runs_for_a_stop_without_a_saved_preview(self):
        unit = (Path(__file__).parent / "pilot-backup-cleanup-review.service").read_text().splitlines()
        self.assertEqual([line for line in unit if line.startswith("ConditionPathExists=")], [
            "ConditionPathExists=/etc/pilot/backup-cleanup-enabled",
            "ConditionPathExists=|/var/lib/paperplanes-fleet-ops/private/backup-cleanup-review/state.json",
            "ConditionPathExists=|/var/lib/paperplanes-fleet-ops/private/backup-cleanup-stop.json",
            "ConditionPathExists=|/run/pilot-backup-cleanup/stop.json",
        ])

    def test_replaced_deployment_saves_a_missing_stop_before_attempting_preview(self):
        self.stop.unlink()
        scope = {**self.scope, "operation_id": str(uuid4()), "manifest_sha256": "c" * 64}
        self._run_recovery(scope)
        self.assertEqual(json.loads(self.stop.read_text())["reason"], self.reason)

    def test_audit_failure_before_launch_is_reported_without_mutation(self):
        document, proof = self.proof()
        self.note.side_effect = GuardDenied("audit_unavailable", "fixture")
        entered = Mock()
        def attempt(settings, audit, *, approved, before_launch):
            before_launch()
            entered()

        request = Mock(return_value={"recorded": True, "decision": proof, "applying_decision_id": document["decision_id"]})
        process_review(self.review, self.state, request, self.note, self.settings, cleanup=attempt, now=lambda: self.now)
        entered.assert_not_called()
        self.assertEqual((self.review.load()["phase"], self.review.load()["outcome"]), ("failed", "audit_unavailable"))

    def test_orphaned_stop_reports_capture_failure_and_recovers_read_only(self):
        self.review.forget()
        self._run_recovery(self.scope, fail_once=True)
        self.assertFalse((self.directory / "retired.json").exists())

    def test_replaced_deployment_retires_old_review_and_retains_stop(self):
        scope = {**self.scope, "operation_id": str(uuid4()), "manifest_sha256": "c" * 64}
        self._run_recovery(scope)
        retired = json.loads((self.directory / "retired.json").read_text())
        self.assertEqual((retired["id"], retired["phase"], retired["outcome"]),
                         (self.state["id"], "retired", "deployment_retired"))

    def _run_recovery(self, scope, *, fail_once=False):
        gate = {"account_id": scope["account_id"], "host_id": scope["host_id"], "passkeys": "/local/owner-passkeys",
                "backup_cleanup": self.settings}
        context = {key: scope[key] for key in ("operation_id", "manifest_sha256", "instance_id")}
        reports = []
        def respond(action, _context, **fields):
            if action == "backup-cleanup-claim":
                self.assertTrue(fields["recover_review"])
                return {"lease_id": fields["lease_id"], "preview_only": True}
            reports.append(fields.get("review", fields.get("result")))
            return {"recorded": True}

        def preview(args, _env, output, _timeout):
            self.assertNotIn("--apply", args)
            document = json.loads(self.path.read_text())
            document["safety_stop"] = None
            output.write_text(json.dumps(document, separators=(",", ":")))
            return 0

        def cleanup(settings, audit, **options):
            return run_cleanup(settings, audit, command=preview, versioning=lambda *_: False, **options)

        with (patch("backup_cleanup.REVIEW_DIRECTORY", self.directory), patch("backup_cleanup.CACHE_DIRECTORY", self.root / "cache"),
              patch("backup_cleanup.protected", return_value=json.dumps(gate)), patch("backup_cleanup.cleanup_scope", return_value=context),
              patch("backup_cleanup.AwsGuard"), patch("backup_cleanup.Host") as host,
              patch("backup_cleanup.run_cleanup", side_effect=cleanup)):
            host.return_value.console_request.side_effect = respond
            if fail_once:
                with patch.object(Review, "capture", side_effect=OSError("disk full")):
                    main(review_only=True)
                self.assertEqual({key: reports[-1][key] for key in CONTRACT["capture_failure"]}, CONTRACT["capture_failure"])
                self.assertTrue(self.stop.is_file())
            main(review_only=True)
        self.assertEqual({key: reports[-2][key] for key in CONTRACT["fresh_preview"]}, CONTRACT["fresh_preview"])
        self.assertEqual({key: reports[-1][key] for key in CONTRACT["ready"]}, CONTRACT["ready"])
        self.assertTrue(self.stop.is_file())

    def test_completion_cannot_clear_a_stop_for_another_bucket(self):
        write(self.stop, {"bucket": "another-bucket", "account": self.settings["account"]})
        with self.assertRaisesRegex(ValueError, "another backup bucket"):
            finish_review(self.review, {**self.state, "phase": "completed", "outcome": "complete"})
        self.assertTrue(self.stop.is_file())
        self.assertEqual(self.review.load(), self.state)

    def test_only_the_signed_preview_reaches_runtime_with_the_override(self):
        document, proof = self.proof()
        request = Mock(return_value={"recorded": True, "decision": proof, "applying_decision_id": document["decision_id"]})
        runtime = Mock()

        def invoke(args, _env, output, _timeout):
            self.assertIn("--apply", args)
            self.assertEqual(request.call_args.kwargs["review"]["phase"], "applying")
            self.assertEqual(request.call_args.kwargs["review"]["decision_id"], document["decision_id"])
            saved = Path(args[args.index("--preview") + 1])
            self.assertEqual(saved.read_bytes(), self.path.read_bytes())
            self.assertEqual(args[args.index("--override-preview-digest") + 1], self.state["digest"])
            self.assertNotIn("--retain-days", args)
            output.write_text(json.dumps({"status": "complete", "reason": None, "deleted": self.totals,
                                          "remaining": EMPTY, "skipped": EMPTY}))
            return 0

        runtime.side_effect = invoke
        def cleanup(settings, audit, **options):
            return run_cleanup(settings, audit, command=runtime, versioning=lambda *_: False, **options)

        with patch("backup_cleanup.CACHE_DIRECTORY", self.root / "cache"):
            self.review.preview.chmod(0o600)
            self.review.preview.write_bytes(self.path.read_bytes() + b"\n")
            process_review(self.review, self.state, request, self.note, self.settings, cleanup=cleanup, now=lambda: self.now)
            runtime.assert_not_called()
            self.assertEqual(self.review.load()["phase"], "failed")
            self.review.preview.write_bytes(self.path.read_bytes())
            self.review.save({**self.state, "phase": "approved", "proof": proof, "decision_id": document["decision_id"]})
            process_review(self.review, self.review.load(), request, self.note, self.settings, cleanup=cleanup, now=lambda: self.now)
        runtime.assert_called_once()
        self.assertIsNone(self.review.load())
        self.assertFalse(self.stop.exists())
