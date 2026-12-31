import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import Mock
from uuid import uuid4

from automatic_capacity import CapacityError, Ledger, SCOPE, verify_passkey
from automatic_capacity_plan import FORMAT, canonical, modeled_cost, parse

EXACT = (Path(__file__).parent / "fixtures/automatic-capacity-plan.json").read_text().rstrip("\n")
PLAN = parse(EXACT)


class PlanTests(unittest.TestCase):
    def test_closed_and_exact(self):
        self.assertEqual(canonical(PLAN), EXACT)
        invalid = [" " + EXACT, EXACT.replace('{"account_id"', '{"revision":2,"account_id"', 1),
                   EXACT.replace('"c8i.2xlarge"', '"c8i.4xlarge"'), EXACT.replace('"policy_version":1', '"policy_version":true'),
                   EXACT.replace('"quoted_at"', '"extra"'), EXACT.replace('"hard_lifetime_seconds":1800', '"hard_lifetime_seconds":1600')]
        for exact in invalid:
            with self.subTest(exact=exact), self.assertRaises(ValueError):
                parse(exact)

    def test_cost_is_split_at_utc_midnight_and_has_a_minimum(self):
        start = PLAN["issued_at"] + 290
        split = modeled_cost(PLAN, start, start + 1)
        self.assertEqual(split, {"2026-12": 1575, "2027-01": 5375})

    def test_passkey_uses_the_distinct_purpose_and_exact_bytes(self):
        from unittest.mock import patch
        with patch("automatic_capacity.subprocess.run") as run:
            verify_passkey("/root/passkeys", EXACT, {"test": "assertion"})
        proof = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(proof["manifest"], FORMAT + "\n" + EXACT)
        self.assertEqual(run.call_args.args[0][1:3], ["verify-fleet-approval", "--trust"])


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "journal.db"
        self.scope = {key: PLAN[key] for key in SCOPE}
        self.now = PLAN["issued_at"]
        self.ledger = self.open()
        self.ledger.initialize()
        self.verify = Mock()
        self.exact = self.prepare()
        self.plan = parse(self.exact)

    def open(self):
        return Ledger(self.path, self.scope, clock=lambda: self.now)

    def prepare(self, monthly=60_000_000):
        installed = {key: PLAN[key] for key in ("runtime_version", "guest_sha256", "main_instance_id", "slot", "profile", "pricing", "limits")}
        return self.ledger.prepare(installed, {
            "duration_seconds": 60 * 86400, "monthly_micros": monthly, "hourly_micros": 400_000,
        })

    def approve(self, exact=None):
        return self.ledger.approve(self.exact if exact is None else exact, {"signature": "test"},
                                   trust="/root/passkeys", verify=self.verify)

    def reserve(self, signal=None):
        return self.ledger.reserve(signal or str(uuid4()), lambda plan, attempt: {"token": attempt}, lambda *_: None)

    def test_managers_without_the_original_journal_cannot_start_writing(self):
        with self.assertRaises(sqlite3.OperationalError):
            Ledger(self.path.with_suffix(".missing"), self.scope).status()
        with self.assertRaises(CapacityError):
            Ledger(self.path, self.scope | {"epoch": str(uuid4())}).status()
        with self.assertRaises(FileExistsError):
            self.ledger.initialize()

    def test_default_off_failed_assertion_exact_replay_and_revocation(self):
        with self.assertRaises(CapacityError):
            self.reserve()
        with self.assertRaises(CapacityError):
            self.approve(canonical(self.plan | {"nonce": str(uuid4())}))
        self.verify.side_effect = ValueError("wrong credential")
        with self.assertRaises(ValueError):
            self.approve()
        self.assertEqual(self.ledger.status()["state"], "off")
        self.verify.side_effect = None
        self.approve()
        self.ledger = self.open()
        self.assertEqual(self.approve()["state"], "on")
        self.assertEqual(self.verify.call_count, 2)
        self.ledger.disable(self.plan["revision"], revoke=True)
        self.assertEqual(self.approve()["state"], "off")
        with self.assertRaises(CapacityError):
            self.reserve()

    def test_concurrent_demand_and_restart_reserve_one_attempt(self):
        self.approve()
        signals = [str(uuid4()) for _ in range(12)]

        def try_reserve(signal):
            try:
                return self.reserve(signal)
            except CapacityError:
                return None

        with ThreadPoolExecutor(max_workers=8) as workers:
            reserved = [result for result in workers.map(try_reserve, signals) if result]
        self.assertEqual(len(reserved), 1)
        attempt = reserved[0]
        self.ledger = self.open()
        self.assertEqual(self.reserve(attempt["demand_id"]), attempt)
        self.assertEqual(attempt["funded_until"] - attempt["started"], 1860)
        with self.assertRaises(CapacityError):
            self.reserve()

    def test_process_loss_after_reservation_rolls_back_or_replays_exactly_once(self):
        self.approve()
        signal = str(uuid4())
        source = """
import json
import os
import sys
from automatic_capacity import Ledger

path, scope, now, signal, when = sys.argv[1:]
ledger = Ledger(path, json.loads(scope), clock=lambda: int(now))

def request(plan, attempt):
    if when == 'before_commit':
        os._exit(72)
    return {'token': attempt}

ledger.reserve(signal, request, lambda *_: None)
os._exit(72)
"""
        for stage, phase in (("before_commit", None), ("after_commit", "reserved")):
            result = subprocess.run([sys.executable, "-B", "-c", source, str(self.path),
                                     json.dumps(self.scope), str(self.now), signal, stage], check=False, timeout=10)
            self.assertEqual(result.returncode, 72)
            self.ledger = self.open()
            self.assertEqual(self.ledger.status()["phase"], phase)
        held = self.reserve(signal)
        self.assertEqual(json.loads(held["request"])["token"], held["id"])
        with self.assertRaises(CapacityError):
            self.reserve()

    def test_spend_uses_frozen_price_across_months_and_uncertainty_extends_cost(self):
        self.now += 295
        self.approve()
        attempt = self.reserve()
        december = self.ledger.status()["committed_micros"]
        self.now += 10
        january = self.ledger.status()
        self.assertEqual(january["month"], "2027-01")
        self.assertLess(december, january["committed_micros"])
        self.now = attempt["funded_until"] + 90
        self.assertGreater(self.ledger.status()["committed_micros"], january["committed_micros"])
        with self.assertRaises(CapacityError):
            self.reserve()

    def test_next_month_attempts_and_old_plan_cannot_reset_a_limit(self):
        self.approve()
        for _ in range(12):
            attempt = self.reserve()
            with self.ledger.transaction() as (db, now):
                self.ledger.settle(db, now, attempt, "refused", billable=False)
        with self.assertRaises(CapacityError):
            self.reserve()
        self.now += 300
        self.assertEqual(self.ledger.status()["month"], "2027-01")
        self.assertEqual(self.reserve()["phase"], "reserved")

    def test_stale_price_and_backward_clock_fail_closed(self):
        self.approve()
        self.now = PLAN["pricing"]["valid_until"]
        self.assertEqual(self.ledger.status()["state"], "price_stale")
        with self.assertRaises(CapacityError):
            self.reserve()
        self.now -= 1
        with self.assertRaisesRegex(CapacityError, "clock"):
            self.reserve()
        self.now += 1
        self.ledger = self.open()
        self.assertEqual(self.ledger.status()["state"], "off")

    def test_budget_and_failed_prepare_leave_no_partial_transaction(self):
        draft = self.prepare(monthly=400_000)
        self.approve(draft)
        # An existing commitment remains chargeable even across plan revisions.
        attempt = self.reserve()
        self.now += 6000
        with self.ledger.transaction() as (db, now):
            self.ledger.settle(db, now, attempt, "retired", billable=True)
        with self.assertRaisesRegex(CapacityError, "monthly limit"):
            self.reserve()
        self.assertIsNone(self.ledger.status()["phase"])


if __name__ == "__main__":
    unittest.main()
