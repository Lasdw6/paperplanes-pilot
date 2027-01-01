"""The launch tests use a stand-in for AWS. They prove what this manager does, not what AWS does."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from automatic_capacity import CLOCK_STEP, CapacityError, Declined, Ledger, SCOPE, verify_passkey
from automatic_capacity_plan import (
    DAY, END_FORMAT, END_SECONDS, FORMAT, HOUR, canonical, hourly_rate, longest_lease, modeled_cost, offers, parse, smallest_budget,
)
from automatic_capacity_worker import (
    MISSING_SECONDS, REPEAT_SECONDS, SWEEP_SECONDS, UNUSED_SECONDS, LaunchRefused, Worker,
)
from elastic_receipt import AUDIENCE, TYPE, ReceiptError, verify_empty, verify_signature

FIXTURES = Path(__file__).parent / "fixtures"
EXACT = (FIXTURES / "automatic-capacity-plan.json").read_text().rstrip("\n")
PLAN = parse(EXACT)
INSTALLED = {
    **{key: PLAN[key] for key in ("runtime_version", "guest_sha256", "main_instance_id")},
    "slot": {key: value for key, value in PLAN["slot"].items() if not key.startswith("template_")},
    "main_instance_type": "c8i.2xlarge", "price_version": "example-v1",
    "limits": {"start_seconds": 1200, "drain_seconds": 600},
    "offers": [{"instance_type": kind, "sandboxes": sandboxes, "compute_micros_per_hour": price,
                "storage_micros_per_hour": 14_000, "launch_micros": 500, "template_id": f"lt-{number:017x}",
                "template_version": "1", "template_sha256": f"{number:064x}"}
               for number, (kind, sandboxes, price) in enumerate((
                   ("c7i.2xlarge", 7, 357_000), ("m8i.2xlarge", 8, 423_360),
                   ("c8i.4xlarge", 16, 749_680), ("c8i.2xlarge", 7, 374_840)))],
}


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Runtime:
    """Signs receipts with a real P-256 key, in the runtime's format."""

    def __init__(self, folder):
        self.key = Path(folder) / "runtime.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", str(self.key)], check=True, capture_output=True)
        point = subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-outform", "DER"],
                               check=True, capture_output=True).stdout[-64:]
        self.server = {"host_id": "extra-1", "issuer": "https://extra.example.net",
                       "key": {"kid": "local-session", "x": encode(point[:32]), "y": encode(point[32:])}}

    def receipt(self, nonce, now, header=None, **changes):
        claims = {"iss": self.server["issuer"], "aud": AUDIENCE, "iat": now, "exp": now + 60,
                  "account_id": PLAN["account_id"], "host_id": "extra-1", "boot_id": str(uuid4()),
                  "runtime_instance": str(uuid4()), "node_instance": str(uuid4()), "admission": "retiring",
                  "epoch": 3, "nonce": nonce, "sequence": 8, "result": "empty", "blockers": [], **changes}
        header = header or {"alg": "ES256", "typ": TYPE, "kid": "local-session"}
        signed = ".".join(encode(json.dumps(part).encode()) for part in (header, claims))
        der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.key)], input=signed.encode(),
                             check=True, capture_output=True).stdout
        raw, position = b"", 2
        for _ in range(2):
            size = der[position + 1]
            raw += der[position + 2:position + 2 + size].lstrip(b"\0").rjust(32, b"\0")
            position += 2 + size
        return signed + "." + encode(raw)


class PlanTests(unittest.TestCase):
    def test_closed_and_exact(self):
        self.assertEqual(canonical(PLAN), EXACT)
        for exact in (" " + EXACT, EXACT.replace('{"account_id"', '{"revision":2,"account_id"', 1),
                      EXACT.replace('"on-demand"', '"spot"'), EXACT.replace('"sandboxes":7', '"sandboxes":true'),
                      EXACT.replace('"source_version"', '"extra"'),
                      EXACT.replace('"lifetime_seconds":86400', '"lifetime_seconds":7199'),
                      EXACT.replace('"lifetime_seconds":86400', '"lifetime_seconds":259201')):
            with self.subTest(exact=exact), self.assertRaises(ValueError):
                parse(exact)

    def test_a_budget_that_can_never_start_a_server_is_refused(self):
        lowest = smallest_budget(PLAN)
        parse(canonical(PLAN | {"limits": PLAN["limits"] | {"monthly_micros": lowest}}))
        with self.assertRaises(ValueError):
            parse(canonical(PLAN | {"limits": PLAN["limits"] | {"monthly_micros": lowest - 1}}))

    def test_ordinary_sandboxes_fit_and_a_full_day_does_not(self):
        self.assertGreater(longest_lease(PLAN), 1800)
        self.assertLess(longest_lease(PLAN), DAY)

    def test_cost_is_split_at_utc_midnight_and_has_a_minimum(self):
        split = modeled_cost(PLAN, PLAN["issued_at"] + 290, PLAN["issued_at"] + 291)
        self.assertEqual(set(split), {"2026-12", "2027-01"})
        self.assertEqual(sum(split.values()), -(-10 * hourly_rate(PLAN) // HOUR) - (-50 * hourly_rate(PLAN) // HOUR) + 500)

    def test_the_main_servers_processor_is_offered_first(self):
        self.assertEqual([offer["instance_type"] for offer in offers(INSTALLED)],
                         ["c8i.2xlarge", "m8i.2xlarge", "c8i.4xlarge", "c7i.2xlarge"])

    def test_passkey_uses_the_distinct_purpose_and_exact_bytes(self):
        with patch("automatic_capacity.subprocess.run") as run:
            verify_passkey("/root/passkeys", EXACT, {"test": "assertion"})
        proof = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(proof["manifest"], FORMAT + "\n" + EXACT)
        self.assertEqual(run.call_args.args[0][1:3], ["verify-fleet-approval", "--trust"])


class ReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.runtime = Runtime(folder.name)

    def check(self, token, now=1000, nonce="n" * 32):
        return verify_empty(self.runtime.server, token, account_id=PLAN["account_id"], nonce=nonce, now=now)

    def test_the_runtimes_own_example_verifies_and_a_changed_byte_does_not(self):
        example = json.loads((FIXTURES / "elastic-receipt.json").read_text())
        signed, _, signature = example["token"].rpartition(".")
        raw = base64.urlsafe_b64decode(signature + "==")
        verify_signature({"key": example["key"]}, signed.encode(), raw)
        for data, proof in ((signed[:-1] + "A", raw), (signed, raw[:-1] + bytes([raw[-1] ^ 1]))):
            with self.assertRaises(ReceiptError):
                verify_signature({"key": example["key"]}, data.encode(), proof)
        # That example is only closed, so the server could still open again.
        claims = json.loads(base64.urlsafe_b64decode(signed.split(".")[1] + "=="))
        server = {"host_id": claims["host_id"], "issuer": claims["iss"], "key": example["key"]}
        with self.assertRaisesRegex(ReceiptError, "closed for good"):
            verify_empty(server, example["token"], account_id=claims["account_id"], nonce=claims["nonce"],
                         now=claims["iat"])

    def test_only_a_current_empty_and_final_receipt_passes(self):
        nonce = "n" * 32
        for _ in range(20):  # Signatures differ each time, including short numbers.
            self.check(self.runtime.receipt(nonce, 1000))
        refused = {
            "closed": {"admission": "closed"}, "open": {"admission": "open"}, "not empty": {"result": "not_empty"},
            "blocked": {"blockers": [{"reason": "added_later", "count": 1}]}, "no node": {"node_instance": None},
            "account": {"account_id": "other"}, "host": {"host_id": "main"},
            "issuer": {"iss": "https://main.example.net"}, "audience": {"aud": "other"},
            "long": {"exp": 1061}, "text time": {"exp": "1060"}, "extra": {"note": "x"},
        }
        for name, change in refused.items():
            with self.subTest(name), self.assertRaises(ReceiptError):
                self.check(self.runtime.receipt(nonce, 1000, **change))
        with self.assertRaises(ReceiptError):
            self.check(self.runtime.receipt(nonce, 1000, header={"alg": "none", "typ": TYPE, "kid": "local-session"}))
        with self.assertRaises(ReceiptError):
            self.check(self.runtime.receipt("m" * 32, 1000))
        good = self.runtime.receipt(nonce, 1000)
        for now in (1060, 969):
            with self.assertRaises(ReceiptError):
                self.check(good, now=now)
        head, body, _ = good.split(".")
        for token in (None, "", "a.b", good + "=", head + "." + body + "." + encode(bytes(64)), "%" + good):
            with self.subTest(token=token), self.assertRaises(ValueError):
                self.check(token)

    def test_another_servers_key_is_refused(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(ReceiptError):
            self.check(Runtime(folder).receipt("n" * 32, 1000))


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "journal.db"
        self.scope = {key: PLAN[key] for key in SCOPE}
        self.now = PLAN["issued_at"] - 10 * DAY
        self.ledger = self.open()
        self.ledger.initialize()
        self.verify = Mock()

    def open(self):
        return Ledger(self.path, self.scope, clock=lambda: self.now)

    def prepare(self, monthly=100_000_000, lifetime=DAY, kind="c8i.2xlarge"):
        return self.ledger.prepare(INSTALLED, {"instance_type": kind, "lifetime_seconds": lifetime,
                                               "monthly_micros": monthly})["exact"]

    def approve(self, exact=None, **request):
        exact = exact or self.prepare(**request)
        return self.ledger.approve(exact, {"signature": "test"}, trust="/root/passkeys", verify=self.verify)

    def demand(self, signal=None):
        return self.ledger.demand(signal or str(uuid4()))["server"]

    def declined(self, reason):
        with self.assertRaises(Declined) as caught:
            self.demand()
        self.assertEqual(caught.exception.reason, reason)


class LedgerTests(Base):
    def test_a_plan_of_another_setup_is_refused(self):
        exact = self.prepare()
        for key, value in (("setup_id", str(uuid4())), ("epoch", str(uuid4())), ("account_id", "other")):
            with self.assertRaisesRegex(CapacityError, "another setup"):
                self.approve(canonical({**parse(exact), key: value}))
        self.assertEqual(self.ledger.status()["state"], "off")

    def test_managers_without_the_original_journal_cannot_start_writing(self):
        with self.assertRaises(sqlite3.OperationalError):
            Ledger(self.path.with_suffix(".missing"), self.scope).status()
        with self.assertRaises(CapacityError):
            Ledger(self.path, self.scope | {"epoch": str(uuid4())}).status()
        with self.assertRaises(FileExistsError):
            self.ledger.initialize()

    def test_default_off_failed_assertion_exact_replay_and_switching_off(self):
        exact = self.prepare()
        self.declined("off")
        with self.assertRaises(CapacityError):
            self.approve(canonical(parse(exact) | {"nonce": str(uuid4())}))
        self.verify.side_effect = ValueError("wrong credential")
        with self.assertRaises(ValueError):
            self.approve(exact)
        self.assertEqual(self.ledger.status()["state"], "off")
        self.verify.side_effect = None
        self.approve(exact)
        self.ledger = self.open()
        self.assertEqual(self.approve(exact)["state"], "on")
        self.assertEqual(self.verify.call_count, 2)
        self.ledger.disable(1)
        self.assertEqual(self.approve(exact)["state"], "off")
        self.declined("off")

    def test_an_old_switch_off_cannot_undo_a_newer_approval(self):
        self.approve()
        self.approve()
        self.assertEqual(self.ledger.disable(1)["state"], "on")
        with self.assertRaises(CapacityError):
            self.ledger.disable(2, epoch=str(uuid4()))
        self.assertEqual(self.ledger.disable(2, epoch=self.scope["epoch"])["state"], "off")

    def test_a_plan_names_the_template_of_its_server_type(self):
        for offer in INSTALLED["offers"]:
            plan = parse(self.prepare(kind=offer["instance_type"]))
            self.assertEqual((plan["server"]["instance_type"], plan["slot"]["template_id"]),
                             (offer["instance_type"], offer["template_id"]))

    def test_an_unknown_server_type_cannot_be_prepared(self):
        with self.assertRaises(CapacityError):
            self.prepare(kind="c8i.metal-48xl")

    def test_many_demands_at_once_reserve_one_server(self):
        self.approve()
        signals = [str(uuid4()) for _ in range(12)]
        with ThreadPoolExecutor(max_workers=8) as workers:
            servers = list(workers.map(self.demand, signals))
        self.assertEqual(len({server["id"] for server in servers}), 1)
        self.ledger = self.open()
        self.assertEqual(self.demand(signals[3])["id"], servers[0]["id"])

    def test_a_repeated_demand_does_not_start_another_server_later(self):
        self.approve()
        signal = str(uuid4())
        server = self.demand(signal)
        with self.ledger.change(server["id"], "reserved") as (db, now, row):
            self.ledger.finish(db, now, row, "slot_in_use", billable=False)
        self.assertIsNone(self.demand(signal))

    def test_process_loss_around_the_reservation_leaves_all_or_nothing(self):
        self.approve()
        signal = str(uuid4())
        source = """
import json, os, sys
from automatic_capacity import Ledger
path, scope, now, signal, when = sys.argv[1:]
ledger = Ledger(path, json.loads(scope), clock=lambda: int(now))
if when == 'before_commit':
    ledger.event = lambda *_: os._exit(72)
ledger.demand(signal)
os._exit(72)
"""
        for stage, phase in (("before_commit", None), ("after_commit", "reserved")):
            result = subprocess.run([sys.executable, "-B", "-c", source, str(self.path), json.dumps(self.scope),
                                     str(self.now), signal, stage], check=False, timeout=10,
                                    cwd=Path(__file__).parent)
            self.assertEqual(result.returncode, 72)
            server = self.open().status()["server"]
            self.assertEqual(server and server["phase"], phase)

    def test_the_whole_lifetime_is_paid_for_up_front(self):
        self.approve()
        server = self.demand()
        self.assertEqual(server["stop_at"] - self.now, DAY)
        self.assertEqual(server["stop_at"] - server["lease_deadline"], 600)
        self.assertGreaterEqual(self.ledger.status()["committed_micros"], 24 * hourly_rate(PLAN))

    def test_a_small_budget_shortens_the_server_and_then_stops(self):
        plan = parse(self.prepare(monthly=4_000_000))
        self.approve(canonical(plan))
        server = self.demand()
        self.assertLess(server["stop_at"] - self.now, DAY)
        self.assertGreaterEqual(server["stop_at"] - self.now, 2 * HOUR)
        self.assertLessEqual(self.ledger.status()["committed_micros"], 4_000_000)
        self.now = server["stop_at"]
        with self.ledger.change(server["id"], "reserved") as (db, now, row):
            self.ledger.move(db, now, row, "open", opened_at=now)
        with self.ledger.change(server["id"], "open") as (db, now, row):
            self.ledger.finish(db, now, row, "lifetime_ended", billable=True)
        self.declined("budget_reached")
        self.approve(monthly=4_000_000)
        self.declined("budget_reached")

    def test_a_new_month_has_a_new_budget_but_a_running_server_counts_in_both(self):
        self.now = PLAN["issued_at"] + 300 - 3 * HOUR
        self.approve(monthly=2_000_000)
        server = self.demand()
        december = self.ledger.status()["committed_micros"]
        self.now += 4 * HOUR
        january = self.ledger.status()
        self.assertEqual(january["month"], "2027-01")
        self.assertLessEqual(max(december, january["committed_micros"]), 2_000_000)
        self.now = server["stop_at"] + DAY
        late = self.ledger.status()
        self.assertTrue(late["server"]["overdue"])
        self.assertGreater(late["committed_micros"], january["committed_micros"])

    def test_an_expired_approval_starts_nothing(self):
        self.approve()
        self.now += 90 * DAY
        self.assertEqual(self.ledger.status()["state"], "expired")
        self.declined("approval_expired")

    def test_a_small_clock_correction_is_fine_and_a_large_one_needs_a_new_approval(self):
        self.approve()
        self.now -= CLOCK_STEP
        self.assertEqual(self.ledger.status()["state"], "on")
        self.now -= 1
        with self.assertRaisesRegex(CapacityError, "clock"):
            self.demand()
        self.now += 2 * CLOCK_STEP
        self.assertEqual(self.open().status()["state"], "off")


class Crash(BaseException):
    pass


class Aws:
    """One slot. Remembers launch tokens, loses replies on request and lists servers late."""

    def __init__(self, clock):
        self.clock, self.servers, self.tokens, self.disks = clock, {}, {}, set()
        self.calls, self.most = [], 0
        self.lose_reply = self.refuse = None
        self.hidden = False

    def live(self):
        return [server for server in self.servers.values() if server["state"] != "terminated"]

    def occupants(self):
        return [] if self.hidden else [dict(server) for server in self.live()]

    def launch(self, request):
        self.calls.append("launch")
        if self.refuse:
            raise LaunchRefused(self.refuse)
        token = request["client_token"]
        if token not in self.tokens:
            if self.live():
                raise LaunchRefused("InvalidNetworkInterface.InUse")
            name = f"i-{len(self.servers) + 1:017x}"
            self.tokens[token] = name
            self.disks.add("vol-" + name[2:])
            self.servers[name] = {"id": name, "state": "pending", "attempt": token,
                                  "instance_type": request["instance_type"], "interface_id": request["interface_id"],
                                  "volumes": ["vol-" + name[2:]]}
            self.most = max(self.most, len(self.live()))
        if self.lose_reply:
            self.lose_reply = None
            raise TimeoutError("reply lost")
        return dict(self.servers[self.tokens[token]])

    def find(self, request, instance):
        name = self.tokens.get(request["client_token"])
        return [dict(self.servers[name])] if name and not self.hidden else []

    def terminate(self, instance):
        self.calls.append("terminate")
        self.end(instance)

    def end(self, instance):
        self.servers[instance].update(state="terminated", interface_id=None)
        self.disks.discard("vol-" + instance[2:])

    def leftover(self, request, volumes):
        return sorted(self.disks & set(volumes))


class WorkerTests(Base):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.runtime = Runtime(folder.name)

    def setUp(self):
        super().setUp()
        self.aws = Aws(lambda: self.now)
        self.servers = Mock()
        self.servers.enroll.return_value = self.runtime.server
        self.worker = self.new_worker()
        self.approve()

    def new_worker(self):
        return Worker(self.ledger, self.aws, self.servers, clock=lambda: self.now)

    def restart(self):
        self.ledger = self.open()
        self.worker = self.new_worker()

    def phase(self):
        server = self.ledger.status()["server"]
        return server and server["phase"]

    def last(self):
        with self.ledger.transaction() as (db, _):
            return dict(db.execute("SELECT * FROM attempts ORDER BY rowid DESC LIMIT 1").fetchone())

    def until(self, phase, steps=6):
        for _ in range(steps):
            if self.phase() == phase:
                return self.ledger.status()["server"]
            self.now += 10
            self.worker.step()
        self.assertEqual(self.phase(), phase)

    def serving(self):
        self.demand()
        server = self.until("ready")
        self.ledger.opening(server["id"])
        return server["id"]

    def retire(self, name):
        nonce = self.ledger.challenge(name)["nonce"]
        return self.ledger.retire(name, self.runtime.receipt(nonce, self.now))

    def test_a_whole_life(self):
        name = self.serving()
        self.now += 2 * HOUR
        self.worker.step()
        self.assertEqual(self.phase(), "open")
        self.retire(name)
        self.until(None)
        last = self.last()
        self.assertEqual((last["phase"], last["reason"]), ("ended", "empty"))
        self.assertEqual((self.aws.calls, self.aws.live(), self.aws.disks), (["launch", "terminate"], [], set()))
        spent = self.ledger.status()["committed_micros"]
        self.assertAlmostEqual(spent, 2 * hourly_rate(PLAN), delta=20_000)
        self.assertFalse(self.worker.step())
        self.demand()
        self.until("ready")

    def test_an_open_server_is_never_ended_without_a_receipt(self):
        name = self.serving()
        nonce = self.ledger.challenge(name)["nonce"]
        for receipt in (self.runtime.receipt(nonce, self.now, admission="closed"),
                        self.runtime.receipt("0" * 32, self.now),
                        self.runtime.receipt(nonce, self.now, blockers=[{"reason": "sleeping", "count": 1}],
                                             result="not_empty")):
            with self.assertRaises(ReceiptError):
                self.ledger.retire(name, receipt)
        # A newer value replaces the older one.
        old = self.runtime.receipt(nonce, self.now)
        self.ledger.challenge(name)
        with self.assertRaises(ReceiptError):
            self.ledger.retire(name, old)
        self.ledger.disable(1)
        for _ in range(5):
            self.now += 20 * HOUR
            self.worker.step()
        server = self.ledger.status()["server"]
        self.assertEqual((server["phase"], server["overdue"]), ("open", True))
        self.assertNotIn("terminate", self.aws.calls)
        # Switched off and past its time, it can still go once it is empty.
        self.retire(name)
        self.until(None)
        self.assertEqual(self.aws.live(), [])

    def end(self, exact, assertion=None):
        return self.ledger.end(exact, assertion or {"signature": "owner"}, trust="/root/passkeys", verify=self.verify)

    def test_the_owner_can_end_a_server_that_still_holds_work(self):
        name = self.serving()
        # Switched off, long past its time, and the server gives no receipt.
        self.ledger.disable(1)
        self.now += 100 * DAY
        self.worker.step()
        self.assertEqual((self.phase(), self.ledger.status()["server"]["overdue"]), ("open", True))
        losses = {"sandboxes": 2, "sha256": "a" * 64, "server_answered": False}
        old = self.ledger.prepare_end(name, losses)["exact"]
        exact = self.ledger.prepare_end(name, losses)["exact"]
        request = json.loads(exact)
        self.assertEqual({key: request[key] for key in ("format", "server", "host_id", "instance_id", "losses", "confirmation")}, {
            "format": END_FORMAT, "server": name, "host_id": "extra-1", "instance_id": self.last()["instance"],
            "losses": losses, "confirmation": "DELETE extra-1"})
        self.assertEqual({key: request[key] for key in SCOPE}, self.scope)
        # Preparing alone ends nothing, and only the newest request counts.
        self.worker.step()
        self.verify.reset_mock()
        for wrong in (old, exact.replace('"sandboxes":2', '"sandboxes":0'), EXACT, None):
            with self.assertRaises(CapacityError):
                self.end(wrong)
        self.verify.assert_not_called()
        self.verify.side_effect = ValueError("wrong passkey")
        with self.assertRaises(ValueError):
            self.end(exact)
        self.verify.side_effect = None
        self.assertEqual((self.phase(), self.aws.calls), ("open", ["launch"]))
        self.assertEqual(self.end(exact)["server"]["phase"], "terminating")
        self.verify.assert_called_with("/root/passkeys", exact, {"signature": "owner"}, form=END_FORMAT)
        # A lost answer, then a restart of the manager before AWS heard anything.
        self.restart()
        self.assertEqual(self.end(exact)["server"]["phase"], "terminating")
        with self.assertRaises(CapacityError):
            self.end(exact, {"signature": "another"})
        with self.assertRaises(CapacityError):
            self.ledger.prepare_end(name, losses)
        self.until(None)
        last = self.last()
        self.assertEqual((last["phase"], last["reason"], last["receipt"]), ("ended", "ended_by_owner", None))
        self.assertEqual((last["end_request"], json.loads(last["end_assertion"])), (exact, {"signature": "owner"}))
        self.assertEqual((self.aws.live(), self.aws.disks), ([], set()))
        self.assertIn(("terminating", "ended_by_owner"),
                      [(event["kind"], event["detail"]) for event in self.ledger.status()["events"]])

    def test_a_server_with_a_protected_sandbox_is_never_ended(self):
        name = self.serving()
        silent = {"sandboxes": 1, "sha256": "a" * 64, "server_answered": False}
        answered = silent | {"server_answered": True}

        def inventory(*reasons, nonce=None, **changes):
            blockers = [{"reason": reason, "count": 1} for reason in ("admission_open", *reasons)]
            return self.runtime.receipt(nonce or self.ledger.challenge(name)["nonce"], self.now,
                                        **{"admission": "open", "result": "not_empty", "blockers": blockers} | changes)

        with self.assertRaisesRegex(CapacityError, "receipt value first"):
            self.ledger.prepare_end(name, answered, inventory(nonce="n" * 32))
        old = self.ledger.prepare_end(name, answered, inventory("awake"))["exact"]
        with self.assertRaisesRegex(CapacityError, "protected"):
            self.ledger.prepare_end(name, answered, inventory("awake", "protected"))
        # The refusal also cancels the request from before, and lasts when the server is silent or this manager restarts.
        self.restart()
        with self.assertRaises(CapacityError):
            self.end(old)
        with self.assertRaisesRegex(CapacityError, "protected"):
            self.ledger.prepare_end(name, silent)
        # Only a sound, newer answer changes that.
        for token in (lambda: inventory("inventory_unavailable"), lambda: inventory(nonce="n" * 32),
                      lambda: inventory(host_id="other"), lambda: inventory(blockers=None),
                      lambda: inventory(iat=self.now - 90, exp=self.now - 30), lambda: "a.b.c", lambda: 7):
            # Each is made just before its use, so that its nonce is the current one.
            with self.assertRaises(ValueError):
                self.ledger.prepare_end(name, answered, token())
        for losses, token in ((silent, inventory("awake")), (answered, None)):
            with self.assertRaisesRegex(CapacityError, "whether the server answered"):
                self.ledger.prepare_end(name, losses, token)
        with self.assertRaisesRegex(CapacityError, "protected"):
            self.ledger.prepare_end(name, silent)
        self.assertEqual((self.phase(), self.aws.calls), ("open", ["launch"]))
        exact = self.ledger.prepare_end(name, answered, inventory("awake"))["exact"]
        self.assertTrue(json.loads(exact)["losses"]["server_answered"])
        # Protected after the approval: the signed request alone is not enough.
        def protect(value):
            with self.ledger.transaction() as (db, now):
                self.ledger.move(db, now, db.execute("SELECT * FROM attempts WHERE id=?", (name,)).fetchone(), protected=value)
        protect(1)
        with self.assertRaisesRegex(CapacityError, "protected"):
            self.end(exact)
        self.worker.step()
        self.assertEqual((self.phase(), self.aws.calls), ("open", ["launch"]))
        protect(0)
        self.assertEqual(self.end(exact)["server"]["phase"], "terminating")

    def test_a_request_to_end_a_server_is_short_lived_and_for_an_opened_one(self):
        losses = {"sandboxes": 0, "sha256": "a" * 64, "server_answered": False}
        self.demand()
        with self.assertRaises(CapacityError):
            self.ledger.prepare_end(self.until("ready")["id"], losses)
        name = self.ledger.status()["server"]["id"]
        self.ledger.opening(name)
        for wrong in ({}, {**losses, "sandboxes": -1}, {**losses, "sha256": "x"}, {**losses, "server_answered": 1}):
            with self.assertRaises(ValueError):
                self.ledger.prepare_end(name, wrong)
        with self.assertRaises(CapacityError):
            self.ledger.prepare_end(name, losses, epoch=str(uuid4()))
        exact = self.ledger.prepare_end(name, losses)["exact"]
        self.now += END_SECONDS
        with self.assertRaises(CapacityError):
            self.end(exact)
        self.assertEqual(self.phase(), "open")
        # The normal end still works, and the request is worth nothing afterwards.
        exact = self.ledger.prepare_end(name, losses)["exact"]
        self.retire(name)
        with self.assertRaises(CapacityError):
            self.end(exact)
        self.until(None)
        self.assertEqual(self.last()["reason"], "empty")

    def test_retiring_cannot_be_taken_back(self):
        name = self.serving()
        nonce = self.ledger.challenge(name)["nonce"]
        receipt = self.runtime.receipt(nonce, self.now)
        self.ledger.retire(name, receipt)
        self.assertEqual(self.ledger.retire(name, receipt)["server"]["phase"], "terminating")
        for call in (self.ledger.opening, self.ledger.challenge):
            with self.assertRaises(CapacityError):
                call(name)

    def test_a_server_that_was_not_opened_cannot_be_retired_with_a_receipt(self):
        self.demand()
        server = self.until("ready")
        with self.assertRaises(CapacityError):
            self.ledger.challenge(server["id"])
        with self.assertRaises(CapacityError):
            self.ledger.retire(server["id"], self.runtime.receipt("n" * 32, self.now))

    def test_a_lost_launch_reply_finds_the_same_server(self):
        for hidden in (False, True):
            with self.subTest(hidden=hidden):
                self.aws.lose_reply, self.aws.hidden = True, hidden
                self.demand()
                with self.assertRaises(TimeoutError):
                    self.worker.step()
                self.restart()
                self.now += 10
                self.worker.step()
                self.aws.hidden = False
                server = self.until("ready")
                self.ledger.opening(server["id"])
                self.retire(server["id"])
                self.until(None)
                self.assertEqual(self.aws.most, 1)
        self.assertEqual(len(self.aws.servers), 2)

    def test_a_launch_that_never_shows_up_is_settled_after_a_long_look(self):
        self.demand()
        self.aws.launch = Mock(side_effect=TimeoutError)
        with self.assertRaises(TimeoutError):
            self.worker.step()
        self.now += REPEAT_SECONDS
        self.worker.step()
        calls = self.aws.launch.call_count
        self.now += MISSING_SECONDS - 1
        self.worker.step()
        self.assertEqual(self.phase(), "launching")
        self.now += 1
        self.worker.step()
        self.assertEqual((self.phase(), self.last()["reason"], self.aws.launch.call_count), (None, "not_started", calls))
        self.assertEqual(self.ledger.status()["committed_micros"], 0)

    def test_a_refused_repeat_does_not_settle_an_unknown_first_launch(self):
        self.aws.lose_reply, self.aws.hidden = True, True
        self.demand()
        with self.assertRaises(TimeoutError):
            self.worker.step()
        self.aws.refuse = "InsufficientInstanceCapacity"
        self.now += 10
        self.worker.step()
        self.assertEqual(self.phase(), "launching")
        self.aws.hidden = False
        self.until("ready")

    def test_refusals_cost_nothing_and_wait_longer_each_time(self):
        self.aws.refuse = "InsufficientInstanceCapacity"
        waits = []
        for _ in range(4):
            self.demand()
            self.worker.step()
            self.assertEqual(self.last()["reason"], "InsufficientInstanceCapacity")
            self.declined("waiting_after_failure")
            waits.append(self.ledger.status()["next_start_at"] - self.now)
            self.now += waits[-1]
        self.assertEqual(waits, [300, 600, 1200, 2400])
        self.assertEqual(self.ledger.status()["committed_micros"], 0)
        self.demand()
        self.worker.step()
        self.aws.refuse = None
        self.approve()
        self.demand()

    def test_switching_off_before_the_launch_starts_nothing(self):
        self.demand()
        self.ledger.disable(1)
        self.worker.step()
        self.assertEqual((self.phase(), self.last()["reason"], self.aws.calls), (None, "switched_off", []))

    def test_a_server_that_is_already_in_the_slot_stops_a_launch(self):
        other = {"id": "i-other", "state": "running", "attempt": None, "instance_type": "c8i.2xlarge",
                 "interface_id": PLAN["slot"]["interface_id"], "volumes": []}
        self.demand()
        self.aws.servers["i-other"] = other
        self.worker.swept = self.now
        self.worker.step()
        self.assertEqual((self.phase(), self.last()["reason"], self.aws.calls), (None, "slot_in_use", []))
        self.assertEqual(self.ledger.status()["unknown_servers"],
                         [{"instance_id": "i-other", "instance_type": "c8i.2xlarge"}])
        # It stays visible, is never ended, and blocks new launches also after the pause.
        self.now += DAY
        self.restart()
        self.worker.step()
        self.declined("slot_in_use")
        self.assertEqual((self.aws.calls, len(self.ledger.status()["unknown_servers"])), ([], 1))
        del self.aws.servers["i-other"]
        self.now += SWEEP_SECONDS
        self.worker.step()
        self.assertEqual(self.ledger.status()["unknown_servers"], [])
        self.demand()

    def test_a_tag_of_another_setups_launch_is_unknown_too(self):
        self.aws.servers["i-other"] = {"id": "i-other", "state": "running", "attempt": str(uuid4()),
                                       "instance_type": "c8i.2xlarge", "interface_id": "eni-x", "volumes": []}
        self.assertFalse(self.worker.step())
        self.declined("slot_in_use")
        self.assertEqual(self.aws.calls, [])

    def lost(self):
        """A launch that worked in AWS while every reply and every list hid it."""
        self.aws.lose_reply, self.aws.hidden = True, True
        self.demand()
        with self.assertRaises(TimeoutError):
            self.worker.step()
        self.now += REPEAT_SECONDS
        self.worker.step()
        self.now += MISSING_SECONDS
        self.worker.step()
        self.assertEqual((self.phase(), self.last()["reason"]), (None, "not_started"))
        self.assertEqual((len(self.aws.live()), self.ledger.status()["committed_micros"]), (1, 0))
        self.aws.hidden = False

    def test_a_server_that_appears_after_its_launch_was_given_up_ends_and_is_paid_for(self):
        self.lost()
        self.now += SWEEP_SECONDS
        self.worker.step()
        server = self.ledger.status()["server"]
        self.assertEqual(server["reason"], "found_late")
        self.assertGreater(self.ledger.status()["committed_micros"], 20 * hourly_rate(PLAN))
        self.until(None)
        self.assertEqual((self.aws.live(), self.aws.most, self.last()["reason"]), ([], 1, "found_late"))
        self.assertGreater(self.ledger.status()["committed_micros"], 0)
        with self.ledger.transaction() as (db, _):
            self.assertEqual(db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0], 1)

    def test_a_late_server_that_a_new_launch_meets_is_ended_first(self):
        self.lost()
        self.now += 300
        self.worker.swept = self.now
        second = self.demand()
        self.worker.step()
        server = self.ledger.status()["server"]
        self.assertNotEqual(server["id"], second["id"])
        self.assertEqual((server["phase"], server["reason"]), ("terminating", "found_late"))
        self.until(None)
        self.assertEqual((self.aws.live(), self.aws.most, self.ledger.status()["unknown_servers"]), ([], 1, []))
        self.now += HOUR
        self.demand()
        self.until("ready")

    def test_a_late_server_that_held_sandboxes_still_needs_a_receipt(self):
        for disks, phase in (([], None), (["vol-1"], "terminating")):
            with self.subTest(phase=phase):
                self.setUp()
                self.held_and_hidden(disks, phase)

    def held_and_hidden(self, disks, phase):
        name = self.serving()
        self.aws.hidden = True
        with patch.object(self.aws, "leftover", return_value=disks):
            for _ in range(4):
                self.now += MISSING_SECONDS
                self.worker.step()
        self.assertEqual(self.phase(), phase)
        self.now += 2 * DAY
        self.aws.hidden = False
        self.now += SWEEP_SECONDS
        self.worker.step()
        self.assertEqual((self.ledger.status()["server"]["id"], self.phase()), (name, "open"))
        self.now += DAY
        # Its cost counts once, also past the time that was paid for.
        cost = self.ledger.status()["server"]["cost_micros"]
        self.assertAlmostEqual(self.ledger.status()["committed_micros"], cost, delta=50_000)
        self.worker.step()
        self.assertNotIn("terminate", self.aws.calls)
        self.retire(name)
        self.until(None)
        self.assertEqual(self.aws.live(), [])

    def test_an_overdue_server_blocks_new_ones_and_its_real_cost_uses_up_the_month(self):
        self.approve(monthly=60_000_000)
        name = self.serving()
        self.now += 8 * DAY
        self.worker.step()
        status = self.ledger.status()
        self.assertTrue(status["server"]["overdue"])
        self.assertGreater(status["committed_micros"], status["monthly_micros"])
        self.assertEqual(self.demand()["id"], name)
        self.assertEqual(self.aws.most, 1)
        self.retire(name)
        self.until(None)
        self.assertGreater(self.ledger.status()["committed_micros"], status["monthly_micros"])
        self.declined("budget_reached")

    def test_a_server_that_does_not_match_is_shown_and_left_alone(self):
        name = self.serving()
        self.retire(name)
        server = self.aws.live()[0]
        self.aws.servers[server["id"]]["interface_id"] = "eni-other"
        self.worker.step()
        self.assertEqual(self.ledger.status()["server"]["reason"], "unexpected_server")
        self.assertNotIn("terminate", self.aws.calls)

    def test_a_server_that_never_gets_ready_or_used_ends_without_a_receipt(self):
        self.servers.enroll.return_value = None
        self.demand()
        self.until("starting")
        self.now += 1200
        self.until(None)
        self.assertEqual(self.last()["reason"], "did_not_start")
        self.assertGreater(self.ledger.status()["committed_micros"], 0)
        self.servers.enroll.return_value = self.runtime.server
        self.now += 300
        self.demand()
        self.until("ready")
        self.now += UNUSED_SECONDS
        self.until(None)
        self.assertEqual((self.last()["reason"], self.aws.live()), ("not_used", []))

    def test_a_server_that_ended_by_itself_is_settled(self):
        for later, reason in ((HOUR, "stopped_in_aws"), (DAY, "lifetime_ended")):
            with self.subTest(reason):
                self.serving()
                self.now += later
                self.aws.end(self.aws.live()[0]["id"])
                self.until(None)
                self.assertEqual(self.last()["reason"], reason)
        self.assertNotIn("terminate", self.aws.calls)

    def test_a_short_gap_in_the_list_is_not_the_end_of_a_server(self):
        self.serving()
        self.aws.hidden = True
        self.worker.step()
        self.now += MISSING_SECONDS - 1
        self.worker.step()
        self.aws.hidden = False
        self.worker.step()
        self.aws.hidden = True
        self.now += MISSING_SECONDS
        self.worker.step()
        self.assertEqual(self.phase(), "open")

    def test_a_disk_that_remains_keeps_the_record_open(self):
        name = self.serving()
        self.retire(name)
        self.aws.disks.add("vol-extra")
        with self.ledger.change(name, "terminating") as (db, now, row):
            self.ledger.move(db, now, row, volumes=canonical([*json.loads(row["volumes"]), "vol-extra"]))
        for _ in range(4):
            self.now += 10
            self.worker.step()
        self.assertEqual(self.ledger.status()["server"]["reason"], "disk_remains")
        self.aws.disks.clear()
        self.until(None)

    def test_a_crash_at_every_point_never_loses_a_late_server(self):
        """The late server is met by the regular look at the slot, or by a new launch."""
        def life(crash_at, launching):
            self.setUp()
            self.lost()
            self.now += SWEEP_SECONDS
            if launching:
                self.worker.swept = self.now
                self.demand()
            count = 0

            def watched(call):
                def run(*args, **kwargs):
                    nonlocal count
                    for part in (lambda: None, lambda: call(*args, **kwargs)):
                        result = part()
                        count += 1
                        if count == crash_at:
                            raise Crash
                    return result
                return run

            for name in ("launch", "terminate", "find", "occupants", "leftover"):
                setattr(self.aws, name, watched(getattr(self.aws, name)))
            move = watched(Ledger.move)
            with patch.object(Ledger, "move", lambda *args, **kwargs: move(*args, **kwargs)):
                for _ in range(20):
                    try:
                        self.worker.step()
                    except Crash:
                        self.restart()
                    self.now += 10
            with self.ledger.transaction() as (db, _):
                rows = db.execute("SELECT * FROM attempts ORDER BY rowid").fetchall()
                paid = db.execute("SELECT COUNT(DISTINCT attempt) FROM spend").fetchone()[0]
            self.assertEqual((self.aws.live(), self.aws.disks, self.aws.most), ([], set(), 1))
            self.assertEqual([(row["phase"], row["reason"]) for row in rows],
                             [("ended", "found_late"), ("ended", "slot_in_use")][:1 + launching])
            self.assertEqual((paid, self.ledger.status()["unknown_servers"]), (1, []))
            return count

        for launching in (False, True):
            points = life(0, launching)
            self.assertGreater(points, 15)
            for crash_at in range(1, points + 1):
                with self.subTest(launching=launching, crash_at=crash_at):
                    life(crash_at, launching)

    def test_a_crash_at_every_point_never_leaves_a_second_or_forgotten_server(self):
        """Stops the manager before and after each save and each AWS call in turn, then starts it again."""
        def life(crash_at):
            self.setUp()
            count = 0

            def point():
                nonlocal count
                count += 1
                if count == crash_at:
                    raise Crash

            def watched(call):
                def run(*args, **kwargs):
                    point()
                    result = call(*args, **kwargs)
                    point()
                    return result
                return run

            for name in ("launch", "terminate", "find", "occupants", "leftover"):
                setattr(self.aws, name, watched(getattr(self.aws, name)))
            commit = Ledger.move

            def move(ledger, *args, **kwargs):
                point()
                commit(ledger, *args, **kwargs)
                point()

            signal = str(uuid4())
            with patch.object(Ledger, "move", move):
                for _ in range(60):
                    self.now += 10
                    try:
                        server = self.ledger.status()["server"]
                        if server is None and self.aws.servers:
                            break
                        if server is None:
                            self.ledger.demand(signal)
                        elif server["phase"] == "ready":
                            self.ledger.opening(server["id"])
                        elif server["phase"] == "open":
                            self.retire(server["id"])
                        else:
                            self.worker.step()
                    except Crash:
                        self.restart()
            self.assertIsNone(self.ledger.status()["server"], crash_at)
            self.assertEqual((len(self.aws.servers), self.aws.most, self.aws.live(), self.aws.disks),
                             (1, 1, [], set()), crash_at)
            self.assertEqual(self.last()["reason"], "empty", crash_at)
            return count

        points = life(None)
        self.assertGreater(points, 25)
        for crash_at in range(1, points + 1):
            life(crash_at)


class ServiceTests(Base):
    def setUp(self):
        super().setUp()
        from automatic_capacity_service import Handler
        address = str(Path(self.temp.name) / "s")
        self.server = socketserver.UnixStreamServer(address, Handler)
        self.installed = INSTALLED
        self.server.config, self.server.ledger = {"passkeys": "/root/passkeys"}, self.ledger
        self.server.setup = Mock(installed=lambda: self.installed)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.address = address

    def ask(self, **command):
        with socket.socket(socket.AF_UNIX) as connection:
            connection.connect(self.address)
            connection.sendall(canonical(command).encode() + b"\n")
            return json.loads(connection.makefile("rb").read())

    def test_the_owner_flow_over_the_socket(self):
        epoch = self.scope["epoch"]
        status = self.ask(action="status")
        self.assertEqual((status["state"], status["offers"][0]["instance_type"], status["default_lifetime_seconds"]),
                         ("off", "c8i.2xlarge", DAY))
        self.assertEqual(self.ask(action="demand", demand_id=str(uuid4()), epoch=epoch), {"declined": "off"})
        review = self.ask(action="prepare", instance_type="m8i.2xlarge", lifetime_seconds=DAY, monthly_micros=50_000_000)
        self.assertEqual(review["longest_lease_seconds"], longest_lease(parse(review["exact"])))
        assertion = dict.fromkeys(("credential_id", "authenticator_data", "client_data_json", "signature"), "x")
        with patch("automatic_capacity.subprocess.run"):
            self.assertEqual(self.ask(action="approve", exact=review["exact"], assertion=assertion)["state"], "on")
        server = self.ask(action="demand", demand_id=str(uuid4()), epoch=epoch)["server"]
        self.assertEqual((server["phase"], server["instance_type"]), ("reserved", "m8i.2xlarge"))
        rejected = {"error": "automatic_capacity_request_rejected"}
        for action in ("opening", "challenge"):
            self.assertEqual(self.ask(action=action, server=server["id"], epoch=epoch), rejected)
        self.assertEqual(self.ask(action="retire", server=server["id"], receipt="a.b.c", epoch=epoch), rejected)
        self.assertEqual(self.ask(action="terminate", server=server["id"], epoch=epoch), rejected)
        losses = {"sandboxes": 1, "sha256": "a" * 64, "server_answered": False}
        self.assertEqual(self.ask(action="prepare_end", server=server["id"], losses=losses, inventory=None, epoch=epoch), rejected)
        self.assertEqual(self.ask(action="end", exact="{}", assertion=assertion, epoch=epoch), rejected)
        self.assertEqual(self.ask(action="demand", demand_id=str(uuid4()), epoch=str(uuid4())), rejected)
        self.assertEqual(self.ask(action="disable", revision=1, epoch=epoch)["state"], "off")

    def test_the_owner_ends_a_server_over_the_socket(self):
        epoch = self.scope["epoch"]
        self.approve()
        name = self.demand()["id"]
        with self.ledger.change(name, "reserved") as (db, now, row):
            self.ledger.move(db, now, row, "open", opened_at=now, instance="i-00000000000000001", server='{"host_id":"extra-1"}')
        exact = self.ask(action="prepare_end", server=name, epoch=epoch,
                         losses={"sandboxes": 1, "sha256": "a" * 64, "server_answered": False}, inventory=None)["exact"]
        assertion = dict.fromkeys(("credential_id", "authenticator_data", "client_data_json", "signature"), "x")
        rejected = {"error": "automatic_capacity_request_rejected"}
        with patch("automatic_capacity.subprocess.run") as run:
            self.assertEqual(self.ask(action="end", exact=exact, assertion={**assertion, "signature": 1}, epoch=epoch), rejected)
            self.assertEqual(self.ask(action="end", exact=exact, assertion=assertion, epoch=str(uuid4())), rejected)
            run.assert_not_called()
            run.side_effect = subprocess.CalledProcessError(1, "pilot")
            self.assertEqual(self.ask(action="end", exact=exact, assertion=assertion, epoch=epoch), rejected)
            run.side_effect = None
            self.assertEqual(self.ask(action="end", exact=exact, assertion=assertion, epoch=epoch)["server"]["phase"], "terminating")
            self.assertEqual(json.loads(run.call_args.kwargs["input"])["manifest"], END_FORMAT + "\n" + exact)

    def test_nothing_starts_before_the_setup_is_ready_or_after_it_changed(self):
        self.approve()
        demand = {"action": "demand", "demand_id": str(uuid4()), "epoch": self.scope["epoch"]}
        self.assertEqual(self.ask(action="status")["state"], "on")
        self.installed = INSTALLED | {"main_instance_id": "i-0000000000000beef"}
        self.assertEqual(self.ask(**demand), {"declined": "setup_changed"})
        self.assertEqual(self.ask(action="status")["state"], "setup_changed")
        self.installed = None
        self.assertEqual(self.ask(**demand), {"declined": "not_available"})
        self.assertEqual(self.ask(action="prepare", instance_type="c8i.2xlarge", lifetime_seconds=DAY,
                                  monthly_micros=50_000_000), {"declined": "not_available"})
        self.assertEqual(self.ask(action="status")["offers"], [])
        self.assertIsNone(self.ledger.status()["server"])
        # New prices alone change nothing. The launch itself compares AWS's price with the approved one.
        self.installed = INSTALLED | {"price_version": "example-v2", "offers": [
            offer | {"compute_micros_per_hour": 1} for offer in INSTALLED["offers"]]}
        self.assertEqual(self.ask(**demand)["server"]["phase"], "reserved")


if __name__ == "__main__":
    unittest.main()
