"""Root-owned approval, spending and server record for one automatic extra server."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
from uuid import uuid4

from automatic_capacity_plan import (
    APPROVAL_SECONDS, END_FORMAT, END_SECONDS, FORMAT, HOUR, MIN_LIFETIME, SHUTDOWN_SECONDS, billing_month, canonical,
    digest, fields, hourly_rate, longest_lease, match, modeled_cost, number, parse, still_offered, uuid_text,
)
from elastic_receipt import holds_protected, verify_empty, verify_inventory

SCOPE = ("account_id", "aws_account_id", "setup_id", "manager_id", "epoch")
SCHEMA = """
CREATE TABLE setup (id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL,
  high_water INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, unknown TEXT NOT NULL DEFAULT '[]');
CREATE TABLE plans (revision INTEGER PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, exact TEXT NOT NULL,
  sha256 TEXT UNIQUE NOT NULL, assertion TEXT, approved_at INTEGER, revoked_at INTEGER);
CREATE TABLE attempts (id TEXT PRIMARY KEY, demand_id TEXT UNIQUE NOT NULL,
  revision INTEGER NOT NULL REFERENCES plans(revision), started INTEGER NOT NULL,
  lease_deadline INTEGER NOT NULL, stop_at INTEGER NOT NULL, funded_until INTEGER NOT NULL,
  phase TEXT NOT NULL, request TEXT NOT NULL,
  dispatches INTEGER NOT NULL DEFAULT 0, dispatched_at INTEGER, missing_since INTEGER,
  instance TEXT, volumes TEXT, server TEXT, ready_at INTEGER, opened_at INTEGER,
  nonce TEXT, receipt TEXT, protected INTEGER NOT NULL DEFAULT 0, end_request TEXT, end_assertion TEXT, reason TEXT, ended INTEGER);
CREATE UNIQUE INDEX single_open_slot ON attempts ((1)) WHERE ended IS NULL;
CREATE TABLE spend (attempt TEXT NOT NULL REFERENCES attempts(id), month TEXT NOT NULL,
  micros INTEGER NOT NULL CHECK(micros >= 0), PRIMARY KEY(attempt, month));
CREATE TABLE history (sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL,
  revision INTEGER NOT NULL, attempt TEXT, detail TEXT);
"""
# reserved -> launching -> starting -> ready -> open -> terminating -> ended
FIRST_PAUSE = 300
LONGEST_PAUSE = 6 * HOUR
# Time servers correct small errors all the time. A larger step back could hide spending.
CLOCK_STEP = 300


def verify_passkey(trust, exact, assertion, *, form=FORMAT):
    proof = canonical({"manifest": form + "\n" + exact, "assertion": assertion})
    subprocess.run(["/usr/local/bin/pilot", "verify-fleet-approval", "--trust", str(trust)],
                   input=proof.encode(), stdout=subprocess.DEVNULL, check=True, timeout=5)


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CapacityError(ValueError):
    pass


class Declined(CapacityError):
    """A normal reason not to start a server. The Console shows it to the owner."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Ledger:
    def __init__(self, path, scope, *, clock=lambda: int(time.time())):
        self.path = Path(path)
        self.scope = {key: scope[key] for key in SCOPE}
        self.clock = clock

    def initialize(self):
        """Explicit provisioning only. A missing journal during normal operation is an error."""
        with self.path.open("xb"):
            pass
        self.path.chmod(0o600)
        with self.connect() as db:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO setup (id,scope,high_water) VALUES (1,?,?)",
                       (canonical(self.scope), self.clock()))
        if hasattr(os, "O_DIRECTORY"):
            parent = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True, isolation_level=None,
                             timeout=10)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    @contextmanager
    def transaction(self, *, advancing=False):
        blocked = False
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            setup = db.execute("SELECT * FROM setup WHERE id=1").fetchone()
            if setup is None or setup["scope"] != canonical(self.scope):
                raise CapacityError("automatic capacity journal belongs to another manager")
            current = self.clock()
            now = max(current, setup["high_water"])
            if current < setup["high_water"] - CLOCK_STEP:
                # Require a fresh approval after the wall clock catches up.
                db.execute("UPDATE setup SET enabled=0 WHERE id=1")
                if setup["enabled"]:
                    active = self.approved(db)
                    self.event(db, now, "clock_invalid", active["revision"])
                    db.execute("UPDATE plans SET revoked_at=? WHERE revision=?", (now, active["revision"]))
                blocked = advancing
            db.execute("UPDATE setup SET high_water=? WHERE id=1", (now,))
            if not blocked:
                yield db, now
            db.commit()
        if blocked:
            raise CapacityError("automatic capacity clock moved backwards")

    @staticmethod
    def approved(db):
        return db.execute("SELECT * FROM plans WHERE approved_at IS NOT NULL ORDER BY revision DESC LIMIT 1").fetchone()

    @staticmethod
    def enabled(db):
        return bool(db.execute("SELECT enabled FROM setup").fetchone()[0])

    @staticmethod
    def event(db, now, kind, revision, attempt=None, detail=None):
        db.execute("INSERT INTO history (at,kind,revision,attempt,detail) VALUES (?,?,?,?,?)",
                   (now, kind, revision, attempt, detail))

    def prepare(self, installed, request):
        """Build the next review from the parts and prices installed on this manager."""
        offer = next((offer for offer in installed["offers"]
                      if offer["instance_type"] == request["instance_type"]), None)
        if offer is None:
            raise CapacityError("this server type is not available as an extra server")
        with self.transaction(advancing=True) as (db, now):
            prior = db.execute("SELECT COALESCE(MAX(revision),0) FROM plans").fetchone()[0]
            exact = canonical({
                **self.scope, **{key: installed[key] for key in ("runtime_version", "guest_sha256", "main_instance_id")},
                # Each server type has its own template, with the disks and sandbox count that fit it.
                "slot": {**installed["slot"], **{key: offer[key] for key in ("template_id", "template_version",
                                                                            "template_sha256")}},
                "format": FORMAT, "revision": prior + 1, "nonce": str(uuid4()),
                "issued_at": now, "expires_at": now + APPROVAL_SECONDS,
                "server": {key: offer[key] for key in ("instance_type", "sandboxes")},
                "pricing": {"currency": "USD", "period": "UTC-month", "source_version": installed["price_version"],
                            **{key: offer[key] for key in ("compute_micros_per_hour", "storage_micros_per_hour",
                                                           "launch_micros")}},
                "limits": {**installed["limits"], "lifetime_seconds": request["lifetime_seconds"],
                           "monthly_micros": request["monthly_micros"]},
            })
            plan = parse(exact)
            db.execute("INSERT INTO plans (revision,nonce,exact,sha256) VALUES (?,?,?,?)",
                       (plan["revision"], plan["nonce"], exact, digest(exact)))
            self.event(db, now, "prepared", plan["revision"])
            return {"exact": exact, "longest_lease_seconds": longest_lease(plan)}

    def approve(self, exact, assertion, *, trust, verify=verify_passkey):
        plan = parse(exact)
        if any(plan[key] != value for key, value in self.scope.items()):
            raise CapacityError("automatic capacity plan is for another setup")
        revision = plan["revision"]
        encoded = canonical(assertion)
        if len(encoded) > 32768:
            raise CapacityError("automatic capacity assertion is too large")
        with self.transaction(advancing=True) as (db, now):
            saved = db.execute("SELECT * FROM plans WHERE revision=?", (revision,)).fetchone()
            if saved is None or saved["exact"] != exact:
                raise CapacityError("automatic capacity plan was not prepared on this manager")
            if saved["approved_at"] is not None and saved["assertion"] == encoded:
                return self.status(db, now)
            if (revision != db.execute("SELECT MAX(revision) FROM plans").fetchone()[0]
                    or saved["approved_at"] is not None or saved["revoked_at"] is not None
                    or not plan["issued_at"] <= now < plan["expires_at"]):
                raise CapacityError("automatic capacity approval is stale")
            verify(trust, exact, assertion)
            db.execute("UPDATE plans SET assertion=?, approved_at=? WHERE revision=?", (encoded, now, revision))
            db.execute("UPDATE setup SET enabled=1 WHERE id=1")
            self.event(db, now, "approved", revision)
            return self.status(db, now)

    def disable(self, through_revision, *, epoch=None):
        """Stops new servers. One that already runs still empties and retires under its own approval.

        A stale delivery cannot turn off a newer approval. Turning back on takes a new approval.
        """
        self.same_manager(epoch)
        with self.transaction() as (db, now):
            active = self.approved(db)
            if active and active["revision"] > through_revision:
                return self.status(db, now)
            was_enabled = self.enabled(db)
            db.execute("UPDATE setup SET enabled=0 WHERE id=1")
            changed = db.execute("UPDATE plans SET revoked_at=? WHERE revision<=? AND revoked_at IS NULL",
                                 (now, through_revision)).rowcount
            if changed or was_enabled:
                self.event(db, now, "disabled", through_revision)
            return self.status(db, now)

    def same_manager(self, epoch):
        if epoch is not None and epoch != self.scope["epoch"]:
            raise CapacityError("automatic capacity manager changed")

    def status(self, db=None, now=None, *, installed=None):
        if db is None:
            with self.transaction() as (connection, current):
                return self.status(connection, current, installed=installed)
        month = billing_month(now)
        saved = self.approved(db)
        plan = parse(saved["exact"]) if saved else None
        attempt = self.running(db)
        spent = self.committed(db, month)
        if attempt:
            original = self.attempt_plan(db, attempt)
            held = modeled_cost(original, attempt["started"], attempt["funded_until"])
            exposure = modeled_cost(original, attempt["started"], max(now, attempt["funded_until"]))
            spent += exposure.get(month, 0) - held.get(month, 0)
        state = "off"
        if self.enabled(db) and plan:
            state = "expired" if now >= plan["expires_at"] else "on"
            if state == "on" and installed is not None and not still_offered(plan, installed):
                state = "setup_changed"
        return {"state": state, "epoch": self.scope["epoch"], "month": month,
                "revision": plan["revision"] if plan else None,
                "expires_at": plan["expires_at"] if plan else None,
                "monthly_micros": plan["limits"]["monthly_micros"] if plan else None,
                "committed_micros": spent,
                "next_start_at": self.pause_ends(db, plan) if plan else None,
                "server": self.describe(db, attempt, now) if attempt else None,
                # Servers in the extra slot that this manager did not start. The owner has to look at them.
                "unknown_servers": self.unknown(db),
                "events": [dict(row) for row in db.execute("SELECT * FROM history ORDER BY sequence DESC LIMIT 100")]}

    def describe(self, db, attempt, now):
        plan = self.attempt_plan(db, attempt)
        enrolled = json.loads(attempt["server"]) if attempt["server"] else None
        return {"id": attempt["id"], "phase": attempt["phase"], "reason": attempt["reason"],
                "instance_id": attempt["instance"], "host_id": enrolled["host_id"] if enrolled else None,
                "instance_type": plan["server"]["instance_type"], "sandboxes": plan["server"]["sandboxes"],
                "started": attempt["started"], "opened_at": attempt["opened_at"],
                "lease_deadline": attempt["lease_deadline"], "stop_at": attempt["stop_at"],
                # The host's own timer has passed and AWS still has the server.
                "overdue": now >= attempt["funded_until"],
                "hourly_micros": hourly_rate(plan),
                "cost_micros": sum(modeled_cost(plan, attempt["started"], now).values())}

    @staticmethod
    def running(db):
        return db.execute("SELECT * FROM attempts WHERE ended IS NULL").fetchone()

    @staticmethod
    def unknown(db):
        return json.loads(db.execute("SELECT unknown FROM setup").fetchone()[0])

    @staticmethod
    def attempt_plan(db, attempt):
        return parse(db.execute("SELECT exact FROM plans WHERE revision=?", (attempt["revision"],)).fetchone()[0])

    def exact(self, revision):
        """The approved bytes, for the enrollment of a server that started under them."""
        with self.transaction() as (db, _):
            return db.execute("SELECT exact FROM plans WHERE revision=? AND approved_at IS NOT NULL",
                              (revision,)).fetchone()[0]

    @staticmethod
    def committed(db, month):
        return db.execute("SELECT COALESCE(SUM(micros),0) FROM spend WHERE month=?", (month,)).fetchone()[0]

    @staticmethod
    def book(db, attempt, plan, start, end):
        db.execute("DELETE FROM spend WHERE attempt=?", (attempt,))
        db.executemany("INSERT INTO spend VALUES (?,?,?)",
                       [(attempt, month, micros) for month, micros in modeled_cost(plan, start, end).items()])

    def affordable_lifetime(self, db, plan, now):
        """The full lifetime, or the longest shorter one that the budget still pays for."""
        limit = plan["limits"]["monthly_micros"]
        for lifetime in range(plan["limits"]["lifetime_seconds"], MIN_LIFETIME - 1, -HOUR // 2):
            costs = modeled_cost(plan, now, now + lifetime + SHUTDOWN_SECONDS)
            if all(self.committed(db, month) + micros <= limit for month, micros in costs.items()):
                return lifetime
        raise Declined("budget_reached")

    @staticmethod
    def pause_ends(db, plan):
        """Wait longer after every start in a row that failed. A new approval clears the pause."""
        failures, last = 0, None
        for row in db.execute("SELECT ended,opened_at FROM attempts WHERE revision=? AND ended IS NOT NULL "
                              "ORDER BY ended DESC, rowid DESC LIMIT 20", (plan["revision"],)):
            if row["opened_at"] is not None:
                break
            failures, last = failures + 1, last if last is not None else row["ended"]
        return last + min(FIRST_PAUSE * 2 ** (failures - 1), LONGEST_PAUSE) if failures else None

    def demand(self, demand_id, *, epoch=None, installed=None):
        """Reserve one server and its whole cost. The launch happens afterwards, from the saved request."""
        uuid_text(demand_id)
        self.same_manager(epoch)
        with self.transaction(advancing=True) as (db, now):
            known = db.execute("SELECT 1 FROM attempts WHERE demand_id=?", (demand_id,)).fetchone()
            if known or self.running(db):
                return self.status(db, now)
            saved = self.approved(db)
            if not saved or not self.enabled(db):
                raise Declined("off")
            plan = parse(saved["exact"])
            if now >= plan["expires_at"]:
                raise Declined("approval_expired")
            if installed is not None and not still_offered(plan, installed):
                raise Declined("setup_changed")
            if self.unknown(db):
                raise Declined("slot_in_use")
            pause = self.pause_ends(db, plan)
            if pause is not None and now < pause:
                raise Declined("waiting_after_failure")
            lifetime = self.affordable_lifetime(db, plan, now)
            attempt, stop = str(uuid4()), now + lifetime
            lease = stop - plan["limits"]["drain_seconds"]
            slot = plan["slot"]
            request = {"client_token": attempt, "template_id": slot["template_id"],
                       "template_version": slot["template_version"], "region": slot["region"],
                       "instance_type": plan["server"]["instance_type"], "interface_id": slot["interface_id"],
                       # A launch at a higher price than the approved one does not happen.
                       "compute_micros_per_hour": plan["pricing"]["compute_micros_per_hour"],
                       "tags": {"PaperplanesElasticAttempt": attempt,
                                "PaperplanesLeaseDeadline": utc(lease), "PaperplanesStopAt": utc(stop)}}
            db.execute("""INSERT INTO attempts (id,demand_id,revision,started,lease_deadline,stop_at,funded_until,
                          phase,request) VALUES (?,?,?,?,?,?,?,'reserved',?)""",
                       (attempt, demand_id, plan["revision"], now, lease, stop, stop + SHUTDOWN_SECONDS,
                        canonical(request)))
            self.book(db, attempt, plan, now, stop + SHUTDOWN_SECONDS)
            self.event(db, now, "reserved", plan["revision"], attempt)
            return self.status(db, now)

    @contextmanager
    def change(self, attempt_id, *phases):
        """Change one attempt if it is still in the phase that the caller acted on."""
        with self.transaction() as (db, now):
            attempt = db.execute("SELECT * FROM attempts WHERE id=?", (attempt_id,)).fetchone()
            if attempt is None or attempt["ended"] is not None or attempt["phase"] not in phases:
                raise CapacityError("extra server is in another phase")
            yield db, now, attempt

    def move(self, db, now, attempt, phase=None, **columns):
        """Save new columns. A new phase or reason also goes into the history."""
        phase = phase or attempt["phase"]
        names = ["phase", *columns]
        db.execute(f"UPDATE attempts SET {','.join(name + '=?' for name in names)} WHERE id=?",
                   (phase, *columns.values(), attempt["id"]))
        if phase != attempt["phase"] or columns.get("reason", attempt["reason"]) != attempt["reason"]:
            self.event(db, now, phase, attempt["revision"], attempt["id"], columns.get("reason"))

    def finish(self, db, now, attempt, reason, *, billable):
        if billable:
            self.book(db, attempt["id"], self.attempt_plan(db, attempt), attempt["started"], now)
        else:
            db.execute("DELETE FROM spend WHERE attempt=?", (attempt["id"],))
        self.move(db, now, attempt, "ended", ended=now, reason=reason)

    @staticmethod
    def needs_receipt(attempt):
        """It may hold sandboxes. AWS not listing it for a while does not change that. Only the owner can."""
        return attempt["opened_at"] is not None and attempt["receipt"] is None and attempt["end_assertion"] is None

    def reconcile(self, db, now, servers):
        """Account for every server that AWS shows in the slot, also when no launch is running.

        One of ours can appear long after its launch was given up. It gets its record and its cost back. If it
        was never opened it ends. If it was, it may hold sandboxes and still needs a receipt.
        """
        running, unknown = self.running(db), []
        for server in servers:
            if running and running["id"] == server["attempt"]:
                continue
            past = db.execute("SELECT * FROM attempts WHERE id=?", (server["attempt"],)).fetchone()
            if running or past is None or past["instance"] not in (None, server["id"]):
                unknown.append({"instance_id": server["id"], "instance_type": server["instance_type"]})
                continue
            kept = self.needs_receipt(past)
            self.book(db, past["id"], self.attempt_plan(db, past), past["started"], past["funded_until"])
            self.move(db, now, past, "open" if kept else "terminating", ended=None, missing_since=None,
                      instance=server["id"], reason=None if kept else "found_late",
                      volumes=canonical(sorted({*json.loads(past["volumes"] or "[]"), *server["volumes"]})))
            running = self.running(db)
        unknown.sort(key=lambda server: server["instance_id"])
        if unknown != self.unknown(db):
            db.execute("UPDATE setup SET unknown=?", (canonical(unknown),))
            active = self.approved(db)
            self.event(db, now, "unknown_servers", active["revision"] if active else 0,
                       detail=" ".join(server["instance_id"] for server in unknown) or None)

    def opening(self, attempt_id, *, epoch=None):
        """The Console calls this before it lets the server take sandboxes.

        From here on only an empty receipt can end the server early.
        """
        self.same_manager(epoch)
        with self.change(attempt_id, "ready", "open") as (db, now, attempt):
            if attempt["phase"] == "ready":
                if now >= attempt["lease_deadline"]:
                    raise CapacityError("extra server is too close to its end")
                self.move(db, now, attempt, "open", opened_at=now)
            return self.status(db, now)

    def challenge(self, attempt_id, *, epoch=None):
        """A one-time value for the empty receipt. Asking for one does not commit to anything."""
        self.same_manager(epoch)
        with self.change(attempt_id, "open") as (db, now, attempt):
            nonce = uuid4().hex
            self.move(db, now, attempt, nonce=nonce)
            return {"nonce": nonce}

    def retire(self, attempt_id, receipt, *, epoch=None):
        """One way: a server that gets here is terminated, also after a restart of this manager."""
        self.same_manager(epoch)
        with self.transaction() as (db, now):
            attempt = db.execute("SELECT * FROM attempts WHERE id=?", (attempt_id,)).fetchone()
            if attempt is None or attempt["opened_at"] is None:
                raise CapacityError("extra server never took sandboxes")
            if attempt["phase"] != "open":
                return self.status(db, now)
            if attempt["nonce"] is None:
                raise CapacityError("ask for a receipt value first")
            verify_empty(json.loads(attempt["server"]), receipt, account_id=self.scope["account_id"],
                         nonce=attempt["nonce"], now=self.clock())
            self.move(db, now, attempt, "terminating", receipt=receipt, reason="empty")
            return self.status(db, now)

    def prepare_end(self, attempt_id, losses, inventory=None, *, epoch=None):
        """The exact bytes for an owner who ends a server that may still hold work.

        `losses` is what the Console found and shows: how many sandboxes, the digest of that list, and whether the
        server itself answered. This works without the server, the switch or a valid plan.

        `inventory` is the server's own signed answer to this manager's latest value, or None when it gives none.
        A server whose last answer showed a protected sandbox is never ended, also when it is silent now.
        """
        self.same_manager(epoch)
        fields(losses, "sandboxes sha256 server_answered")
        number(losses["sandboxes"], low=0)
        match(losses["sha256"], "sha256")
        if type(losses["server_answered"]) is not bool:
            raise CapacityError("invalid list of losses")
        if losses["server_answered"] != (inventory is not None):
            raise CapacityError("the list of losses must say whether the server answered")
        with self.change(attempt_id, "open") as (db, now, attempt):
            protected = bool(attempt["protected"])
            if inventory is not None:
                if attempt["nonce"] is None:
                    raise CapacityError("ask for a receipt value first")
                protected = holds_protected(verify_inventory(
                    json.loads(attempt["server"]), inventory, account_id=self.scope["account_id"],
                    nonce=attempt["nonce"], now=self.clock()))
            host, exact = json.loads(attempt["server"])["host_id"], None
            if not protected:
                exact = canonical({**self.scope, "format": END_FORMAT, "nonce": str(uuid4()), "issued_at": now,
                                   "expires_at": now + END_SECONDS, "server": attempt["id"], "host_id": host,
                                   "instance_id": attempt["instance"], "losses": losses, "confirmation": "DELETE " + host})
            # Saved also for a refusal, so an older request cannot end the server either.
            self.move(db, now, attempt, protected=int(protected), end_request=exact)
        if protected:
            raise CapacityError("this server holds a protected sandbox")
        return {"exact": exact}

    def end(self, exact, assertion, *, trust, epoch=None, verify=verify_passkey):
        """The owner's passkey takes the place of the empty receipt. One way, like `retire`."""
        self.same_manager(epoch)
        encoded = canonical(assertion)
        if not isinstance(exact, str) or len(encoded) > 32768:
            raise CapacityError("invalid request to end an extra server")
        with self.transaction() as (db, now):
            attempt = db.execute("SELECT * FROM attempts WHERE end_request=?", (exact,)).fetchone()
            if attempt is None:
                raise CapacityError("this request was not prepared here, or a newer one replaced it")
            if attempt["end_assertion"] == encoded:
                return self.status(db, now)
            request = json.loads(exact)
            if (attempt["phase"] != "open" or attempt["instance"] != request["instance_id"]
                    or not request["issued_at"] <= now < request["expires_at"]):
                raise CapacityError("the request to end this extra server is stale")
            # The last look before the worker ends it in AWS. From here on the answer cannot change any more.
            if attempt["protected"]:
                raise CapacityError("this server holds a protected sandbox")
            verify(trust, exact, assertion, form=END_FORMAT)
            self.move(db, now, attempt, "terminating", end_assertion=encoded, reason="ended_by_owner")
            return self.status(db, now)
