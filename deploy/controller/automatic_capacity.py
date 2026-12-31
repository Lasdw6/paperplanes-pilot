"""Root-owned authorization and spending journal for one automatic capacity slot."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
from uuid import uuid4

from automatic_capacity_plan import FORMAT, billing_month, canonical, digest, modeled_cost, parse, uuid_text

SCOPE = ("account_id", "aws_account_id", "setup_id", "manager_id", "epoch")
PHASES = ("reserved", "launching", "verifying", "ready", "draining", "retiring")
SCHEMA = """
CREATE TABLE setup (id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL,
  high_water INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE plans (revision INTEGER PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, exact TEXT NOT NULL,
  sha256 TEXT UNIQUE NOT NULL, assertion TEXT, approved_at INTEGER, revoked_at INTEGER);
CREATE TABLE attempts (id TEXT PRIMARY KEY, demand_id TEXT UNIQUE NOT NULL,
  revision INTEGER NOT NULL REFERENCES plans(revision), started INTEGER NOT NULL,
  funded_until INTEGER NOT NULL, phase TEXT NOT NULL, request TEXT NOT NULL,
  instance TEXT, volumes TEXT, ended INTEGER, fence TEXT);
CREATE UNIQUE INDEX single_open_slot ON attempts ((1)) WHERE ended IS NULL;
CREATE TABLE spend (attempt TEXT NOT NULL REFERENCES attempts(id), month TEXT NOT NULL,
  micros INTEGER NOT NULL CHECK(micros >= 0), PRIMARY KEY(attempt, month));
CREATE TABLE history (sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL,
  revision INTEGER NOT NULL, attempt TEXT, detail TEXT);
"""


def verify_passkey(trust, exact, assertion):
    proof = canonical({"manifest": FORMAT + "\n" + exact, "assertion": assertion})
    subprocess.run(["/usr/local/bin/pilot", "verify-fleet-approval", "--trust", str(trust)],
                   input=proof.encode(), stdout=subprocess.DEVNULL, check=True, timeout=5)


class CapacityError(ValueError):
    pass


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
            if current < setup["high_water"]:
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
    def event(db, now, kind, revision, attempt=None, detail=None):
        db.execute("INSERT INTO history (at,kind,revision,attempt,detail) VALUES (?,?,?,?,?)",
                   (now, kind, revision, attempt, detail))

    def prepare(self, installed, request):
        """Construct the next review from verified, locally installed pins and a current quote."""
        with self.transaction(advancing=True) as (db, now):
            prior = db.execute("SELECT COALESCE(MAX(revision),0) FROM plans").fetchone()[0]
            exact = canonical({**installed, **self.scope, "format": FORMAT, "policy_version": 1,
                               "revision": prior + 1, "nonce": str(uuid4()), "issued_at": now,
                               "expires_at": now + request["duration_seconds"], "limits": {
                                   **installed["limits"],
                                   "hourly_micros": request["hourly_micros"],
                                   "monthly_micros": request["monthly_micros"],
                               }})
            plan = parse(exact)
            db.execute("INSERT INTO plans (revision,nonce,exact,sha256) VALUES (?,?,?,?)",
                       (plan["revision"], plan["nonce"], exact, digest(exact)))
            self.event(db, now, "prepared", plan["revision"])
            return exact

    def approve(self, exact, assertion, *, trust, verify=verify_passkey):
        plan = parse(exact)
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
                    or not plan["issued_at"] <= now < min(plan["expires_at"], plan["pricing"]["valid_until"])):
                raise CapacityError("automatic capacity approval is stale")
            verify(trust, exact, assertion)
            db.execute("UPDATE plans SET assertion=?, approved_at=? WHERE revision=?", (encoded, now, revision))
            db.execute("UPDATE setup SET enabled=1 WHERE id=1")
            self.event(db, now, "approved", revision)
            return self.status(db, now)

    def disable(self, through_revision, *, revoke=False, epoch=None):
        """A stale delivery cannot turn off a newer approval. Turning back on takes a new approval."""
        if epoch is not None and epoch != self.scope["epoch"]:
            raise CapacityError("automatic capacity manager changed")
        with self.transaction() as (db, now):
            active = self.approved(db)
            if active and active["revision"] > through_revision:
                return self.status(db, now)
            was_enabled = db.execute("SELECT enabled FROM setup").fetchone()[0]
            db.execute("UPDATE setup SET enabled=0 WHERE id=1")
            changed = db.execute("UPDATE plans SET revoked_at=? WHERE revision<=? AND revoked_at IS NULL",
                                 (now, through_revision)).rowcount
            if changed or was_enabled:
                self.event(db, now, "revoked" if revoke else "disabled", through_revision)
            return self.status(db, now)

    def status(self, db=None, now=None):
        if db is None:
            with self.transaction() as (connection, current):
                return self.status(connection, current)
        month = billing_month(now)
        plan = self.approved(db)
        enabled = bool(db.execute("SELECT enabled FROM setup").fetchone()[0])
        open_attempt = db.execute("SELECT * FROM attempts WHERE ended IS NULL").fetchone()
        spent = db.execute("SELECT COALESCE(SUM(micros),0) FROM spend WHERE month=?", (month,)).fetchone()[0]
        if open_attempt:
            original = self.attempt_plan(db, open_attempt)
            held = modeled_cost(original, open_attempt["started"], open_attempt["funded_until"])
            exposure = modeled_cost(original, open_attempt["started"], max(now, open_attempt["funded_until"]))
            spent += exposure.get(month, 0) - held.get(month, 0)
        state = "off"
        if enabled and plan:
            config = parse(plan["exact"])
            state = ("expired" if now >= config["expires_at"] else
                     "price_stale" if now >= config["pricing"]["valid_until"] else "on")
        return {"state": state, "revision": plan["revision"] if plan else None, "month": month,
                "epoch": self.scope["epoch"],
                "committed_micros": spent, "phase": open_attempt["phase"] if open_attempt else None,
                "events": [dict(row) for row in db.execute("SELECT * FROM history ORDER BY sequence DESC LIMIT 100")]}

    @staticmethod
    def attempt_plan(db, attempt):
        return parse(db.execute("SELECT exact FROM plans WHERE revision=?", (attempt["revision"],)).fetchone()[0])

    @staticmethod
    def book(db, attempt, plan, start, end, *, enforce):
        amounts = modeled_cost(plan, start, end)
        db.execute("DELETE FROM spend WHERE attempt=?", (attempt,))
        for month, micros in amounts.items():
            others = db.execute("SELECT COALESCE(SUM(micros),0) FROM spend WHERE month=?", (month,)).fetchone()[0]
            if enforce and others + micros > plan["limits"]["monthly_micros"]:
                raise CapacityError("automatic capacity monthly limit reached")
            db.execute("INSERT INTO spend VALUES (?,?,?)", (attempt, month, micros))

    def reserve(self, demand_id, make_request, validate_preflight):
        uuid_text(demand_id)
        with self.transaction(advancing=True) as (db, now):
            existing = db.execute("SELECT * FROM attempts WHERE demand_id=?", (demand_id,)).fetchone()
            if existing:
                return dict(existing)
            if db.execute("SELECT 1 FROM attempts WHERE ended IS NULL").fetchone():
                raise CapacityError("automatic capacity slot is already reserved")
            saved = self.approved(db)
            if not saved or not db.execute("SELECT enabled FROM setup").fetchone()[0]:
                raise CapacityError("automatic capacity is off")
            plan = parse(saved["exact"])
            if now >= plan["expires_at"] or now >= plan["pricing"]["valid_until"]:
                raise CapacityError("automatic capacity approval or price expired")
            month = billing_month(now)
            attempts = db.execute("SELECT started FROM attempts WHERE started>=?",
                                  (now - 32 * 86_400,))
            if sum(billing_month(row[0]) == month for row in attempts) >= plan["limits"]["monthly_attempts"]:
                raise CapacityError("automatic capacity monthly attempt limit reached")
            validate_preflight(plan, now)
            attempt = str(uuid4())
            end = now + 60 + plan["limits"]["hard_lifetime_seconds"]
            if end > plan["expires_at"]:
                raise CapacityError("automatic capacity approval ends before the funded window")
            db.execute("""INSERT INTO attempts (id,demand_id,revision,started,funded_until,phase,request)
                          VALUES (?,?,?,?,?,'reserved',?)""",
                       (attempt, demand_id, plan["revision"], now, end, canonical(make_request(plan, attempt))))
            self.book(db, attempt, plan, now, end, enforce=True)
            self.event(db, now, "reserved", plan["revision"], attempt)
            return dict(db.execute("SELECT * FROM attempts WHERE id=?", (attempt,)).fetchone())

    def mark(self, db, now, attempt, phase, *, instance=None, volumes=None, fence=None, detail=None):
        db.execute("UPDATE attempts SET phase=?,instance=COALESCE(?,instance),volumes=COALESCE(?,volumes),"
                   "fence=COALESCE(?,fence) WHERE id=?",
                   (phase, instance, canonical(volumes) if volumes is not None else None, fence, attempt["id"]))
        self.event(db, now, phase, attempt["revision"], attempt["id"], detail)

    def settle(self, db, now, attempt, phase, *, billable):
        if billable:
            self.book(db, attempt["id"], self.attempt_plan(db, attempt), attempt["started"], now, enforce=False)
        else:
            db.execute("DELETE FROM spend WHERE attempt=?", (attempt["id"],))
        db.execute("UPDATE attempts SET ended=?,phase=? WHERE id=?", (now, phase, attempt["id"]))
        self.event(db, now, phase, attempt["revision"], attempt["id"])
