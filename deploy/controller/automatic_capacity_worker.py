"""Carry one extra server from its saved request to its end, across crashes of this manager.

Every step first saves what it is about to do and then makes at most one change in AWS. After a crash the next
step reads the record, looks the server up and continues, so a launch is never repeated or forgotten.
"""
import json
import time

from automatic_capacity import CapacityError, Ledger
from automatic_capacity_plan import canonical

# A repeated request with the same token returns the first server. Stop repeating well before AWS forgets the token.
REPEAT_SECONDS = 600
# AWS lists can lag behind. Only a server that stays missing this long counts as gone.
MISSING_SECONDS = 900
UNUSED_SECONDS = 1800
# How often to look for servers in the slot that no running launch accounts for.
SWEEP_SECONDS = 300
GONE = ("shutting-down", "terminated")


class LaunchRefused(Exception):
    """AWS gave a definite answer that no server was started."""


class Worker:
    """`cloud` reaches AWS and `servers` enrolls a new server through the setup's normal enrollment.

    cloud.occupants() -> every server that is not terminated and has the slot's interface or this setup's slot tag
    cloud.launch(request) -> server; raises LaunchRefused, or anything else when the outcome is unknown
    cloud.find(request, instance_id) -> servers of this attempt, also terminated ones that AWS still lists
    cloud.terminate(instance_id)
    cloud.leftover(request, volume_ids) -> disks of this attempt that still exist, by ID or by tag
    servers.enroll(attempt) -> {"host_id", "issuer", "key"}, or None while it is still starting;
        asking again for the same server gives the same answer

    A server is {"id", "state", "attempt", "instance_type", "interface_id", "volumes"}.
    """

    def __init__(self, ledger: Ledger, cloud, servers, *, clock=time.monotonic):
        self.ledger, self.cloud, self.servers = ledger, cloud, servers
        self.clock, self.swept = clock, None

    def sweep(self):
        """A launch that was given up can still turn up later, so keep looking also when nothing runs."""
        if self.swept is not None and self.clock() < self.swept + SWEEP_SECONDS:
            return
        servers = self.cloud.occupants()
        with self.ledger.transaction() as (db, now):
            self.ledger.reconcile(db, now, servers)
        self.swept = self.clock()

    def step(self):
        """Returns True when there is an extra server to look after."""
        self.sweep()
        with self.ledger.transaction() as (db, _):
            row = self.ledger.running(db)
            attempt = dict(row) if row else None
        if attempt is None:
            return False
        getattr(self, attempt["phase"])(attempt)
        return True

    def reserved(self, attempt):
        occupied = self.cloud.occupants()
        with self.ledger.change(attempt["id"], "reserved") as (db, now, row):
            if occupied:
                self.ledger.finish(db, now, row, "slot_in_use", billable=False)
                self.ledger.reconcile(db, now, occupied)
                return
            if not self.may_start(db, now, row):
                self.ledger.finish(db, now, row, "switched_off", billable=False)
                return
            self.ledger.move(db, now, row, "launching", dispatches=1, dispatched_at=now)
        try:
            server = self.cloud.launch(json.loads(attempt["request"]))
        except LaunchRefused as refusal:
            with self.ledger.change(attempt["id"], "launching") as (db, now, row):
                self.ledger.finish(db, now, row, str(refusal), billable=False)
            return
        self.adopt(attempt, server)

    def may_start(self, db, now, attempt):
        return (self.ledger.enabled(db) and self.ledger.approved(db)["revision"] == attempt["revision"]
                and now < self.ledger.attempt_plan(db, attempt)["expires_at"])

    def launching(self, attempt):
        """The first request has no known answer. Look first, and only then repeat the same request."""
        server = self.lookup(attempt)
        if server:
            self.adopt(attempt, server)
            return
        with self.ledger.change(attempt["id"], "launching") as (db, now, row):
            repeat = now < row["dispatched_at"] + REPEAT_SECONDS and self.may_start(db, now, row)
            if repeat:
                self.ledger.move(db, now, row, dispatches=row["dispatches"] + 1, missing_since=None)
            elif self.missing(db, now, row):
                self.ledger.finish(db, now, row, "not_started", billable=False)
        if repeat:
            try:
                server = self.cloud.launch(json.loads(attempt["request"]))
            except LaunchRefused:
                # An earlier request may still have worked, so this answer alone does not settle it.
                return
            self.adopt(attempt, server)

    def adopt(self, attempt, server):
        if not self.expected(attempt, server):
            return
        with self.ledger.change(attempt["id"], "launching") as (db, now, row):
            self.ledger.move(db, now, row, "starting", instance=server["id"], missing_since=None,
                             volumes=canonical(sorted(server["volumes"])))

    def expected(self, attempt, server):
        request = json.loads(attempt["request"])
        same = ((server["attempt"], server["instance_type"]) == (attempt["id"], request["instance_type"])
                # A server that ended no longer has its interface.
                and (server["interface_id"] == request["interface_id"] or server["state"] in GONE)
                and attempt["instance"] in (None, server["id"]))
        if not same:
            self.hold(attempt, "unexpected_server")
        return same

    def hold(self, attempt, reason):
        """Leave the server alone and show the owner why."""
        with self.ledger.change(attempt["id"], attempt["phase"]) as (db, now, row):
            self.ledger.move(db, now, row, reason=reason)

    def lookup(self, attempt):
        found = self.cloud.find(json.loads(attempt["request"]), attempt["instance"])
        if len(found) > 1:
            self.hold(attempt, "unexpected_server")
            raise CapacityError("AWS lists more than one server for one launch")
        return found[0] if found else None

    def missing(self, db, now, row):
        if row["missing_since"] is None:
            self.ledger.move(db, now, row, missing_since=now)
            return False
        return now >= row["missing_since"] + MISSING_SECONDS

    def alive(self, attempt):
        """The running server, or None after recording what happened to it."""
        server = self.lookup(attempt)
        if server and server["state"] not in GONE:
            if not self.expected(attempt, server):
                return None
            with self.ledger.change(attempt["id"], attempt["phase"]) as (db, now, row):
                volumes = sorted(set(json.loads(row["volumes"])) | set(server["volumes"]))
                if (row["missing_since"], row["reason"], volumes) != (None, None, json.loads(row["volumes"])):
                    self.ledger.move(db, now, row, missing_since=None, reason=None, volumes=canonical(volumes))
            return server
        with self.ledger.change(attempt["id"], attempt["phase"]) as (db, now, row):
            if server or self.missing(db, now, row):
                # It is already gone in AWS. What is left is to check its disks and settle the cost.
                self.ledger.move(db, now, row, "terminating", missing_since=row["missing_since"],
                                 reason=row["reason"] or ("lifetime_ended" if now >= row["stop_at"] else "stopped_in_aws"))
        return None

    def starting(self, attempt):
        if not self.alive(attempt):
            return
        with self.ledger.change(attempt["id"], "starting") as (db, now, row):
            late = now >= row["started"] + self.ledger.attempt_plan(db, row)["limits"]["start_seconds"]
            if late:
                self.ledger.move(db, now, row, "terminating", reason="did_not_start")
        if late:
            return
        server = self.servers.enroll(attempt)
        if server:
            with self.ledger.change(attempt["id"], "starting") as (db, now, row):
                self.ledger.move(db, now, row, "ready", server=canonical(server), ready_at=now)

    def ready(self, attempt):
        """Nothing was placed here yet, because `opening` is saved before the server may take a sandbox."""
        if not self.alive(attempt):
            return
        with self.ledger.change(attempt["id"], "ready") as (db, now, row):
            if now >= min(row["ready_at"] + UNUSED_SECONDS, row["lease_deadline"]):
                self.ledger.move(db, now, row, "terminating", reason="not_used")

    def open(self, attempt):
        # It may hold sandboxes, so it stays until a receipt arrives or its own timer ends it.
        self.alive(attempt)

    def terminating(self, attempt):
        server = self.lookup(attempt)
        if server and server["state"] not in GONE:
            if self.expected(attempt, server):
                with self.ledger.change(attempt["id"], "terminating") as (db, now, row):
                    kept = self.ledger.needs_receipt(row)
                    self.ledger.move(db, now, row, "open" if kept else None, missing_since=None,
                                     reason=None if kept else row["reason"])
                if not kept:
                    self.cloud.terminate(server["id"])
            return
        if server and server["state"] != "terminated":
            return
        if server is None:
            with self.ledger.change(attempt["id"], "terminating") as (db, now, row):
                if not self.missing(db, now, row):
                    return
        if self.cloud.leftover(json.loads(attempt["request"]), json.loads(attempt["volumes"])):
            self.hold(attempt, "disk_remains")
            return
        with self.ledger.change(attempt["id"], "terminating") as (db, now, row):
            self.ledger.finish(db, now, row, "finished" if row["reason"] == "disk_remains" else row["reason"],
                               billable=True)
