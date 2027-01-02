# Hosted placement and power

These extensions run over Pilot protocol v1 and leave the existing runtime pin
and base schemas in place. A sender uses each extension only after the peer
accepts its capability in `hello_ack`.

## Placement

`runtime-placement.schema.json` is the placement schema from Paperplanes
main at `70c703d364d4a2fd4615b1e0c00c351feab61940`. Its binding reference
points to Pilot's existing hosted-v1 pin. `schema.json` defines the closed
Pilot envelopes for `runtime.hosted.place`, `runtime.hosted.confirm` and
`runtime.hosted.supersede`.

Pilot reports `placement_boot_id` in inventory when `hosted.placement.v1`
is accepted. After a reconnect, Console reads inventory, submits the required
confirm orders on the current boot, and waits for their successful responses. Send
supersede orders only after the reconcile ack. One that succeeds while the ack is on its
way is missing in `placement_orders`, and Pilot then closes the connection. Console
persists outstanding orders and replays them as needed.
It sends the existing `host.reconcile.ack` with `placement_boot_id` and
`placement_orders`, the unique hosted request IDs acknowledged in this
session for the reconciliation. An empty array means no orders were required.
The reconcile ack still requires the existing signed revocation watermark.

Use a signed-order envelope with `signed_order` and `budget`. Replays carry
the same target and order, with a refreshed signature, boot ID or budget when
allowed by the runtime contract. Every replay must be safe to dispatch again.
The runtime owns the durable operation state:

- Place uses the signed operation ID as both the attempt key and operation ID.
  The runtime fingerprints the order and reuses the stored attempt. Pending
  can become ready. Read that attempt with `runtime.hosted.create_status`.
  [alpha.27](https://github.com/Lasdw6/Paperplanes/blob/v0.1.0-alpha.27/crates/pp-store/src/hosted.rs#L235-L250)
  [runtime pin](https://github.com/Lasdw6/Paperplanes/blob/70c703d364d4a2fd4615b1e0c00c351feab61940/crates/pp-store/src/hosted.rs#L235-L250)
- Confirm writes the same target and boot as long as the placement is current.
  Supersede durably confirms retirement for the target and successor. Replay
  uses that retirement record and reads the latest final-snapshot information,
  which can become available after an earlier receipt.
  [alpha.27](https://github.com/Lasdw6/Paperplanes/blob/v0.1.0-alpha.27/crates/pp-server/src/runtime/placement.rs#L382-L498)
  [runtime pin](https://github.com/Lasdw6/Paperplanes/blob/70c703d364d4a2fd4615b1e0c00c351feab61940/crates/pp-server/src/runtime/placement.rs#L382-L498)

A place can fail because of another snapshot of the same sandbox. Its `reason` then
names that snapshot, exactly as in the runtime's placement contract:

- `newer_snapshot:<snapshot-id>`: a newer committed snapshot exists. Reconcile it, then send
  a new successor order with the original sources of all generations in between.
- `unreadable_snapshot:<snapshot-id>`: a snapshot that could be newer cannot be read, so
  the restore stopped. The runtime's log identifies the object for the operator.

It can also fail with `deadline_exceeded`: the time of the order was too short to load the
backup. Nothing is left on the server, so `released_at` is always there. Send a new order
with the next generation and more time. Without `released_at`, Pilot reports
`creation_failed`.

The ID is a lowercase UUID. `PlacementSnapshotFailure` in `schema.json` is the closed
shape. `runtime.hosted.create_status` gives the same answer for the attempt, but only in a
session that accepted `hosted.placement.v1`. In any other session, and for every other
reason that the contract does not list, Pilot reports `creation_failed`.

After a lost response, Pilot may already have dispatched the order. It keeps
pending confirm and supersede orders beside its hosted state with the digest,
boot and expiry of the latest envelope. A stale retry retires a matching
journal entry only when it is the same envelope or the recorded envelope is
itself stale. Pilot reports the earlier dispatch as uncertain. Reissue the
same logical order with current authorization to recover its outcome.

A `ready` answer means that exactly this generation started. Before Pilot passes it
on, for `place` and for `runtime.hosted.create_status`, it asks the runtime for the
current state of that exact target. `sandbox` in the answer then says how it is now:

- `running`: it runs.
- `expired` or `stopped`: it started and has ended since. It never runs again in this
  generation. Its copy may still be on the server. The inventory says with
  `disk_released` when it no longer is.
- `deleted`: it started and was deleted since. Nothing of it is left on the server.

These answers are final. The sandbox may have changed its data while it ran, so never
treat them as a start without effect. When the current state is unclear, Pilot answers
`result_unavailable`, and the Console asks again.

A confirm can also have nothing left to confirm. Pilot then drops it from its
journal and answers `not_found`:

- The runtime answers the confirm with its own 404, `code` `not_found` and
  `message` `sandbox not found`. It has no copy with that exact target. It never
  existed here, or another generation took its place.
- The runtime answers 409, and `get` for the same target then says `expired`, or
  gives that same 404 because the sandbox was deleted.

A successful confirm can also settle a supersede that never got a clear answer.
The runtime confirms a sandbox only if it has recorded no supersede for this or a
later generation. So the sandbox stays on this server, provided that the supersede
can no longer arrive. Pilot drops an open supersede for the same sandbox and the
same or a later generation when one of these was true before it sent the confirm to
the runtime:

- The supersede names another boot than the confirm.
- Its signature expired at least 90 seconds ago on Pilot's clock. That is one
  minute plus the 30 seconds by which the clocks may differ.

Otherwise the supersede stays open, also across a restart of Pilot, and the
confirm is still answered with success. **The answer does not say which one
happened.** While an order is open, Pilot refuses to place the same sandbox as
`busy`. Everything else goes on: other sandboxes, and `host.reconcile.ack`. So
Console must remember the open order itself. After a supersede without a clear
answer, it must either send the same supersede again until it gets a clear answer,
or stop sending it, wait, and send a new confirm. Only then can it place this
sandbox here. Wait seven minutes after the last supersede was signed: five minutes
of validity, the 90 seconds, and 30 seconds of clock difference.

Confirm and supersede have their own lane, one at a time. A supersede can wait minutes for
a final backup. Meanwhile, work on other sandboxes, `host.reconcile.ack`,
`runtime.hosted.revoke_access` and `runtime.hosted.install_signers` go on.

Orders that run when the connection is lost go on, and Pilot connects again at once. Their
answers are not sent on the new connection. Console must ask for the result with
`runtime.hosted.create_status`, or send the same order again:

- **Place or restore as a copy:** `busy` with `outcome_unknown` while this very order still
  runs. Afterwards it goes to the runtime again, which runs it once per attempt key. Other
  places and copies run beside it.
- **Confirm or supersede:** `busy` with `outcome_unknown` while an order for the same
  sandbox still runs. Send it again later. Orders for other sandboxes run beside it.
- **Create, patch, delete, drain, sleep, wake, type and elastic changes:** `busy` while one
  of the same lane still runs from an earlier connection.
- **Revocations and signer sets:** accepted, also while a create runs. Until one that came
  on an earlier connection has ended, changes that need the reconcile ack are `busy`.

`busy` with `not_dispatched` says that Pilot did not pass on this one frame, and that no order
it still remembers may be the same one. It remembers those that run or whose answer it could
not send, from this connection and earlier ones. It knows an order again by its attempt key
(create, copy), `mutation_id` (patch, drain), `operation_id` (delete), or sandbox and
generation (place, sleep, wake).

If it may be the same one, `busy` comes with `outcome_unknown`. An order without such an ID
always gets that, for example confirm and supersede. Reads never do, because they change
nothing.

`not_dispatched` says nothing about an earlier frame with the same order. Pilot forgets an
order once its answer is sent, when it restarts, or when there are too many. If Console sent
the order before and doesn't know how it ended, it still doesn't know after this answer. It
must ask for the result or send the same order again.

Pilot keeps up to 32 such requests. With more, it finishes one before it connects again.

If the key that signed a running order is revoked or leaves the signer set, the runtime
stops the order. A confirm or supersede that has not taken effect is then `forbidden`, and
nothing was changed. A place that still loads its backup fails with `creation_failed`.
Earlier runtimes finish such an order.

If Pilot cannot read its journal, it does not know which orders are open. It then
refuses every place and closes the connection on `host.reconcile.ack`.

A dropped supersede never reaches the runtime again, because Pilot refuses an
expired signature and another boot. Console can still sign a new one.

The runtime refuses to give up a sandbox that is awake, waking up or falling
asleep: 409 with its code `sandbox_awake`. Pilot answers the supersede with
`sandbox_awake` (`SupersedeRefusal` in `schema.json`) and drops it from its
journal. With `not_dispatched` this is final: the sandbox runs on here, nothing
was recorded, and it must not be started elsewhere. With `outcome_unknown`, an
earlier release of this sandbox never got an answer and may still go through. Send
the order again then. The answer stays `outcome_unknown` until 90 seconds after the
earlier order expired.

The runtime also refuses if the newest backup lacks the last changes on the disk:
409 with its code `sandbox_not_backed_up`. It first tries to make that backup.
Pilot passes the code on with a `reason`, and with `captured_at` if there is a
backup. That is the time of the disk state it holds. `dispatch` means the same as
for `sandbox_awake`.

| `reason` | Meaning | What to do |
| --- | --- | --- |
| `in_progress` | The backup is being made now | Send the order again after a few seconds |
| `crashed` | The sandbox stopped by itself, and its last disk could not be backed up | Ask the owner |
| `backup_failed` | The last backup failed | Try again, or ask the owner |
| `not_backed_up` | Nothing backed up the last state | Try again, or ask the owner |
| `unknown` | The server cannot tell | Ask the owner |

The refusal also has a `disk_state`, a UUID that names the disk as it is now. It
changes whenever the sandbox could have written again: with every sleep, and once more
when it stops. Treat it as opaque. Show the owner this refusal, and keep the value with
their answer.

If the owner goes on without these changes, sign that value into the order as
`accept_disk_gap`. The runtime compares it under the same lock as the release. If the
disk has changed since, it refuses again with the new `disk_state`, or releases the
sandbox with a complete backup. Ask the owner again after a new refusal. The approval
skips only this refusal. A sandbox that is awake is still refused.

Only the reason `unknown` can come without a `disk_state`. Then nobody can accept the
gap. Send the order again later.

The receipt then says in `final_snapshot.disk` if the snapshot has the last state of
the disk. `{"covered":true}` means it does. Otherwise it has the `reason`, and
`captured_at` if known. A receipt without `disk` proves nothing. If the server knows
nothing about the sandbox, it releases it with `"covered":false` and the reason
`unknown`. If that placement never became ready, this is no gap.

Any other 404, such as for a missing route, and any other conflict leave the
confirm pending. A 404 never settles a supersede. `not_found` says nothing about
other generations, and it is no fence for starting the sandbox elsewhere.

A downgrade to a Pilot that reads the same journal format preserves pending
orders and readiness checks. A placement-aware Pilot that cannot read the
journal keeps placement readiness blocked. Older Pilot versions without
placement support leave the journal on disk and omit the placement capability.
When a compatible Pilot returns on the same state directory, it reloads pending
orders. Console reissues them with current authorization to recover the runtime's
receipts. A Pilot downgrade alone provides no evidence that a placement was
retired.

Pilot verifies placement JWS with the installed hosted signer set. The issuer
comes from the enrollment's `bootstrap_issuer` field and defaults to its
`delete_issuer` when both issuers use the same value.

Pilot policy for cross-host snapshots requires a signed attestation for every
source generation named by the order, including each one in `fallback`:

- `runtime_released`: the runtime retired its copy.
- `instance_terminated`: the server was seen terminated.
- `instance_stopped`: the server was seen stopped, and before that Console saw
  `waits_for_confirmation: true` from it for its current boot. The next section
  describes that answer.

Each needs its `evidence_id`. Pilot refuses `owner_destroyed` and `unreachable`.

**Console must hold that `true` before it signs an order with `instance_stopped`.**
Pilot on the destination cannot check it, because the stopped server does not
answer. If that server never reported `true`, it starts its old copy when it is
started again, next to the new one.

Empty-server receipts do not identify individual
placements and cannot authorize one. Retained-disk starts remain same-host
and require the runtime to verify the disk and stopped record.

### Does this server wait for a confirmation?

A runtime from 0.1.0-alpha.28 keeps its sandboxes after a reboot until the
control plane has sent it a first valid placement order. From then on it waits
for a signed confirmation after each reboot. Console must see `true` from a
server before it moves or restores a sandbox away from it.

Pilot offers `hosted.placement.confirmation.v1` together with
`hosted.placement.v1`. When Console accepts both, each inventory report can
carry one more field next to `placement_boot_id`, with or without `power`:

```json
"placement_confirmation": {
  "boot_id": "00000000-0000-4000-8000-000000000003",
  "database_id": "00000000-0000-4000-8000-000000000009",
  "waits_for_confirmation": true
}
```

- `boot_id` is always present and equals `placement_boot_id` in the same report.
- `database_id` names the runtime database that gave the answer. It is left out
  when the runtime does not send one.
- `waits_for_confirmation` is `true` only if the runtime said so for this boot.
  Older runtimes do not say, and Pilot reports `false`.
- If the field is missing, the last question to the runtime failed or its answer
  could not be read. Treat that like `false`.

Pilot asks again for every report. The answer belongs to that boot and database
only, so do not carry a `true` over to another one. To change `false` to `true`,
send any valid order and wait for a later report with `true`.

## Power

`hosted.power.v1` adds optional `power` to inventory reports when the runtime
has a capacity sample for power. Fields are `active`, `asleep` and
`wake_reserve`. The usual capacity and headroom fields still describe
the runtime's available resources, and lifecycle keeps its existing states.

With `hosted.power.storage.v1`, the server can keep sleeping sandboxes in S3.
`power` then has `in_storage`, also if it is 0. They are part of `asleep`, so
`asleep` minus `in_storage` are on the server. If the field is missing, the
number is unknown. Never show that as 0. Pilot sends this capability also while
the setting is off, because sandboxes can still be in S3.

The backup health in `telemetry.recovery.backup.coordination` can say why a
server keeps its sleeping sandboxes:

- `unfinished_cleanups`: how many cleanups stopped before they were done. Only
  sandboxes that need a file from their lists stay on the server.
- `deletes_settle_at_ms`: a time in Unix milliseconds. Soon after it, the server
  no longer waits for these cleanups.

`telemetry.recovery.backup` itself has more:

- `status: "off"`: the server makes no automatic backups, and its storage works.
- `final_backups_waiting`: deleted sandboxes whose last backup isn't stored yet.
- `final_backups_lost`: deleted sandboxes whose last backup couldn't be made, in
  the last seven days.
- `sleepers_not_copied`: sleeping sandboxes that could not be copied to S3 for 15
  minutes. The server keeps them and tries again.

`runtime.hosted.snapshot_get` can say `restore_bytes` for a complete backup: how
much a restore of it has to load. `uploaded_bytes` is less if an earlier backup had
already stored a part. Use `restore_bytes` for the budget of a place order.
It can also say `generation`: the generation of the sandbox that made the backup.
A place order has to name this number for a backup that it starts from.

A field is missing if there is nothing to say. Before you run a Pilot that sends
any of this, update the Console to a version that knows it. An older Console
closes the connection when it gets a field or value that it doesn't know.

Use `include_power: true` on `runtime.hosted.list` for the runtime's flat
per-sandbox power fields. The request can still use `include_disk_released`.
A runtime can omit the extension for sandboxes without a power state.
Use the existing list request without `include_power` for legacy inventory.

`hosted.power.v1` only says that power state and wake orders work. Offer sleep
and sleep policies only with `hosted.power.enabled.v1`, which Pilot sends when
sleep is on in the server's configuration. A sandbox that is still asleep on a
server with sleep off stays visible and can be woken.

With `hosted.power.cannot_sleep.v1`, a power list can also ask for
`include_cannot_sleep: true`. A sandbox that is idle but cannot sleep on this
server then has `cannot_sleep` with `reason`, a `message` in plain words and
`since_ms`. Other sandboxes do not have the field. Reasons can be added.

If the server has no room to wake a sandbox, the wake is answered with
`runtime_capacity_exceeded` and `not_dispatched`. The sandbox was not woken, and
the same order can be sent again later.

If the storage with the files of a sandbox does not answer, the wake is answered
with `backup_unavailable` and `not_dispatched`. The sandbox is still asleep, and
the same order can be sent again later.

If sleep is off on the server, or not possible for this sandbox, a sleep order
or a sleep policy is answered with `sleep_unavailable` and `not_dispatched`.
Nothing was changed.

If a sandbox is in use, a sleep order is answered with `sandbox_in_use`,
`not_dispatched` and a `reason`. It stays awake, and nothing was changed. This is
about this order only. Give each sleep order a new ID, because Pilot doesn't
remember an earlier order without an answer.

| `reason` | What keeps it awake |
| --- | --- |
| `background` | Work in the background |
| `connections` | Open connections |
| `busy` | A command or file transfer that still runs |
| `cpu_busy` | It uses too much CPU |
| `activity_unknown` | The server could not tell whether it is idle |

Two more answers have their own code:

| Operation | `code` | Meaning |
| --- | --- | --- |
| `runtime.hosted.confirm` | `placement_released` | This server gave the sandbox to another one. This copy never runs here again. |
| `runtime.hosted.delete` | `boot_confirmation_required` | The server restarted, and the last backup of this delete needs a confirmation of exactly this copy first. Confirm it, then send the same delete again. |

The second one always comes with `outcome_unknown`, because an earlier try of the delete
may have been accepted. Both need a runtime with alpha.32 or newer. Go by the code, not by
`dispatch`.

Every other conflict of these orders stays `runtime_conflict` and `outcome_unknown`, and
every other failed delete stays as it was. A confirm with `runtime_conflict` can be sent
again. Update the Console before a Pilot that sends `sandbox_awake`,
`sandbox_not_backed_up`, `sandbox_in_use`, `placement_released` or
`boot_confirmation_required`.

Errors of `runtime.hosted.sleep_policy`, `runtime.hosted.sleep` and
`runtime.hosted.wake` have the shape `PowerErrorResponse`. It is the `RpcError`
of the base protocol for these three operations, with the codes
`runtime_conflict`, `runtime_capacity_exceeded`, `backup_unavailable`,
`sleep_unavailable` and `sandbox_in_use` added. Only the last one has a `reason`.

`runtime.hosted.sleep_policy` carries the enrolled account, host, profile
and runtime policy. Express idle time and memory retention in seconds
(`idle_seconds` and `max_sleep_seconds`). Manual sleep uses the exact
sandbox target, and manual wake adds `allow_memory_loss` when the caller
consents to a restart from disk. Without the field, wake uses the runtime's
default of false.

## Shared examples

Console and Pilot can use `fixtures/placement.json` and `fixtures/power.json`.
Each case contains a schema name (or full reference URI) and a value. The request
fixtures use deliberately invalid signatures for shape validation. Use an
enrolled test signer to exercise authorization.

Run `python contracts/pilot-protocol/v1/placement-power/validate.py` to validate
the positive and negative examples with the same local schema registry.
