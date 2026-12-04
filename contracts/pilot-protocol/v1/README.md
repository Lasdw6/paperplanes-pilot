# Pilot protocol v1

The hosted API extends the outbound Pilot mTLS link. It uses the [pinned runtime
hosted contract](runtime-pin.json) for local management payloads. This directory
defines messages and conformance tests for future implementation.

## Negotiate and authenticate

Offer WebSocket subprotocols paperplanes.pilot.v1 and paperplanes.pilot.v0.
The selected subprotocol and hello acknowledgment must agree. With v0 selected,
use the existing [v0 protocol](../v0/README.md) in full, including its ingress
limits and policy. With v1 selected, reuse the v0 TLS identity checks, heartbeat
and certificate renewal. Both versions use standalone UTF-8 JSON messages up to
256 KiB. Enrollment binds the authorized account, Pilot and runtime host. Fence the
old socket whenever the console assigns a new session_epoch for that host.

Pilot's v1 hello advertises the enrolled host, runtime contract revision, capabilities
allowed locally, and maximum outstanding create and unacknowledged usage event counts.
The console selects a subset of supported capabilities and credit within those
limits. Ignore unknown advertisements. An unmatched contract revision disables
hosted capability selection. Treat a host without the required selected capabilities
as ineligible for hosted scheduling. Each hosted message is bound to the current
session epoch. Reject account or host mismatches against authenticated enrollment.

| Capability | New operations and messages |
| --- | --- |
| hosted.lifecycle.v1 | runtime.hosted.create, runtime.hosted.create_status, runtime.hosted.get, runtime.hosted.patch, runtime.hosted.set_drain |
| hosted.inventory.v1 | runtime.hosted.list, host.inventory.report, host.reconcile.ack |
| hosted.revocation.v1 | runtime.hosted.revoke_access |
| hosted.customer_delete.v1 | runtime.hosted.delete |
| hosted.signers.v1 | runtime.hosted.install_signers |
| hosted.usage.v1 | usage.batch, usage.ack, usage.gap |
| hosted.customer_binding.v1 | Customer-signed create binding when selected by local profile policy |

Use v0 get and human-approved delete where they already fit. The hosted get adds
lease, generation and revision. V1 retains the v0 approval format and nonce
journal for delegated deletes. Under the hosted policy refuse all guest operations,
including their legacy v0 forms. Exec, streams, file payloads, port forwarding,
previews and PTYs stay on the direct runtime listener.

## Dispatch and lifecycle

Map each hosted.request to its runtime request and return the matching
hosted.response by epoch, ID and op. The schema declares each pairing and its required
capability. Keep the ID for a logical host attempt across reconnect. Create status
has a distinct request ID and targets the original unchanged attempt tuple.
Recheck capability, exact account and host, local policy, and deadline before
dispatch. Consume the remaining budget with a local monotonic timer. Keep the
original deadline as a hard upper bound and audit before forwarding. Closing the
socket stops new dispatch. Already dispatched work can complete.

Treat a typed runtime response as status ok even for typed refusal or fencing. A
Pilot or transport error has status error and states whether the request was
definitely not dispatched or its outcome is unknown. Deadline and cancellation
may be classified not_dispatched only when guaranteed. A lost Pilot response is
ambiguous. Never use transport failure, missing inventory, a new epoch, or an
unknown runtime outcome to authorize cross-host retry. Query create_status using
the original attempt key. The console holds quota for an ambiguous attempt.

The selected create credit caps concurrent independent creates. A correlated
terminal response releases a transport slot even when runtime work is still
pending. The runtime owns admission and capacity. Serialize per-target mutations.
Use separate bounded capacity for inventory/status, revocations and heartbeat so a
burst or metering replay cannot starve them. Treat usage credit as a separate lane.

For runtime.hosted.delete, require the signed, exact-target customer ingress
authorization alongside the runtime request. Verify key, purpose, expiry, account,
host, sandbox, generation, operation ID and originating key ID. Deduplicate the
operation before using the scoped local runtime credential. Verify absence and
preserve the receipt for safe retries. A protected target stays hidden. Agent and
delegated calls still need a fresh human authorization for each new dispatch.

## Inventory and health

Send an initial snapshot on reconnect and then snapshots or deltas on meaningful
changes and periodically. Sequence starts at one per epoch. A delta requires the
receiver's exact base sequence and replaces each supplied field in full. Ignore
older frames and ask for a fresh snapshot by reconnecting on a gap. Treat a new
incarnation as a new full snapshot. Page sandbox inventory using
runtime.hosted.list with cursors stable for that reconciliation round. The
snapshot carries immutable profile revisions, local lease settings, resource
headroom, warm slots, reservations, region, zone, labels, drain, health, clock
skew and data endpoint readiness. Host identity and enrolled origin come from
authenticated enrollment. The console consumes this metadata without probing the
advertised origin. Report periodically at an initial 10-second interval and
exclude reports older than 30 seconds, disconnected hosts, and hosts with
unsuitable policy, clock, health, capacity or endpoint status from placement.

Reconcile in-flight outcomes and inventory first. Replay revocation messages
in per-host sequence order and wait for the runtime's durable acknowledgment
after sessions close. Send host.reconcile.ack for the applied inventory and
revocation high-water marks only once reconciliation is complete. Pilot confirms
those marks match the current session and locally enforced revocations before
enabling hosted admission. A signer set is a separately signed update from
revocation. Activate newly configured hosted signers after durable acknowledgment.

## Usage

Replay at least once from a durable spool using runtime UsageEvent and the
original incarnation and sequence, even after Pilot reconnect. Batch
one incarnation at a time, in increasing contiguous sequence, within the
negotiated credit and message limit. The host identity is bound by enrollment.
The receiver deduplicates on account, host, incarnation and sequence. The
console acknowledges the highest contiguous durable sequence with usage.ack.
Its credit is the updated maximum unacknowledged events for the incarnation,
bounded by the session limit. Discard only acknowledged data. A gap triggers
history/inventory reconciliation. If history cannot be recovered, publish usage.gap
with a bounded sequence and time interval and retain that interval as incomplete.
Never infer a successful delete or billable duration from an absent event. Data
access is independent of telemetry and quota messaging.

## Validate

Run python contracts/pilot-protocol/v1/validate.py with jsonschema 4.26.0.
The test checks the vendored runtime hashes, validates every forwarded request and
outcome in the pinned runtime traces, checks session/report/usage examples, and
runs existing wire messages through the v0 and mixed-version schemas.
Run cargo test -p pilot-proto --locked for v0 serde compatibility.
