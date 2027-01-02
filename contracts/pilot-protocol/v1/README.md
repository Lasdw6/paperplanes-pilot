# Pilot protocol v1

The hosted API extends the outbound Pilot mTLS link. It uses the [pinned runtime
hosted contract](runtime-pin.json) for local management payloads. The phase 1
implementation and operator enrollment are described in
[Hosted runtime enrollment](../../../docs/hosted-enrollment.md).

## Negotiate and authenticate

Offer WebSocket subprotocols paperplanes.pilot.v1 and paperplanes.pilot.v0.
The selected subprotocol and hello acknowledgment must agree. With v0 selected,
use the existing [v0 wire protocol](../v0/README.md) and ingress limits. With
v1 selected, reuse the v0 TLS identity checks, heartbeat
and certificate renewal. Both versions use standalone UTF-8 JSON messages up to
256 KiB. Enrollment binds the authorized account, Pilot and runtime host. Fence the
old socket whenever the console assigns a new session_epoch for that account and
host. Hosted policy is set by local enrollment and applies on either subprotocol,
including when v1 negotiation fails or the hosted capability set is empty.

Pilot's v1 hello advertises the enrolled host, runtime contract revision, capabilities
allowed locally, and maximum outstanding create and unacknowledged usage event counts.
The console selects a subset of supported capabilities and credit within those
limits. Ignore unknown advertisements. An unmatched contract revision disables
hosted capability selection. Treat a host without the required selected capabilities
as ineligible for hosted scheduling. Each hosted message is bound to the current
session epoch. Derive the account and host from authenticated enrollment and
reject any conflicting identity in the frame or nested payload. Scope request
correlation, epoch high-water marks and all reconciliation state to that pair.
Verify returned sandbox and attempt identity against the original dispatch.

| Capability | New operations and messages |
| --- | --- |
| hosted.lifecycle.v1 | runtime.hosted.create, runtime.hosted.create_status, runtime.hosted.get, runtime.hosted.patch, runtime.hosted.set_drain |
| hosted.inventory.v1 | runtime.hosted.list, host.inventory.report, host.reconcile.ack |
| hosted.revocation.v1 | runtime.hosted.revoke_access |
| hosted.customer_delete.v1 | runtime.hosted.delete |
| hosted.signers.v1 | runtime.hosted.install_signers |
| hosted.usage.v1 | usage.batch, usage.ack, usage.gap |
| hosted.customer_binding.v1 | Customer-signed create binding when selected by local profile policy |

On hosted enrollment, refuse all guest operations at Pilot and runtime on
either subprotocol, even if a legacy allowlist would permit them. Refuse legacy
create on a hosted profile. Legacy calls targeting hosted sandboxes are limited
to get and human-approved delete. Resolve the sandbox against the authenticated
account, host and current generation at dispatch and recheck protection in the
runtime. Hosted inventory uses the hosted list. Never translate a hosted call to
a legacy operation after rejection, transport failure or negotiation fallback.
V1 retains the v0 approval format and durable nonce journal for delegated
deletes. Bind each authorization to the authenticated account, enrolled Pilot,
operation and exact target. Exec, streams, file payloads, port forwarding,
previews and PTYs stay on the direct runtime listener.

## Dispatch and lifecycle

Map each hosted.request to its runtime request and return the matching
hosted.response by epoch, ID and op. The schema declares each pairing and its required
capability. Keep the ID for a logical host attempt across reconnect. Create status
has a distinct request ID and targets the original unchanged attempt tuple.
Recheck capability, exact account and host, local policy, and deadline before
dispatch. Consume the remaining budget with a local monotonic timer. Keep the
original deadline as a hard upper bound and audit before forwarding. A
customer-signed create requires both hosted.lifecycle.v1 and
hosted.customer_binding.v1, and must match the locally selected binding tier.
Forward the original signed intent byte for byte to its signed host. Never
substitute another host, profile revision, metadata, timeout or binding.
Closing the socket stops new dispatch. Already dispatched work can complete.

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
authorization alongside the runtime request. Pin ES256, typ, ingress issuer and
audience per the runtime contract. Resolve kid only in the enrolled account's
local customer-delete trust bundle. Verify expiry, account, host, sandbox,
generation, operation ID and original key ID. Journal the signed authorization
ID before using the scoped local runtime credential, retaining it until expiry.
A pending delete needs a fresh authorization ID. Record the current key in the
dispatch audit and keep the original key and operation ID for runtime receipts.
Verify absence and preserve the receipt for reconciliation. A protected target stays hidden. Agent and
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
authenticated enrollment. Any data_origin in a snapshot, delta or runtime
result echoes that enrolled value. Reject a mismatch and exclude the host from
placement pending operator reconciliation. Reports and RPCs cannot update the
origin, trust pins or installed profile files. The type operation adds sandbox types
within the server limits. The console consumes this metadata
without probing the advertised origin. Report periodically at an initial 10-second interval and
exclude reports older than 30 seconds, disconnected hosts, and hosts with
unsuitable policy, clock, health, capacity or endpoint status from placement.

Reconcile in-flight outcomes and inventory first. Replay revocation messages
in per-host sequence order and wait for the runtime's durable acknowledgment
after sessions close. Send host.reconcile.ack for the applied inventory and
revocation high-water marks only once reconciliation is complete. Pilot confirms
the inventory mark matches the session and the signed revocation watermark
matches its fresh hello challenge and locally enforced sequence before
enabling hosted admission. A signer set is a separately signed update from
revocation. Activate newly configured hosted signers after durable acknowledgment.

### Host authority proof

Every hosted Pilot advertises
`hosted.authority_proof.v1` in its hello. For each authority call, the
gateway sends `host.authority.challenge` with a UUIDv4 `request_id`, the
authority `path` and the exact UTF-8 JSON `body`. Pilot checks the local
account, host, session epoch and reconciliation nonce. It signs a watermark
for its applied sequence, or a revocation for the next or most recently
applied sequence.

The returned `host.authority.proof` carries the request ID, Unix-seconds
`issued_at` and an unpadded base64url signature. The signed Ed25519 bytes
are six lines joined by a single newline with no trailing newline.

1. `paperplanes.host-authority.v1`
2. `POST`
3. The authority path
4. The lowercase hexadecimal SHA-256 of the request body
5. The request ID
6. The issued-at timestamp as a decimal integer

The gateway relays the same UTF-8 body and the
`X-PPR-Host-Proof: request_id.issued_at.signature` header to the authorizer.
Pilot requires a watermark challenge on its session before accepting the
reconciliation acknowledgment.

See the [hosted enrollment guide](../../../docs/hosted-enrollment.md#provision-the-host-authority-key)
for key provisioning and rotation. The canonical
[authority proof vector](authority-proof.json) is verified by both the
Pilot signer and the console verifier. Its seed is public test data.

## Usage

Replay at least once from a durable spool using runtime UsageEvent and the
original incarnation and sequence, even after Pilot reconnect. Batch
one incarnation at a time, in increasing contiguous sequence, within the
negotiated credit and message limit. The host identity is bound by enrollment.
Check each nested event's account, host and incarnation against the authenticated
account and host and the batch's declared incarnation before writing any rows
or moving an acknowledgment. Resolve the sandbox, generation, profile revision
and workload in the same account transaction. The receiver deduplicates on
account, host, incarnation and sequence. Quarantine conflicting duplicates.
The console acknowledges the highest contiguous durable sequence with usage.ack.
Its credit is the updated maximum unacknowledged events for the incarnation,
bounded by the session limit. Discard only acknowledged data. A gap triggers
history/inventory reconciliation. If history cannot be recovered, publish usage.gap
with a bounded sequence and time interval and retain that interval as incomplete.
Never infer a successful delete or billable duration from an absent event. Data
access is independent of telemetry and quota messaging.

## Runtime feature discovery

Pilot checks `GET /hosted/v1/features?placement=1` before connecting and during
inventory refresh. Runtimes that do not know the query ignore it. A missing route leaves the existing hello unchanged. If the runtime
offers something new or has another boot ID, Pilot reconnects and negotiates again.
An offer that goes away does not close the connection.

Pilot offers `hosted.placement.v1` when the runtime reports it with a boot ID.
It then also offers `hosted.power.v1` if the runtime reports `sandbox_sleep_wake`.
The Console decides which offers it accepts. See
[Hosted placement and power](placement-power/README.md) for the negotiated
operations.

## Closing and retiring a server

Pilot offers `hosted.elastic.v1` when the local runtime lists it. A runtime does so only with
`PP_HOSTED_ELASTIC=1`, so ordinary servers never offer it. The operation is `runtime.hosted.elastic`
on its own lane, with one of these `params`:

| `action` | `request` | Result |
| --- | --- | --- |
| `status` | none | the runtime's status |
| `open`, `close`, `retire` | `signed_order`, `budget` | `applied` or `refused` |
| `inventory` | `account_id`, `host_id`, `boot_id`, `epoch`, `nonce`, `budget` | `receipt` |

The shapes are in the [runtime schema](../../vendor/runtime-elastic-v1.schema.json). Pilot checks the
shape and passes both sides on unchanged. The runtime checks each order's signature, server and boot, and
signs the receipt. After an uncertain answer send the same order again: the runtime returns its first answer.

## Sandbox types

Pilot advertises hosted.types.v1 when the local runtime advertises sandbox_types
and returns sandbox_types.restore_source_revision=true from its feature endpoint.
Deliver runtime.hosted.type_put on its own lane with a 30-second budget. Pilot
binds the account and host to its enrollment. The runtime enforces limits and
checks the approval against the current passkey pins when a persisted transition
needs approval. Pilot probes for types on every inventory report and reconnects when
support changes. It can use its last good catalog for up to 30 seconds after a
failed read. A runtime without types uses the enrolled profiles. Pilot uses those profiles
until the first successful catalog read and retries an initial server error
once after a short delay within the report budget.

Type specs can use `sandbox-type-spec/v1` or `sandbox-type-spec/v2`. Pilot
checks the runtime's current `sandbox_type_sleep` feature before forwarding
a v2 write with its original sleep settings, on-wake command and revision.
An older runtime receives no v2 write. Pilot returns
`type_sleep_unavailable` to the caller, which means the sleep settings are
unsupported by that server version. An older Pilot can still relay v1 writes
to a newer runtime. Upgrade Pilot before installing v2 types, because a catalog
with v2 entries requires a v2-aware Pilot to reconcile types.
[Runtime v2 specification](https://github.com/Lasdw6/Paperplanes/blob/a1bc54a34419ec63abd179541ce90bf7537d91bc/contracts/runtime-api/sandbox-types/v2/README.md)

Call runtime.hosted.type_list with empty params on its own lane to reconcile
after reconnecting. Pilot reads the local runtime and returns the current record
for each active or stopped type, sorted by type_id. Each row contains type_id,
version, revision and active, plus baseline for the enrolled Agent when true.
The response holds at most 201 rows. The runtime retains up to 200 spec revisions
and can also have an explicit enrolled Agent baseline record.

The hosted-types.schema.json file describes the operation and the local runtime
API. The fixtures include canonical spec bytes, revisions and an approval challenge.
Inventory overlays offered types on enrolled profiles. An unreachable runtime
makes inventory degraded, and the enrolled profile remains the capacity probe.
The installed Agent uses its enrolled revision for stop and offer.

A client needs hosted.types.v1 and hosted.backup.v1 to restore a saved disk
under the current settings of its type, even when the type is stopped. Set
source.profile_revision in runtime.hosted.snapshot_restore to the saved revision
and put the current revision in create.profile_revision. The source and target
need the same type and disk size. The restore uses the current type for resource
limits and internet access.

### Negotiating sandbox type sleep

On the existing hosted v1 link, Pilot offers the JSON string
`hosted.types.sleep.v1` as an element of `hello.capabilities`. Console echoes it
as a string in `hello_ack.capabilities` when it supports the hint. It may echo
the marker only when Pilot also offered `hosted.types.v1` and Console accepts
both. The marker adds no fields to hello, acknowledgements, or inventory.

Example offer and acknowledgement fragments, with unrelated capabilities omitted:

```json
{"type":"hello","capabilities":["hosted.types.v1","hosted.types.sleep.v1"]}
```

```json
{"type":"hello_ack","version":"v1","capabilities":["hosted.types.v1","hosted.types.sleep.v1"]}
```

For a new hosted session, Pilot offers the marker only alongside
`hosted.types.v1` and after a fresh, valid response from the local runtime's
`GET /hosted/v1/features` includes the exact string `sandbox_type_sleep`.
An open session withdraws the offer when a successful probe confirms that
the runtime lacks support or after three consecutive failed probes.
An overlapping refresh leaves the offer unchanged until its probe completes.
When Pilot has something new to offer, it uses the existing capability-change
reconnect to negotiate again. A withdrawn offer does not close the connection,
because the Console admits no sandboxes for a while after a reconnect. The next
handshake leaves it out. Until then Pilot refuses a type write with sleep
settings as `type_sleep_unavailable`.

Console considers v2 editing supported only for the active hosted session
where both capabilities were negotiated. Treat omission, disconnection, or
session replacement as unsupported, including after a downgrade. An old
Console ignores the unfamiliar offer and acknowledges its existing
capabilities. A new Console receives no such offer from an old Pilot and
continues using v1.

This marker is advisory. Pilot still probes the runtime again for every
`sandbox-type-spec/v2` write. The write can fail with the existing
`type_sleep_unavailable` or runtime error. A failed write leaves the session
offer unchanged.

## Validate

Run python contracts/pilot-protocol/v1/validate.py with jsonschema 4.26.0.
The test checks the vendored runtime hashes, validates every forwarded request and
outcome in the pinned runtime traces, checks session/report/usage examples, and
runs existing wire messages through the v0 and mixed-version schemas.
Run cargo test -p pilot-proto --locked for v0 serde compatibility.

The revocation RPC wraps the unchanged runtime request in `request` and
`authorization`. The authorizer signs the exact fields with ES256,
`typ=pp-host-revocation+jwt` and `aud=paperplanes.pilot.revocation.v1`.
The reconciliation acknowledgment carries an ES256 `revocation_watermark`
with `typ=pp-revocation-watermark+jwt` and
`aud=paperplanes.pilot.reconcile.v1`. Its claims include the account, host,
session epoch, hello nonce and committed sequence. Both proofs use the locally
pinned ingress authorizer keys and include the pinned issuer, `iat` and
`exp` with a maximum lifetime of 30 seconds.
### Host health and operations

Pilot advertises `hosted.capacity.v1` in `hello`. The Console acknowledges it
in `hello_ack.capabilities` after it can validate and consume the optional
`capacity` field in an inventory snapshot. The field holds total slots,
CPU millicores, memory bytes, and disk bytes. With it, `headroom` reports
the remaining amounts in the same units. Slots measure the runtime's
default profile and include the runtime's server and profile ceilings.
A snapshot without `capacity` uses the legacy enrollment-based headroom.
This includes sessions without the negotiated capability, measurements
that are unavailable or invalid, and degraded hosts.

Pilot also advertises `hosted.image-check.v1`. When the Console acknowledges it
together with `hosted.capacity.v1`, a snapshot has `image_check` while the server
takes no new sandboxes because of their image:

- `checking`: after a start, the server reads the image once. Pilot asks the
  runtime every second and sends the next snapshot as soon as the check ends.
  It also sends a snapshot right after the runtime refused a create.
- `failed`: the image is missing, damaged or unreadable. The runtime repeats the
  check every few minutes.
- `timed_out`: the check has run for five minutes, so the disk may hang.

Without the field, the image is good or the runtime does not say. `health`
stays `ready`, because nothing else is affected: sandboxes on the server run,
and commands, deletes, sleep and wakes work. The Console must not choose the
server for a create, restore or move while the field is there. Needs a runtime
newer than v0.1.0-alpha.28.

Pilot advertises `hosted.health.v1` and includes the optional `telemetry`
object in inventory snapshots when the console selects it. Runtime liveness
comes from the local health endpoint, VM count comes from runtime inventory,
and Linux reports available and total memory and filesystem bytes. Missing
measurements are null. The runtime install reports the release tag and sandbox
filesystem through its local install records. Certificate validity comes from
the active renewal configuration when available. Pilot version comes from hello.

Hosted Pilots with a local executor inbox may also negotiate
`hosted.operations.v2` when the root executor has enabled inbox protocol 2.
Console negotiates that capability together with `hosted.inventory.v1` and
`hosted.health.v1`, then completes hosted reconciliation for the current
session. It sends `host.operation.request.v2` with `account_id`, `host_id`,
`session_epoch` and a `command`. Servers without v2 are ineligible for
Console-driven upgrades. Pilot rejects the legacy unsigned request.

An upgrade command has `kind: "upgrade"`, a canonical lowercase UUID `id`,
and `approval: {manifest, assertion}` in the same format as fleet approvals.
The manifest is a JSON **string**. The WebAuthn challenge is the SHA-256 of
the exact UTF-8 bytes of that string. Pass the same string to Pilot. The
decoded manifest contains:

- `purpose` equal to `paperplanes.host-upgrade.v1`, plus the enrolled
  `account_id`, `host_id` and command `id`.
- A nonempty `releases` object with `pilot`, `runtime` or both. Each selected
  component has `tag` and a lowercase hex `sha256` pin. Pilot pins the
  x86-64 release tarball. Runtime pins the release's `SHA256SUMS` manifest.
- `expires_at_ms`, at most five minutes after submission. This expires the
  assertion for submission. An accepted job can start after the assertion
  expires.
- Optional `not_before_ms` and `deadline_ms` as positive safe integer Unix
  milliseconds. An omitted start is immediate. An omitted deadline defaults
  to two hours from the scheduled start or from executor acceptance if
  immediate, for both Pilot and runtime jobs. An explicit deadline takes
  precedence. Pilot rejects an expired deadline, explicit nulls, and a
  deadline at or before the start.

The host verifies user presence and verification, RP ID, origin, credential,
signature and the exact manifest. Install the owner's independently verified
fleet-format public passkey array at
`/etc/paperplanes-host-ops/approval-passkeys.json`, owned by root, readable by
Pilot and writable only by root (for example, mode 0640 and group pilot). Each entry carries `credential_id`,
`public_key_cose`, `rp_id` and `origins`. New guided setups copy the same owner pin that the local controller used
to verify the setup plan to the runtime host. Hosted customer-delete issuer keys are purpose-specific JWKs.
Missing or invalid owner pins fail closed. Keep the root-owned executor status
files so completed and cancelled UUIDs stay spent after restarts. The executor
rechecks the approved account and host against local enrollment before
starting or resuming. Pilot includes operation state only for that enrollment.

Pilot returns `host.operation.response.v2` with `session_epoch`, `host_id`,
`id` and a `disposition` of `queued`, `cancel_requested` or `rejected`.
Rejected frames have a machine-readable `code` and may have a null `id` if
Pilot could not extract a UUID. Codes include `host_operations_not_negotiated`,
`host_not_reconciled`, `executor_protocol_unavailable`,
`approval_trust_unavailable`, `approval_invalid`, `approval_expired`,
`operation_replayed` and `operation_in_progress`. After a lost reply,
reconcile an existing UUID with inventory. Each UUID authorizes one job.

A `kind: "cancel"` command with the queued operation's `id` requires the
authenticated session and no passkey. This covers scheduled and immediate
jobs. `cancel_requested` acknowledges the inbox write. Only the executor's
`cancelled` receipt confirms cancellation. Once the executor persists
`staging`, it ignores the marker even after a restart.

Inventory snapshots include the operation UUID, phase, submitted timing,
and executor result as available. `result.admission` can be
`waiting_for_pilot`, `reopen_pending`, `open`, `drained`, `fenced` or
`unchanged`. Blocker counts are published while draining and can also
accompany a terminal result. This state survives Pilot restart. A successful runtime upgrade can include
`result.executor_update` of `pending`, `succeeded`, or `failed`. Keep showing
the receipt while the executor update is pending. A failure keeps the previous
executor and the runtime upgrade remains successful. Pilot accepts another
upgrade when that result finishes. The local
admin socket reports `hosted-reconciled` on line five only after an accepted
reconciliation acknowledgment in the active hosted session.

### Console handoff for signed upgrades

Offer signed upgrades when the host advertises
`hosted.operations.signed-releases.v1` in hello. Acknowledge it along with
`hosted.operations.v2`, `hosted.inventory.v1` and `hosted.health.v1`.
Finish hosted reconciliation before sending the request. Continue to support
locally pinned protocol 2 hosts by omitting `release_statements`.

1. Select the component, tag and archive SHA-256 from the release catalog.
   Show the account, server, installed and selected versions, exact digests,
   and start and deadline. Explain that new admissions pause and sandboxes
   must finish before the deadline. Retained records can also block the
   operation. Runtime cutover has a short interruption.
2. Generate a fresh lowercase UUID. Serialize the approval manifest once.
   Use base64url(SHA-256(UTF-8(manifest))) without padding as the WebAuthn
   challenge. Include `expires_at_ms` no more than five minutes ahead.
   Use the enrolled owner credential and require user verification.
3. Send `host.operation.request.v2` with the current `session_epoch`.
   In `command.release_statements`, forward the published `statement` and
   `signature` strings for each signed component. These fields travel
   beside `command.approval`. The approved manifest binds the release digests
   and root verifies the statements against preinstalled publisher keys.
   A runtime statement covers `paperplanes-host-upgrade-linux-x86_64.tar.gz`.
   The original local runtime pin covers `SHA256SUMS`.
4. Treat `queued` as an inbox receipt. Show inventory `operation.phase`,
   timing, `result.blockers`, `result.admission` and the final outcome.
   Reconcile the same UUID after reconnect. Distinguish `rolled_back` and
   `recovery_required` and stop a multi-host rollout on failure. If the runtime
   upgrade succeeded and `result.executor_update` is `pending`, wait for
   `succeeded` or `failed` before issuing the next upgrade. Show
   `cancel_requested` as pending until the executor reports `cancelled`.
   A job at or past `staging` cannot be cancelled.

This example uses shared throwaway test keys and fixture timestamps.
Production values come from the current session, release catalog and owner.

~~~json
{
  "type": "host.operation.request.v2",
  "session_epoch": 1,
  "account_id": "account",
  "host_id": "host",
  "command": {
    "kind": "upgrade",
    "id": "00000000-0000-4000-8000-000000000001",
    "approval": {
      "manifest": "{\"purpose\":\"paperplanes.host-upgrade.v1\",\"account_id\":\"account\",\"host_id\":\"host\",\"id\":\"00000000-0000-4000-8000-000000000001\",\"releases\":{\"pilot\":{\"tag\":\"v1.2.5\",\"sha256\":\"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\"}},\"not_before_ms\":1300000,\"deadline_ms\":6000000,\"expires_at_ms\":1200000}",
      "assertion": {
        "credential_id": "Zml4dHVyZS1vd25lcg",
        "authenticator_data": "o1L2SpwQNK1zqUq99kJ8nEmTFhI1JSGh2BtyJa-_r6UFAAAAAA",
        "client_data_json": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0Iiwib3JpZ2luIjoiaHR0cHM6Ly9jb25zb2xlLmV4YW1wbGUudGVzdCIsImNoYWxsZW5nZSI6IkpzWWZnMnAxcXh3QXAtdlBMNTVjek1kRkk2MlpWQkNqdDhnb01FXzd5aFEifQ",
        "signature": "4GW0LwOOKKCaNrF8l8NKBJvb6fPxJIx4-pkVzJJys8Cf0Ii7lenhwiCvU5-HVUTu6tkMEpl-7j0Fnh4aDiM0DQ"
      }
    },
    "release_statements": {
      "pilot": {
        "statement": "eyJwdXJwb3NlIjoicGFwZXJwbGFuZXMuaG9zdC1yZWxlYXNlLnYxIiwiY29tcG9uZW50IjoicGlsb3QiLCJ0YWciOiJ2MS4yLjUiLCJzaGEyNTYiOiJkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkIn0=",
        "signature": "MEYCIQDp2JHupl9ZscqYcZHDs5qDi8Wa+UhlLSls58A0IelTjAIhANQ81PU+qPcevJtLul1TQJWGSr0PZ96zhD7lyFUVBskr"
      }
    }
  }
}
~~~

| Response or receipt | Meaning |
| --- | --- |
| `host_operations_not_negotiated`, `signed_releases_not_negotiated`, `host_not_reconciled`, `session_mismatch` | Check the negotiated capabilities and reconciled session. |
| `executor_protocol_unavailable`, `signed_releases_unavailable`, `approval_trust_unavailable`, `operation_state_unavailable` | The host cannot accept this request. |
| `invalid_request`, `invalid_approval_manifest`, `approval_mismatch`, `invalid_timing`, `invalid_releases`, `invalid_release_statements` | The request fields or proof envelope are invalid. |
| `approval_invalid`, `approval_expired`, `invalid_approval_expiry`, `deadline_expired` | Check the approval and schedule. Obtain a fresh approval as needed. |
| `operation_replayed`, `operation_in_progress`, `operation_not_found`, `operation_already_started`, `owner_approval_protocol_required` | Reconcile the UUID and phase with inventory. |
| `failed` with `result.reason` of `release_trust_unavailable`, `release_verifier_unavailable`, `release_statement_invalid`, or `release_signature_invalid` | Root rejected the publisher trust, verification support, selected tag and digest, or signature. Root can also report a missing local pin or a downgrade refusal. |
| `failed` with `result.reason` of `deadline_expired` or `spot_interruption` | The window ended before cutover, or the host received a Spot notice. |

The Rust CI job checks out a pinned Paperplanes commit and sets
`PAPERPLANES_HOST_OPS_INSTALL`. Set it to a local Paperplanes `install`
directory to run the same checks with `cargo test --locked --workspace`
and `python contracts/pilot-protocol/v1/validate.py`. The checks share the
executor's `host-upgrade-vectors.json` and `host-release-statement-vectors.json` cases. CI also runs
`cargo test --locked -p pilot --lib hosted::operations::tests::executor_test
-- --ignored --test-threads=1` separately from parallel journal-lock tests.
The fixture exercises the real executor, inbox, and Unix socket with fake
services and a loopback Console.
