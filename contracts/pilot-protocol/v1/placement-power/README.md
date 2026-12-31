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
confirm and supersede orders on the current boot, and waits for their successful
responses. Console persists outstanding orders and replays them as needed.
It sends the existing `host.reconcile.ack` with `placement_boot_id` and
`placement_orders`, the unique hosted request IDs acknowledged in this
session for the reconciliation. An empty array means no orders were required.
The reconcile ack still requires the existing signed revocation watermark.

Use a signed-order envelope with `signed_order` and `budget`. Replays carry
the same target and order, with a refreshed signature, boot ID or budget when
allowed by the runtime contract. Use the existing `runtime.hosted.create_status`
with the signed place operation ID as both the attempt key and operation ID.
After a lost response, a valid receipt may already be durable at the runtime.
Pilot keeps pending confirm and supersede orders beside its hosted state,
with a digest of the most recently dispatched envelope. Reissue the same
order with fresh envelope times or boot ID after a stale-order refusal. Pilot checks any ready placement
receipt against the sandbox's current generation before returning it.

Pilot verifies placement JWS with the installed hosted signer set. The issuer
comes from the enrollment's `bootstrap_issuer` field and defaults to its
`delete_issuer` when both issuers use the same value.

Pilot policy for cross-host snapshots requires a signed attestation of runtime
retirement or observed instance termination for every source generation
named by the order. Empty-server receipts do not identify individual
placements and cannot authorize one. Retained-disk starts remain same-host
and require the runtime to verify the disk and stopped record.

## Power

`hosted.power.v1` adds optional `power` to inventory reports when the runtime
has a capacity sample for power. Fields are `active`, `asleep` and
`wake_reserve`. The usual capacity and headroom fields still describe
the runtime's available resources, and lifecycle keeps its existing states.

Use `include_power: true` on `runtime.hosted.list` for the runtime's flat
per-sandbox power fields. The request can still use `include_disk_released`.
A runtime can omit the extension for sandboxes without a power state.
Use the existing list request without `include_power` for legacy inventory.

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
