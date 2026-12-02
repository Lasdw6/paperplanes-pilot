# Pilot protocol v0

Pilot connects to the console over `wss://` with mutual TLS and offers WebSocket subprotocol `paperplanes.pilot.v0`. Both peers authenticate their TLS counterpart before exchanging JSON. The console uses the verified client leaf URI SAN as the identity binding and checks it against its enrollment registry before accepting requests. Pilot checks the console hostname against the configured trust roots.

The Pilot leaf certificate has one URI SAN of the form `spiffe://paperplanes/account/<account_id>/pilot/<pilot_id>`. Each ID is 1â€“128 ASCII characters, starts with a letter or digit, and uses only letters, digits, underscores, dots, and hyphens. Pilot checks the URI against its local config. This URI convention works with ordinary X.509 certificate issuance.

## Messages and versioning

Each message is a UTF-8 JSON object in one WebSocket text message of up to 256 KiB. The schemas alongside this file use JSON Schema Draft 2020-12. Resolve references within this directory.

| Sender | Type | Contents |
| --- | --- | --- |
| Pilot | `hello` | `identity`, supported `versions`, local `capabilities`, and `pilot_version` |
| Console | `hello_ack` | Selected `version` |
| Pilot | `heartbeat` | Unsigned 32-bit `seq`, starting at zero |
| Console | `heartbeat_ack` | The same `seq` |
| Console | `request` | `request` envelope |
| Pilot | `response` | `response` envelope |

Pilot sends `hello` immediately after the upgrade. The console must return `hello_ack` with `version: "v0"` before any operation. Capabilities advertise locally allowed operation names. Admitted requests go through the guard. Pilot sends a heartbeat every 10 seconds when no heartbeat is outstanding and reconnects after 30 seconds without its acknowledgment. Each reconnect delay is sampled uniformly from zero to the current cap. The cap starts at 1 second and doubles up to 30 seconds across short-lived failures. A stable session resets the cap.

v0 allows additive optional envelope fields and new advertised operations. Peers ignore envelope fields they do not recognize and use the advertised operation list to decide what to send. Changing the meaning of an existing operation, its accepted parameters, or its approval requirements needs a new protocol version or operation. `host.*` and `cloud.*` are reserved.

## Requests and responses

A request has an `id`, `op`, `params` object, `deadline_ms` in Unix milliseconds, and an optional `approval`. Request IDs use the same character and length rules as account IDs. Use a distinct ID for each logical request and preserve it across retries of that request. Sandbox IDs are lowercase hyphenated UUIDs. Profile IDs use the same character and length rules as account IDs.

| Operation | Parameters | Success result |
| --- | --- | --- |
| `runtime.health` | `{}` | `{"status":"ok"}` |
| `runtime.sandboxes.list` | `{}` | `{"sandboxes":[...]}` of sandbox summaries |
| `runtime.sandboxes.get` | `{"sandbox_id":"..."}` | Sandbox summary |
| `runtime.sandboxes.create` | `{"profile_id":"..."}` | Sandbox summary |
| `runtime.sandboxes.pause` | `{"sandbox_id":"..."}` | `{}` |
| `runtime.sandboxes.resume` | `{"sandbox_id":"..."}` | `{}` |
| `runtime.sandboxes.delete` | `{"sandbox_id":"..."}` plus an approval | `{}` |
| `runtime.profiles.list` | `{}` | `{"profiles":[{"id":"..."}]}` |
| `pilot.info` | `{}` | `{"version":"..."}` |

A sandbox summary contains `id`, `profile_id`, and `state` (`running` or `paused` in the pinned runtime API). Pilot rejects extra parameter keys. Response status is `ok` with a `result` object, or `error` with a stable `code`. Pilots copy a valid ID into the response and use `null` when the request ID cannot be used.

Pilot dispatches one request at a time and responds `busy` to overlapping requests within the ingress budget. After negotiation, it admits up to 32 inbound messages per rolling second, including heartbeat acknowledgments and WebSocket ping and pong messages. Over-budget requests receive no v0 response. Pilot closes the connection after 64 message drops in one audit window or three consecutive one-second windows with busy or dropped traffic. Each WebSocket frame is limited to 256 KiB.

The deadline and session cancellation gate mutation dispatch. An operation already sent to the runtime may complete after its deadline or after the session disconnects. Pilot drains that operation for audit and does not retry it automatically. The console should reconcile state after losing a mutation result. For a create, Pilot passes the runtime an idempotency key derived from the Pilot identity and the request ID. The local capacity check still applies when a create is retried.

| Code | Meaning |
| --- | --- |
| `invalid_request` | Malformed request envelope or missing/invalid ID |
| `unsupported_op` | Unknown operation |
| `invalid_params` | Parameter object does not match the operation |
| `forbidden` | Operation or profile denied by local policy |
| `rate_limited` | Pilot's sliding one-minute limit is full |
| `capacity_exceeded` | Create would exceed the configured cap |
| `approval_required` | Delete has no approval |
| `approval_invalid` | Approval signature, format, binding, or validity window is invalid |
| `approval_expired` | Approval expiration has passed |
| `approval_replayed` | Approval nonce was already consumed |
| `deadline_exceeded` | Request expired before dispatch |
| `cancelled` | Session ended before dispatch |
| `busy` | Another request is in flight |
| `not_found` | Requested item missing or sandbox protected by `ppr.ignore` |
| `runtime_conflict` | Runtime reported a conflict |
| `runtime_unavailable` | Runtime transport failed or returned another unsuccessful status |
| `result_unavailable` | Runtime response failed validation or exceeded a size limit |
| `internal` | Local processing failed, for example a journal write failed |

## Delete approvals

`runtime.sandboxes.delete` is `always_human`. The customer signs with an Ed25519 key held outside the console, and configures the raw 32-byte verification key as lowercase hex. The approval fields are `op`, `params_sha256`, `account_id`, `pilot_id`, `expires_at_ms`, `nonce`, and `signature`. The nonce is a fresh random 16-byte value in lowercase hex. The signature is the raw 64-byte Ed25519 signature in lowercase hex.

First encode the validated params as compact JSON, using UTF-8 with no whitespace or trailing newline. For a delete this is exactly `{"sandbox_id":"<lowercase UUID>"}`. Hash those bytes with SHA-256 and encode the digest as lowercase hex. Sign the UTF-8 bytes of this compact JSON array, using a base-10 integer for the expiration:

```json
["paperplanes.pilot.approval.v0","<op>","<params_sha256>","<account_id>","<pilot_id>",1785500000000,"<nonce>"]
```

Pilot verifies the signature, operation, parameters, account, Pilot, and expiration. A token can have up to five minutes of remaining validity at verification. Pilot durably consumes the nonce before it issues a delete and rejects a reused nonce. A consumed approval stays spent even if the runtime result is uncertain. Reconcile state and get a fresh human approval before issuing another delete.

## Audit records

Pilot writes a `complete` record for each admitted request except policy rate-limit denials and a `dispatch` record before each mutation. A `dispatch` record without `complete` means the outcome is unknown. These records contain account and Pilot IDs, a usable request ID and recognized operation when available, receipt time, guard decision, approval decision, stable error code or null, and elapsed milliseconds. Parameters, signatures, nonces, credentials, and raw runtime bodies stay out of audit records.

Every second and when the session ends, Pilot writes one `ingress_summary` if it has any accumulated ingress rejections. The record contains account and Pilot IDs, the recording time, and `counts` for `busy` requests, `message_rate` drops, and `policy_rate` denials. If Pilot closes the session for exceeding the ingress budget, it writes `ingress_limit_closed` with the final counts.
