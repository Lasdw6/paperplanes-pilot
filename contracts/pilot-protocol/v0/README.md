# Pilot protocol v0

Pilot connects to the console over `wss://` with mutual TLS and offers WebSocket subprotocol `paperplanes.pilot.v0`. Both peers authenticate their TLS counterpart before exchanging JSON. The console uses the verified client leaf URI SAN as the identity binding and checks it against its enrollment registry before accepting requests. Pilot checks the console hostname against the configured trust roots.

The Pilot leaf certificate has one URI SAN of the form `spiffe://paperplanes/account/<account_id>/pilot/<pilot_id>`. Each ID is 1â€“128 ASCII characters, starts with a letter or digit, and uses only letters, digits, underscores, dots, and hyphens. Pilot checks the URI against its local config. This URI convention works with ordinary X.509 certificate issuance.

## Messages and versioning

Each message is a UTF-8 JSON object in one WebSocket text message of up to 256 KiB. The schemas alongside this file use JSON Schema Draft 2020-12. Resolve references within this directory.

| Sender | Type | Contents |
| --- | --- | --- |
| Pilot | `hello` | `identity`, supported `versions`, local operation `capabilities`, optional `allowed_ops` and `allowed_profiles`, and `pilot_version` |
| Console | `hello_ack` | Selected `version` |
| Pilot | `cert_renewal_request` | `request_id` and `csr_pem` |
| Console | `cert_renewal_response` | Same `request_id` and optional `cert_chain_pem` |
| Pilot | `heartbeat` | Unsigned 32-bit `seq`, starting at zero |
| Console | `heartbeat_ack` | The same `seq` |
| Console | `request` | `request` envelope |
| Pilot | `response` | `response` envelope |

The optional `allowed_ops` array mirrors the existing `capabilities` operation list for v0 compatibility. An empty `allowed_profiles` array means no profiles may be created. An omitted array means the Pilot does not report its allowlist. The console can intersect the advertised IDs with the runtime profile list. Pilot still enforces local policy on every request.

Pilot sends `hello` immediately after the upgrade. The console must return `hello_ack` with `version: "v0"` before any operation. Capabilities advertise locally allowed operation names. Admitted requests go through the guard. Pilot sends a heartbeat every 10 seconds when no heartbeat is outstanding and reconnects after 30 seconds without its acknowledgment. Each reconnect delay is sampled uniformly from zero to the current cap. The cap starts at 1 second and doubles up to 30 seconds across short-lived failures. A stable session resets the cap.

v0 allows additive optional envelope fields and new advertised operations. Peers ignore envelope fields they do not recognize and use the advertised operation list to decide what to send. Changing the meaning of an existing operation, its accepted parameters, or its approval requirements needs a new protocol version or operation. `host.*` and `cloud.*` are reserved.

## Client certificate renewal

The Pilot advertises renewal with `"cert_renewal":true` in `hello` when the per-account client CA and credential storage are configured. A console that supports it responds with the same field in `hello_ack`. Missing or false means renewal is inactive on that session. An already enrolled Pilot can keep using v0 with a peer that omits the field.

At two-thirds of the current certificate's validity period, Pilot generates a fresh local key and sends a PKCS#10 PEM CSR with a new UUID as `request_id`. The console verifies the CSR signature and uses the authenticated, enrolled session identity to issue a 30-day client-auth certificate with the exact Pilot URI SAN. Certificate identity and authorization come from enrollment. The response uses the same request UUID and a PEM chain with the leaf first and intermediates after it. Omit `cert_chain_pem` to decline. The chain is limited to 64 KiB and eight certificates. Pilot only processes a response matching its pending request, validates the SAN, chain, lifetime, and key, then attempts a reconnect with the candidate pair. Pilot atomically persists the pair after mTLS and `hello_ack` succeed. A failed trial leaves the previous pair active. The private key stays on the Pilot host. Invalid or declined issuance leaves the current pair in service and Pilot can retry in a minute.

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
| `runtime.sandboxes.exec` | `{"sandbox_id":"...","argv":["..."],"timeout_ms":5000}` | `{"exit_code":0,"stdout":"...","stderr":""}` |
| `runtime.sandboxes.files.read` | `{"sandbox_id":"...","path":"/absolute/guest/path"}` | `{"data_base64":"..."}` |
| `runtime.sandboxes.files.write` | `{"sandbox_id":"...","path":"/absolute/guest/path","data_base64":"..."}` | `{}` |
| `runtime.profiles.list` | `{}` | `{"profiles":[{"id":"..."}]}` |
| `pilot.info` | `{}` | `{"version":"..."}` |
| `pilot.host.assess` | `{}` | Host assessment report |

A sandbox summary contains `id`, `profile_id`, and `state` (`running` or `paused` in the pinned runtime API). Pilot rejects extra parameter keys. Response status is `ok` with a `result` object, or `error` with a stable `code`. Pilots copy a valid ID into the response and use `null` when the request ID cannot be used.

Each guest operation requires its own allowlist entry and checks the sandbox's visibility before dispatch. Exec takes 1 to 64 arguments with a nonempty command, up to 4 KiB per argument and 16 KiB total. It takes a guest timeout of 1 to 5,000 ms and defaults to 5,000 ms. The combined stdout and stderr limit is 32 KiB. File paths are absolute with nonempty components, no dot or parent components, no control characters, and at most 1,024 UTF-8 bytes. File data uses standard padded base64 and is limited to 64 KiB of decoded bytes. If a result exceeds a limit, Pilot returns `result_unavailable`. An exec or write may already have taken effect by then.

Pilot dispatches one request at a time and responds `busy` to overlapping requests within the ingress budget. After negotiation, it admits up to 32 inbound messages per rolling second, including heartbeat acknowledgments and WebSocket ping and pong messages. Over-budget requests receive no v0 response. Pilot closes the connection after 64 message drops in one audit window or three consecutive one-second windows with busy or dropped traffic. Each WebSocket frame is limited to 256 KiB.

The deadline and session cancellation gate mutation dispatch. An operation already sent to the runtime may complete after its deadline or after the session disconnects. Pilot drains that operation for audit and does not retry it automatically. The console should reconcile state after losing a mutation result. For a create, Pilot passes the runtime an idempotency key derived from the Pilot identity and the request ID. The local capacity check still applies when a create is retried. The runtime retains keys for 24 hours and enforces fleet-wide capacity independently.

| Code | Meaning |
| --- | --- |
| `invalid_request` | Malformed request envelope or missing/invalid ID |
| `unsupported_op` | Unknown operation |
| `invalid_params` | Parameter object does not match the operation |
| `forbidden` | Operation or profile denied by local policy |
| `rate_limited` | Pilot's sliding one-minute limit is full |
| `capacity_exceeded` | Create would exceed the Pilot's local cap |
| `runtime_capacity_exceeded` | Runtime refused a create at its authoritative capacity check |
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

## Assessment-only Pilot

An assessment-only connection advertises and accepts `pilot.info` and `pilot.host.assess`. It returns the [host assessment report](../../host-assessment-v1.schema.json) in the v0 response envelope. The approved first report is replayed until a later assessment request arrives or a heartbeat sent after that report is acknowledged on the same connection. Fresh checks run at most once per minute.

## Human approvals

`runtime.sandboxes.delete` is `always_human`. Pilot accepts either a WebAuthn assertion from an enrolled passkey or a signature from an Ed25519 key held outside the console. The signed payload fields are `op`, `params_sha256`, `account_id`, `pilot_id`, `expires_at_ms`, `nonce`,. The nonce is a fresh random 16-byte value in lowercase hex.

First encode the validated params as compact JSON, using UTF-8 with no whitespace or trailing newline. For a delete this is exactly `{"sandbox_id":"<lowercase UUID>"}`. Hash those bytes with SHA-256 and encode the digest as lowercase hex. The canonical payload is the UTF-8 encoding of this compact JSON array. Use a base-10 integer for the expiration:

```json
["paperplanes.pilot.approval.v0","<op>","<params_sha256>","<account_id>","<pilot_id>",1785500000000,"<nonce>"]
```

A CLI signer signs the canonical payload with Ed25519. Send the six payload fields in the flat approval object alongside `signature`, a raw 64-byte Ed25519 signature in lowercase hex. Configure an entry `[[policy.approval_keys]]` with `type = "ed25519"` and `public_key_hex`. Legacy single-key and multi-key hex settings remain accepted for CLI credentials. Flat approvals are for delete.

A browser sends a nested approval object with `payload`, `credential_id`, `authenticator_data`, `client_data_json`, and `signature`. The last four fields carry unpadded base64url bytes. Request a WebAuthn assertion with `userVerification: "required"` and the SHA-256 digest of the canonical payload as the challenge bytes. Enroll passkeys through the local registration flow below. Pilot supports P-256 ES256 (DER-encoded ECDSA signature) and Ed25519 EdDSA (raw signature).

For a WebAuthn assertion, Pilot requires `clientDataJSON.type` to be `webauthn.get`, `challenge` to be the unpadded base64url digest, and `origin` to match an allowed origin. Pilot rejects cross-origin assertions, compares the authenticator's RP ID hash with SHA-256 of the configured RP ID, requires the UP and UV flags, and verifies the signature over `authenticatorData || SHA-256(clientDataJSON)`. The original JSON and authenticator bytes are signed. A WebAuthn payload can bind create, pause, resume, or delete. Pilot verifies a WebAuthn assertion whenever one accompanies those operations. The local allowlist can still authorize create, pause, and resume without an approval.

Pilot verifies either proof against the operation, parameters, account, Pilot, and expiration. A token can have up to five minutes of remaining validity at verification. Pilot durably consumes the nonce before dispatch and rejects a reused nonce. The replay journal protects both approval forms. The authenticator signature counter is informational. A consumed approval stays spent even if the runtime result is uncertain. Reconcile state and get a fresh human approval before issuing another delete.

## Audit records

Pilot writes a `complete` record for each admitted request except policy rate-limit denials and a `dispatch` record before each mutation. A `dispatch` record without `complete` means the outcome is unknown. These records contain account and Pilot IDs, a usable request ID and recognized operation when available, receipt time, guard decision, approval decision, stable error code or null, and elapsed milliseconds. Parameters, signatures, nonces, credentials, and raw runtime bodies stay out of audit records.

Every second and when the session ends, Pilot writes one `ingress_summary` if it has any accumulated ingress rejections. The record contains account and Pilot IDs, the recording time, and `counts` for `busy` requests, `message_rate` drops, and `policy_rate` denials. If Pilot closes the session for exceeding the ingress budget, it writes `ingress_limit_closed` with the final counts.

The local approval-key CLI writes `approval_key_add` and `approval_key_remove` records with the Pilot identity, recording time, SHA-256 hash of the raw credential ID, and attestation policy. An add under the `any` policy includes a trust-on-first-use warning.

## Local passkey registration

Run `pilot approval-key challenge --config /etc/pilot/pilot.toml` on the Pilot host. It prints one line containing 32 random bytes as 43 unpadded base64url characters. The challenge is single-use and expires 15 minutes after issuance. Paste it into the console registration page. The page decodes it to bytes and uses those bytes as the challenge for `navigator.credentials.create()` with `userVerification: "required"` and credential algorithms ES256 (`-7`) or EdDSA (`-8`). Request `attestation: "direct"` for hardware enrollment.

Export the original browser response as `paperplanes-passkey-registration.json` with this object shape:

```json
{
  "format": "paperplanes.passkey-registration.v1",
  "credential_id": "<base64url of rawId>",
  "attestation_object": "<base64url of response.attestationObject>",
  "client_data_json": "<base64url of response.clientDataJSON>"
}
```

Encode all binary fields as unpadded base64url. Keep the original bytes of `clientDataJSON`. Pilot rejects unknown format versions and ignores unknown fields. Transfer the file to the host and run `pilot approval-key add --config /etc/pilot/pilot.toml --registration paperplanes-passkey-registration.json`. Pilot takes the RP ID and allowed origins from local policy. The WebSocket protocol carries no enrollment or key-management messages.
