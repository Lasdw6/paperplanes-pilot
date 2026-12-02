# Pilot threat model

## Boundaries

The console can be compromised, so TLS authentication alone grants no operation. The customer pins trust roots for the console, supplies the Pilot certificate, and controls the config and signing key. Pilot verifies the console's certificate and hostname. The console must verify the client's certificate, authorize its SAN identity against its enrollment registry, and bind every session and operation to that account. The hello identities are for negotiation and consistency checking.

Pilot initiates the WebSocket and connects to a configured local runtime origin. It exposes no listeners. The operation list has no arbitrary HTTP forwarding, commands, guest files, port forwarding, or host provisioning. Requests select from a fixed set of paths and methods. Runtime HTTP accepts literal loopback addresses and runtime HTTPS uses normal server certificate validation. The HTTP adapter disables redirects, proxies, and automatic retries.

## Compromised console

A console with a live connection can exercise any locally allowed capability within policy. In particular, if creation, pause, or resume is enabled, it can create or disrupt sandboxes within those permissions. Use a narrow allowlist and keep the default deny for capabilities the console does not need. Pilot counts all active sandboxes reported by the runtime, including ones hidden by `ppr.ignore`, against the create cap. The quota is serialized for a single Pilot. Runtime clients and other Pilots can race that check. Fleet-wide atomic capacity enforcement moves to the runtime in phase 1.

On a delete, the signature binds the account, Pilot, operation, and exact validated parameters. The console cannot produce this signature without the customer's key, but it can submit a valid token it has received until the token expires or is consumed. Use a separate trusted approval surface that displays the precise operation, target, and identity before signing.

Provision a new Pilot's nonce journal with `pilot init-state`. It creates a new file exclusively and syncs it. On Unix, Pilot also syncs the parent directory to make the new filename durable. On Windows, Pilot syncs the file and relies on the filesystem for directory-entry durability. Delete-enabled startup fails if the journal is missing, malformed, or locked by another process. Pilot holds the lock for its lifetime, appends and syncs each nonce before issuing a delete, and stops new approved deletes after a journal write failure.

Store the journal on a persistent filesystem with working file locks and sync. Keep the same journal for the lifetime of a Pilot identity and preserve all consumed nonces during recovery. If the current journal is lost and cannot be restored, enroll a new Pilot identity before re-enabling deletes. Recreating a journal, rolling it back, or sharing one identity among instances with separate journals can permit replay within a token's validity. Phase 0 keeps all journal entries. Put the signing key and filesystem outside the console's control and protect the Pilot host clock.

Pilot hides sandboxes labeled `ppr.ignore` and checks the label before a targeted mutation. The pinned runtime also rejects mutations against protected sandboxes. The phase 0 create request takes only a profile ID, so the console cannot supply labels or guest launch overrides. Customers own the profiles and their runtime egress settings.

## Credentials and audit

The runtime bearer token stays in the HTTP client. Pilot returns a small allowlist of fields and fixed error codes. It discards raw runtime error bodies, labels, and extra fields, and rejects identifiers that contain the exact active bearer token. A runtime administrator controls the contents of IDs and profile names. Use opaque IDs and avoid putting secrets in these fields or in console request IDs.

Pilot records decisions and outcomes on stdout and optionally in a local append-only JSON-lines file. It records dispatch before mutations and does not issue a mutation if that audit write fails. At disconnect or shutdown Pilot cancels pending mutations at the dispatch boundary and drains operations already sent to the runtime for audit. It bounds WebSocket frames and messages to 256 KiB, processes at most one request at a time, and admits up to 32 messages per rolling second. Busy and rate-limited traffic is counted in aggregate audit records. Sustained ingress violations close the session and produce a terminal audit record. A broken audit sink can interrupt Pilot, and disk, network, or clock failures can leave the outcome unknown. A host administrator can modify the policy, audit, journal, TLS key, runtime credentials, and binary. Send audit output to storage outside the Pilot process when you need tamper resistance.

## Phase 0 operational scope

Enrollment and certificate provisioning are manual. Certificate rotation, revocation distribution, approval key rotation procedures, hardened service packaging and build attestations are follow-up work. Phase 0 exercises protocol and policy against a mock console and runtime. It does not establish production fleet isolation, host integrity, or availability against a compromised peer or host.
