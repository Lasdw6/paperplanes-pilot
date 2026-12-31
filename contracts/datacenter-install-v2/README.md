# Data center install v2 wire contract

A server gets a Paperplanes address, and gets and renews its own certificate. This is step B. [Version 1](../datacenter-install-v1/README.md) covers servers with the owner's own certificate. Its files, bytes and behavior do not change, and every rule in it applies here unless this page says otherwise.

`generate.py` writes every schema, fixture and vector. Do not edit them by hand. Keys in the vectors are public test keys.

## Versions

| Side | Rule |
| --- | --- |
| Server | Advertises `pilot.host.install.v2` next to `pilot.host.install`, only if the owner allowed installs at pairing and a release catalog with a `managed_address` section is on the server. No such catalog ships yet, so this is off. |
| Console | Sends v2 messages only to a server that advertises v2. A server without it keeps working with v1. |
| Operation | Belongs to the version that prepared it. The other version answers `not_found`. |
| Saved record | A v1 operation is saved with exactly the bytes it had before v2 existed. |

`pilot.host.install.v2` uses the same v0 envelope, size limits and strict JSON rules as v1. For `endpoint-proof` the envelope `id` must be a fresh lowercase UUIDv4.

`managed_address` in the catalog holds `caddy`, `ca_directory` and `ca_root_pem`. The server ignores a catalog with any other pair:

| `ca_directory` | `ca_root_pem` |
| --- | --- |
| `https://acme-v02.api.letsencrypt.org/directory` | ISRG Root X1, optionally ISRG Root X2, and nothing else |
| `https://acme-staging-v02.api.letsencrypt.org/directory` | ISRG Root X1 for the API itself, and the staging roots for its certificates |
| A private test CA | Its own roots |

## Messages

| Verb | Request | Result |
| --- | --- | --- |
| `address-candidates` | `address-candidates` | `address-candidates-result`. Reads only this server's own interfaces. |
| `prepare` | Adds `hostname` and `addresses` | `prepare-result`, with `prep` v2 inside |
| `endpoint-proof` | `endpoint-proof` | `endpoint-proof-result` |
| `endpoint-published` | `endpoint-published` | `status-result` |
| `endpoint-confirm` | `endpoint-confirm` | `status-result` |
| `apply` | v1 shape with an `install-plan` v2 manifest | `status-result` |
| `status`, `stop`, `resume`, `cancel` | v1 shape | `status-result` |
| `remove` | v1 shape with a `remove-manifest` v2 | `status-result` |

After activation the same work uses `host.operation.request.v2`. The kinds are `datacenter_status`, `datacenter_remove`, `datacenter_endpoint_proof`, `datacenter_endpoint_confirm`, `datacenter_endpoint_prepare`, `datacenter_endpoint_apply` and `datacenter_endpoint_status`. The five `datacenter_endpoint_*` kinds need the `datacenter_endpoint_v1` capability.

## Addresses

- At most one IPv4 and one IPv6 address, at least one in total, IPv4 first, each in its canonical text form.
- Only globally routable unicast addresses. `refused_addresses` in `vectors.json` lists one per refused range. The whole of 192.0.0.0/24 and 2001::/23 is refused, including the few reachable parts.
- A candidate is offered only when the default route's interface has exactly one usable public address in that family. Temporary, deprecated and tentative IPv6 addresses are skipped. `several` and `private` mean the owner has to type the address.
- A candidate proves nothing. Only a direct probe of that address does.

## Address proof

1. The Console sends `endpoint-proof` with a random 32-byte nonce that expires within 30 seconds.
2. The server opens TCP 443 for the approved address families and answers only the assigned name in the TLS handshake. It has no HTTP. A wrong or missing name fails the handshake. It closes by itself 60 seconds after the last accepted request. No other port opens.
3. The server connects to its own port 443, reads the key it really serves, and signs the body.
4. The Console connects to each address, asks for the assigned name and compares the SHA-256 of the served key (SPKI, DER) with `served_spki_sha256`. The certificate before issuance is self-signed on purpose. Nothing else in it matters.

The signature is Ed25519 by the host authority key, over these lines joined with a line feed and no trailing one: `paperplanes.host-authority.v1`, `POST`, `/authorize/datacenter-endpoint`, lowercase SHA-256 of the exact `body` text, `request_id`, `issued_at` in seconds. `request_id` equals the envelope `id`, or `command.id` on the hosted link.

| `phase` | `plan_sha256` | `host_id`, `pilot_id` | Key |
| --- | --- | --- | --- |
| `prepared` | SHA-256 of the prep bytes | `null` and the assessment ID. For an endpoint change, the installed host and hosted Pilot | Proof key, or the installed proxy's key |
| `accepted` | SHA-256 of the accepted plan | From the plan, and the assessment ID | Proof key |
| `issued` | Same | Same | The certificate Caddy serves, before activation |
| `active` | Same, or the committed change manifest | From the plan, and the hosted Pilot ID | The certificate Caddy serves |

A change of the address goes through `prepared`, `accepted` and `issued` again, with the ID of the change as `operation_id`, its revision, and the hosted Pilot. From `accepted` on `plan_sha256` is the digest of the approved change manifest. An `active` proof names the operation that made the current revision: the install for revision 1, the change after that.

`session_nonce` is `null` on the assessment link, which has none, and the reconciliation nonce on the hosted link. `cert_not_after_ms` and `acme_account_url` are `null` while unknown. A nonce works once, also after a restart. A repeat answers `approval_replayed`.

`reachability_sha256` in the plan is the SHA-256 of the exact `body` text of the last `prepared` proof whose addresses all passed. The server keeps the digests of the proofs it signed for this preparation and refuses a plan that names another one. A proof alone never allows a DNS change.

## Install

The plan adds `data`, `caddy` and `endpoint_verifier`. `endpoint_verifier` is the public half of the key that signs `endpoint-published` and `endpoint-confirm`. Only the job that checks addresses from outside may hold its private half. It must not be the trust root, a hosted data signer or a customer delete key, and its `kid` must not be one of theirs, because the gateway can sign with some of those. The server refuses such a plan with `approval_invalid`. `data.ca_directory` must equal the one in the preparation, which comes from the release catalog on the server. So no plan can choose another CA.

| Step | What the server does | What the Console does |
| --- | --- | --- |
| `accept` | Saves the approval. | |
| `checking_address` | Registers the ACME account once, with the key from the preparation. From here proofs carry `acme_account_url`. | Asks for an `accepted` proof and probes every address again. Writes the two CAA records in `vectors.json`, checks them on every authority, then writes A and AAAA with TTL 60. Checks all records on every authority again, then sends `endpoint-published`. |
| `stage_artifacts`, `install_packages` | As in v1. | |
| `publishing_dns` | Waits for `endpoint-published`, then until its own resolver returns exactly the approved addresses and the CAA record for this account. | Withdraws the records if the approval ends. |
| `issuing_certificate` | Closes the proof listener, starts Caddy on 443 and opens one order. Port 80 stays closed. | |
| `checking_https` | Checks the chain, name, expiry and key from this server, then waits for `endpoint-confirm`. | Asks for an `issued` proof, checks each address from outside, and confirms that proof. |
| `check_disk`, `format_disk` and later | As in v1. The disk is never touched before the outside check is confirmed. | |

The waiting steps keep `phase=staging` and report `error_code` with `retry_at_ms`. They go on by themselves and do not need `resume`. A failed order runs again after 15 minutes, and after the fourth one every hour. At a limit of the CA the server waits as long as the CA says, at most 6 hours before it asks again. The limit of 24 hours from `issued_at_ms` to the disk step includes the wait. After that the step stops with `disk_changed`, as in v1.

### Confirming the records

A server can only ask its own resolver, which can be out of date or wrong. So it never orders a certificate before the Console said that every authoritative server for the name returns exactly:

- the approved A and AAAA records, and no other address
- the two CAA records in `vectors.json`, for the account in the last `accepted` proof
- no CNAME and no delegation

`endpoint-published` carries that. `authorization` is a compact JWS like the one in `endpoint-confirm`, with the same key, but `typ` `pp-datacenter-dns+jwt` and `endpoint-published-claims` as its payload. The Console may send it as soon as it saw the records, also before the server reaches `publishing_dns`. The server saves it once per approval, and it survives a stop, a restart and a power cut. Then the server also checks its own resolver.

| Case | Answer |
| --- | --- |
| Not sent yet | The step waits with `dns_pending` and `retry_at_ms`. No order starts. |
| Sent again, or a lost answer | The current status. Nothing changes. |
| Sent before the ACME account exists | `busy` |
| Other account URL, addresses, hostname, plan, host or Pilot, bad signature, or the `typ` of `endpoint-confirm` | `approval_invalid` |
| Expired JWS | `approval_expired` |

An address change orders no certificate, and a renewal uses the records that were already checked, so neither needs `endpoint-published`. CAA records for a CA other than Let's Encrypt are not defined yet.

### Confirming the outside check

1. The server answers an `issued` proof only in `checking_https`, after its own checks passed. Before that the answer is `busy`. It saves the digest of the exact `body` text, the `request_id` and the served key of every issued proof before it answers. The Console may ask for several.
2. The Console connects to every address in the proof. The certificate must be valid for the name, and its key must be the one in the proof.
3. The Console saves that result, then sends `endpoint-confirm` for that one proof. `authorization` is a compact JWS, ES256, `typ` `pp-datacenter-endpoint+jwt`, `kid` of `endpoint_verifier` in the approved plan, valid for at most 30 seconds, with `endpoint-confirm-claims` as its payload. The server accepts that one key and nothing else. The hosted data signers, which sign the activation, cannot confirm an address.
4. The server checks every claim against its own record. The proof must be one it signed for this revision, at most 5 minutes old, and its key must still be the one served. It saves the proof digest and goes on to `check_disk`.

| Case | Answer |
| --- | --- |
| Same proof confirmed again, with a fresh or the same valid JWS | The current status. Nothing changes. |
| Another proof after one was confirmed | `approval_replayed` |
| Unknown proof, other request ID, plan, revision, host or Pilot, bad signature | `approval_invalid` |
| Expired JWS, or a proof older than 5 minutes | `approval_expired`. Ask for a new proof. |
| The served key changed since the proof | `runtime_conflict`. Ask for a new proof. |
| Lost answer | Read `https_proof_sha256` in the status. It is there only once a confirmation was saved. |

While the server waits, the status is `checking_https` without an `error_code`. A stop, a restart or a power cut keeps the confirmation. If the served key changes before the disk is formatted, the server drops the confirmation, `https_proof_sha256` goes away and the step is `checking_https` again.

Losing the ACME account key or its files stops with `local_recovery_required`. The server never registers a second account for the same approval. Every server has its own account and key.

## After the install

- `certificate` in the status holds the expiry of the certificate that is really served, whether it is trusted, and the last renewal error. The Console warns at 14 days and calls it urgent at 7. The server closes new sandboxes when the certificate is expired or not trusted. Running ones continue.
- `activation-evidence` and `activation-ack-claims` add `endpoint_revision`, `endpoint_sha256` and `https_proof_sha256`. The endpoint digest is the accepted plan's for revision 1 and the committed change manifest's after that. The last one is the digest saved by `endpoint-confirm`. The server refuses evidence and a claim that name any other proof, also one it signed itself.
- An `endpoint-change` manifest is approved like a plan. It names the base revision and both data objects. A stale base answers `runtime_conflict`. A change to a Paperplanes address is committed only after `endpoint-confirm` for the new revision, with the operation ID and manifest digest of the change. It also carries `endpoint_verifier`, with the same rules as in the plan. That is the only way to change the key, so a new one always needs the owner's passkey. `own_to_managed` and `managed_to_own` also need an empty, drained server, and carry the new trust document in `hosted_trust_bytes`. Only `data_origin` may differ in it. `address_change` sends `null`.
- `datacenter_endpoint_prepare` answers `endpoint-prepare-result`. `prep_bytes` is base64url of the exact `endpoint-prep` text, and `prep_sha256` in the manifest is the SHA-256 of that text. Asking again with the same ID gives the same bytes. A new ID replaces a change that was never approved, and answers `busy` while an approved one is running. `datacenter_endpoint_apply` and `datacenter_endpoint_status` answer `endpoint-status-result`.
- A change is `applying` until its outside check is confirmed. The old address stays the current one all that time, and sandboxes keep running. The server waits until its own resolver shows exactly the new addresses and the same CAA records, and reports `dns_pending` or `dns_conflict` with `retry_at_ms` until then. The confirmation makes the change `active` at once. The next activation names the new revision.
- An approved change that is not confirmed within an hour of `issued_at_ms` goes back by itself. The Console then restores the old records. A change that was only prepared is `cancelled` after an hour. Removal cancels any change.
- This Pilot does `address_change`. The other two purposes answer `unsupported_op` for now.
- A failed change goes back to the previous endpoint and checks it. Status then shows `restored`. If the server cannot tell, it shows `operator_recovery` and new sandboxes stay closed.
- Removal names the current endpoint revision, its digest and the hostname. The server never needs to be reachable for the DNS records to go away.

No message asks the server to change DNS, and no DNS credential is ever sent to it.
