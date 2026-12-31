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

## Messages

| Verb | Request | Result |
| --- | --- | --- |
| `address-candidates` | `address-candidates` | `address-candidates-result`. Reads only this server's own interfaces. |
| `prepare` | Adds `hostname` and `addresses` | `prepare-result`, with `prep` v2 inside |
| `endpoint-proof` | `endpoint-proof` | `endpoint-proof-result` |
| `apply` | v1 shape with an `install-plan` v2 manifest | `status-result` |
| `status`, `stop`, `resume`, `cancel` | v1 shape | `status-result` |
| `remove` | v1 shape with a `remove-manifest` v2 | `status-result` |

After activation the same work uses `host.operation.request.v2`. The kinds are `datacenter_status`, `datacenter_remove`, `datacenter_endpoint_proof`, `datacenter_endpoint_prepare`, `datacenter_endpoint_apply` and `datacenter_endpoint_status`. The last three need the `datacenter_endpoint_v1` capability.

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

`session_nonce` is `null` on the assessment link, which has none, and the reconciliation nonce on the hosted link. `cert_not_after_ms` and `acme_account_url` are `null` while unknown. A nonce works once, also after a restart. A repeat answers `approval_replayed`.

`reachability_sha256` in the plan is the SHA-256 of the exact `body` text of the last `prepared` proof whose addresses all passed. The server keeps the digests of the proofs it signed for this preparation and refuses a plan that names another one. A proof alone never allows a DNS change.

## Install

The plan adds `data` and `caddy`. `data.ca_directory` must equal the one in the preparation. The server refuses the Let's Encrypt production directory for now, whoever signs it.

| Step | What the server does | What the Console does |
| --- | --- | --- |
| `accept` | Saves the approval. | |
| `checking_address` | Registers the ACME account once, with the key from the preparation. From here proofs carry `acme_account_url`. | Asks for an `accepted` proof and probes every address again. Writes the two CAA records in `vectors.json`, checks them on every authority, then writes A and AAAA with TTL 60. |
| `stage_artifacts`, `install_packages` | As in v1. | |
| `publishing_dns` | Waits until its own resolver returns exactly the approved addresses and the CAA record for this account. | Withdraws the records if the approval ends. |
| `issuing_certificate` | Closes the proof listener, starts Caddy on 443 and opens one order. Port 80 stays closed. | |
| `checking_https` | Checks the chain, name, expiry and key from this server. | Asks for an `issued` proof and checks each address from outside. |
| `check_disk`, `format_disk` and later | As in v1. The disk is never touched before the certificate works. | |

The waiting steps keep `phase=staging` and report `error_code` with `retry_at_ms`. They go on by themselves and do not need `resume`. The limit of 24 hours from `issued_at_ms` to the disk step includes the wait. After that the step stops with `disk_changed`, as in v1.

Losing the ACME account key or its files stops with `local_recovery_required`. The server never registers a second account for the same approval.

## After the install

- `certificate` in the status holds the expiry of the certificate that is really served, whether it is trusted, and the last renewal error. The Console warns at 14 days and calls it urgent at 7. The server closes new sandboxes when the certificate is expired or not trusted. Running ones continue.
- `activation-evidence` and `activation-ack-claims` add `endpoint_revision`, `endpoint_sha256` and `https_proof_sha256`. The endpoint digest is the accepted plan's for revision 1 and the committed change manifest's after that. The last one is the SHA-256 of the exact `body` text of the `issued` proof the Console accepted.
- An `endpoint-change` manifest is approved like a plan. It names the base revision and both data objects. A stale base answers `runtime_conflict`. `own_to_managed` and `managed_to_own` also need an empty, drained server, and carry the new trust document in `hosted_trust_bytes`. Only `data_origin` may differ in it. `address_change` sends `null`.
- A failed change goes back to the previous endpoint and checks it. Status then shows `restored`. If the server cannot tell, it shows `operator_recovery` and new sandboxes stay closed.
- Removal names the current endpoint revision, its digest and the hostname. The server never needs to be reachable for the DNS records to go away.

No message asks the server to change DNS, and no DNS credential is ever sent to it.
