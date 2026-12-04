# Hosted runtime enrollment

Hosted enrollment enables the v1 lifecycle protocol on Pilot's existing outbound
mTLS connection. The console must enroll the same account, Pilot, host ID,
region, and data origin. A hosted Pilot still accepts authorized v0 inventory,
get, and human-approved delete requests. Guest requests are denied on both
protocol versions.

## Enable the runtime listeners

Configure the runtime's hosted management and data listeners on distinct
loopback ports. Start the runtime with `paperplanes server --hosted-config` and
expose only the data paths through a customer-operated HTTPS proxy. Set the
runtime's configured account, host, data origin, trust root ID, and root public
JWK to the values you independently verified for the enrollment. Keep the
private management port and the local operator credential on the host. [Runtime hosted enrollment](https://github.com/Lasdw6/Paperplanes/blob/main/docs/hosted-runtime.md)

Provision distinct local bearer files for hosted lifecycle, customer delete,
and signer-set installation. Each file holds one raw bearer and is readable
only by the operator and the Pilot service where applicable. Configure the
runtime with the corresponding hash files. The v0 operate and admin
credentials remain separate from these three bearers.

## Pin the enrollment

Create a local JSON file with the following shape. Replace the example values
with your account's values. The signed initial signer set is an ES256
`pp-signers+jwt` under the pinned root. The customer-delete keys are separate
ES256 public keys for the isolated ingress authorizer. This authorizer also
signs committed revocations and reconnect watermarks with distinct token
purposes. Keep private signing keys outside the enrollment.

```json
{
  "account_id": "account-123",
  "host_id": "host-123",
  "data_listener_enabled": true,
  "data_origin": "https://sandboxes.example.com",
  "management_url": "http://127.0.0.1:8081",
  "lifecycle_token_file": "/etc/pilot/hosted-lifecycle.token",
  "customer_delete_token_file": "/etc/pilot/hosted-customer-delete.token",
  "trust_admin_token_file": "/etc/pilot/hosted-trust-admin.token",
  "state_file": "/var/lib/pilot/hosted-state.json",
  "trust_root_id": "data-root-1",
  "root_public_jwk": { "kty": "EC", "crv": "P-256", "x": "<base64url>", "y": "<base64url>" },
  "initial_signer_set": "<root-signed compact JWS>",
  "delete_issuer": "https://paperplanes.sh",
  "customer_delete_keys": {
    "delete-1": { "kty": "EC", "crv": "P-256", "x": "<base64url>", "y": "<base64url>" }
  },
  "placement": { "region": "us-east-2", "zone": "us-east-2a", "labels": {} },
  "max_sandboxes": 4,
  "profiles": [
    {
      "profile_id": "agent",
      "profile_revision": "rev-1",
      "lease_policy": { "default_seconds": 1800, "maximum_seconds": 86400 },
      "resources": { "slots": 1, "cpu_millis": 1000, "memory_bytes": 1073741824, "disk_bytes": 4294967296 },
      "warm_slots": 0,
      "binding_tier": "hosted",
      "data_operations": ["exec", "files:read", "files:write"]
    }
  ]
}
```

Use the runtime's permitted profiles, immutable revisions and lease settings.
Set `max_sandboxes` to the runtime's configured slot ceiling. The runtime
enforces slot and disk capacity atomically, including callers outside Pilot.
The Pilot report uses its observed active count for slot headroom. The
operator is responsible for synchronized host time and the HTTPS endpoint.

Obtain the trust bundle or its signing-root fingerprint independently of the
console enrollment archive. After checking the pins and local settings, pass
the file and its verified SHA-256 digest to initial setup.

```sh
sudo pilot setup --bundle pilot.zip \
  --hosted-enrollment hosted-enrollment.json \
  --hosted-enrollment-sha256 "$VERIFIED_ENROLLMENT_SHA256"
```

For an existing installation, the local operator can install the verified file
under `/etc/pilot`, add `hosted_enrollment = "hosted-enrollment.json"` at the
top of `pilot.toml`, and stop Pilot before activating hosted mode. Put the
journal in a service-owned directory (mode 0700). Run these commands for a
first hosted enrollment.

```sh
sudo -u pilot pilot init-hosted-state
sudo -u pilot pilot check-config
sudo systemctl restart pilot.service
```

Initial `pilot setup` provisions the journal and its sibling
`<state_file>.enrollment` marker. Keep the marker on durable local storage and
exclude it from journal restores. Pilot verifies the active journal against the
marker. Initial enrollment cannot recreate a journal once the marker exists.

Back up the journal and runtime database while Pilot and the runtime are
quiesced. For recovery, stop Pilot, verify the backup belongs to this host and
enrollment, and reconcile its revocation high-water mark and signer state with
the console and runtime. Give the Pilot service user read access to the
protected backup and run:

```sh
sudo -u pilot pilot recover-hosted-state --backup /path/to/verified-hosted-state.json
sudo -u pilot pilot check-config
sudo systemctl restart pilot.service
```

The command preserves the enrollment marker's time high-water mark and fences
all outstanding customer-delete proofs, including those issued within the
five-second clock-skew window. Wait at least six seconds after recovery before
requesting fresh proofs, and check that the host and issuer clocks agree. For
an upgrade from an unmarked journal, use the stopped Pilot's current journal
as `--backup`. If the marker or backup cannot be trusted, keep Pilot stopped
and coordinate re-enrollment with a new authorization pin.

Pilot installs the signed initial set on its first v1 connection and reports
endpoint readiness after the runtime acknowledges it. Subsequent
`runtime.hosted.install_signers` updates use the same root and a higher
version. A byte-identical retry is safe. The connected gateway needs to
negotiate `hosted.signers.v1` to send these updates. A local operator can also
install a newer root-signed set by updating `initial_signer_set` and restarting
Pilot. Root changes require coordinated local re-enrollment of Pilot and the
runtime with the new pin. The runtime pins enrollment and data trust in its
database. Root revocation uses the runtime's local operator interface.

On reconnect, Pilot publishes its durable revocation sequence, a fresh
challenge, and an inventory snapshot. Pilot allows reads and verifies each
signed revocation before forwarding it. Hosted mutations open once the
runtime has durably applied every revocation through the authorizer's signed
watermark for that session and challenge. The console and
runtime keep the original attempt and mutation identities across reconnects.
Customer deletes require a short-lived signed authorization for the exact
account, host, sandbox generation, operation, and customer key. The runtime
returns a durable absence receipt through Pilot. Delegated deletes keep the
existing signed human approval and nonce journal.
