# Paperplanes Pilot

Pilot runs next to a self-hosted Paperplanes sandbox runtime. It connects out to the Paperplanes console over one mutually authenticated WebSocket. The console can ask Pilot to inspect and manage sandboxes through a fixed list of operations. The runtime and sandbox processes stay in the customer environment.

## What the console can do

The customer owns Pilot's config. It starts with an empty operation allowlist. The customer can allow inventory, health, profile listing, sandbox lifecycle operations, and bounded guest exec and file access. Pilot also enforces local rate, profile, and capacity limits and skips sandboxes labeled `ppr.ignore`.

Delegated deletes need a short-lived approval from a registered WebAuthn passkey with user verification or an independently held CLI signing key. Pilot verifies the signature covers the exact sandbox, account, and Pilot, and records the approval nonce before issuing the delete with the local admin token.

Hosted enrollment forwards lifecycle requests on the same outbound connection and disables guest RPCs on Pilot. Customers can delete their own hosted sandboxes using a scoped account key. Pilot verifies a separate exact-target ingress authorization and forwards the delete with a dedicated local credential. [Hosted runtime enrollment](docs/hosted-enrollment.md)

## Run locally

Obtain the console TLS CA, per-account Pilot CA, and enrollment certificate for your account and Pilot ID. Pilot can generate a new key and renew its enrollment certificate over the console link. Keep the private key, policy, and writable state under the Pilot service account's control. Supply distinct operate and admin tokens in the local environment variables named by the config.

For Ubuntu 24.04 and a static Linux build, follow the [installation instructions](docs/install.md).

```sh
cargo build --locked --release
target/release/pilot check-config --config /etc/pilot/pilot.toml
target/release/pilot run --config /etc/pilot/pilot.toml
target/release/pilot version
```

Use [the commented config](examples/pilot.toml) as a starting point. Create the parent directories for any audit file and replay journal before starting Pilot. `check-config` validates the TOML, policy, certificate identity, and certificate/key pair without making network calls. Operational diagnostics go to stderr and audit records go to stdout.

Enroll browser approval passkeys on the Pilot host while the service runs. See the [passkey instructions](docs/install.md#3-enroll-a-passkey-while-pilot-runs).

For a new delete-enabled Pilot, provision its journal once with `target/release/pilot init-state --config /etc/pilot/pilot.toml`. The command refuses to overwrite an existing journal. `run` refuses to start with deletes enabled and a missing journal. Preserve the journal across deployments and restarts. If it is lost, see the [recovery guidance](docs/threat-model.md#compromised-console).

## Workspace

| Crate | Role |
| --- | --- |
| `pilot` | CLI, request dispatch, and end-to-end mock console tests |
| `pilot-proto` | v0 messages, operation types, and approval signing bytes |
| `pilot-guard` | Customer policy, rate limits, signature checks, and replay journal |
| `pilot-audit` | JSON-lines audit writer |
| `pilot-link` | Outbound mTLS WebSocket, heartbeats, and reconnects |
| `runtime-client` | Runtime trait, HTTP client, and in-memory mock |

See the [v0 protocol](contracts/pilot-protocol/v0/README.md), [vendored runtime contract](contracts/vendor/README.md), and [threat model](docs/threat-model.md). The mock console generates its certificates in the test and runs over an actual mTLS WebSocket. `cargo test --locked --workspace` runs without KVM or a deployed runtime.
