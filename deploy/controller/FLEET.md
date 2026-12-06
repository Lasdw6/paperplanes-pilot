# Customer-side fleet approval gate

The fleet gate is optional on a controller. It requires Python 3.12, the
runtime contract's Python dependencies and Terraform version, AWS CLI, Git,
and a Pilot build with fleet support. The controller's default instance
profile grants no AWS API access. The AWS admin provisions the separate backend
stack and seeds its exact state key using the runtime contract before enabling
the gate. Pin a reviewed runtime commit and stage its Git objects locally.

Install `fleet_gate.py` at `/usr/local/lib/pilot/fleet_gate.py` and its service
in the systemd unit directory. Create `/var/lib/paperplanes-fleet-ops` with
root ownership, group `pilot`, mode `0750`. Create the `inbox` subdirectory
owned by `pilot` with mode `0700`, and the `private` subdirectory owned by
root with mode `0700`. Place a root-owned configuration in
`/etc/pilot/fleet-gate.json` with mode `0600`. Set the following fields.

| Field | Value |
| --- | --- |
| `account_id`, `pilot_id`, `stack_arn` | Installed controller identity and exact CloudFormation stack ARN. |
| `host_id`, `profile_ref` | Local enrollment host identity and the reviewed versioned profile label, such as `agent@1`. |
| `module_repository`, `module_commit` | Local Git checkout and exact 40-character pin for the runtime module. The gate extracts the tracked files from the pinned commit. |
| `deployment` | Customer-owned `deployment` object from the runtime contract. It pins the backend, AWS boundaries, release, profile and build. The gate checks the reviewed plan's host, network, endpoint, and build against these local values. The initial gate accepts one host in a new VPC with NAT. |
| `aws_home`, `authority` | Local AWS configuration home and the `plan`, `apply` and `teardown` entries. Each entry gives a `profile` and exact `session_arn_prefix` such as `arn:aws:sts::123456789012:assumed-role/customer-fleet-plan`. The customer supplies isolated, temporary role sessions with the runtime contract's scoped backend and operation policies. |
| `passkeys` | Path to a root-owned file containing an array of independently pinned passkeys. Entries carry `credential_id`, `public_key_cose`, `rp_id` and `origins`. Use the same credential and relying party that the owner enrolled on the controller. |
| `host_helper` | Absolute path to a root-owned executable implementing the customer-side handoff below. |

The host helper accepts an action and one private handoff or receipt file.
It returns `{"verified":true}` only when the requested checks succeed.

- For `preflight`, check live offerings, quotas, price assumptions and
  endpoint prerequisites against the local deployment document.
- For `enroll-and-verify`, use the runtime's fixed `paperplanes-enroll` entry
  point on the recorded instance. Stage locally pinned trust and private TLS
  material through the customer's designated transport. Match the handoff's
  `pilot_host_id` to the registered runtime host, check runtime readiness and
  run a directly authorized test from the approved network. Keep the host
  isolated from new placements during the test.
- For `drain-check`, check the exact receipt's host and dependencies, and
  confirm there are no protected `ppr.ignore` sandboxes or active placements.
  The gate calls this check before preparing and before dispatching teardown.
- For `teardown-complete`, revoke the managed host enrollment after the
  Terraform helper verifies empty AWS inventory. The read-only
  `verify-revoked` and `verify-enrollment` commands reconcile uncertain
  results without starting mutations.

Install the helper and scope its AWS authority to the approved installation.
Once configured, create the root-owned `/etc/pilot/fleet-enabled` marker,
start `pilot-fleet-gate.service`, and restart `pilot.service` so it advertises
fleet operation support on its existing v0 link.

The controller presents a saved execution manifest for passkey approval.
It verifies the challenge against the exact saved manifest and the locally
pinned credential. Before a destroy, review that same manifest independently
on the controller and then confirm its SHA-256 as the customer operator.

```sh
sudo python3 /usr/local/lib/pilot/fleet_gate.py --review-teardown "$operation_id"
sudo python3 /usr/local/lib/pilot/fleet_gate.py --confirm-teardown "$operation_id" --manifest-sha256 "$reviewed_sha256"
```

A dispatch interrupted after recording its fence goes to recovery. Use
read-only reconciliation to check the receipt, then get a fresh approval for
any additional cloud mutations. The backend and controller are outside the
fleet destroy plan. Their removal needs a separate customer action after
fleet teardown and enrollment revocation.
