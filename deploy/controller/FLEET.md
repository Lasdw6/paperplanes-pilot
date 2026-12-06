# Customer-side fleet approval gate

The fleet gate is optional on a controller. It requires Python 3.12, the
runtime contract's Python dependencies and Terraform version, AWS CLI, Git,
and a Pilot build with fleet support. The controller's default instance
profile grants no AWS API access. The AWS admin provisions the separate backend
stack and seeds its exact state key using the runtime contract before enabling
the gate. Pin a reviewed runtime commit and stage its Git objects locally.

Install `fleet_gate.py`, `fleet_host.py`, and `fleet_host_remote.py` under
`/usr/local/lib/pilot`. Set `fleet_host.py` mode `0755` and install the gate's
service in the systemd unit directory. Create `/var/lib/paperplanes-fleet-ops` with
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
| `host_helper` | `/usr/local/lib/pilot/fleet_host.py`. |

The host helper accepts an action and one private handoff or receipt file.
It returns `{"verified":true}` only when the requested checks succeed.

- For `preflight`, check live offerings, quotas, price assumptions and
  endpoint prerequisites against the local deployment document.
- For `enroll-and-verify`, generate the CSR and authority key on the recorded
  instance. Pin its SSH key using Systems Manager, send the CSR through the
  controller's mTLS identity, and run the fixed runtime `paperplanes-enroll`
  entry point over SSH through Session Manager. Stage trust and private TLS
  over SSH. The helper makes an HTTPS readiness request from the host's VPC
  and verifies one sandbox command against the runtime's local authenticated
  API. The apply approval covers this one labeled sandbox, its fixed command,
  and its cleanup. New placements stay quarantined during verification.
- For `drain-check`, check the exact receipt's host and dependencies, and
  confirm there are no protected `ppr.ignore` sandboxes or active placements.
  The gate calls this check before preparing and before dispatching teardown.
- For `teardown-complete`, revoke the managed host enrollment after the
  Terraform helper verifies empty AWS inventory. The read-only
  `verify-revoked` and `verify-enrollment` commands reconcile uncertain
  results without starting mutations.

Install OpenSSH and the AWS Session Manager plugin. Give the helper a separate
short-lived AWS profile with EC2 and quota reads, and scope `ssm:SendCommand`
and `ssm:StartSession` to the installation's instances and the AWS-managed
run-shell and SSH documents. Allow GetCommandInvocation to retrieve the public
host keys. The helper never passes TLS or identity private keys to Run Command.

Create a root-owned `/etc/pilot/fleet-host.json` with mode `0600`. Set
`profile`, `session_arn_prefix`, `ssh_key` (matching `deployment.ssh_public_key`),
`gateway_url` (an HTTPS origin), the controller's `controller_cert` and
`controller_key`, and `gateway_ca` for a private gateway CA. Set `trust_file`
and `trust_sha256` from the independently verified hosted enrollment document.
Use `sha256-<digest>` for the hosted profile revision. It carries the same
digest as Terraform's `sha256:<digest>` pin in the runtime's identifier format.
For private mode set the `private_tls` paths `certificate`, `key` and `trust_ca`.
Set `spot_ceiling_hourly_usd` to the separately authorized hourly Spot price.

Enroll the passkey through the ordinary Pilot registration workflow and import
the same browser enrollment file on the controller. Use the RP and origin
displayed during that registration to configure the controller's
`approval_rp_id` and `approval_origins`. Export the locally verified public
keys from the controller's configured approval key state. Keep one exact
console origin in the exported list so that it matches `pilot_passkeys.origin`.

```sh
umask 077
jq --arg rp "$controller_approval_rp" --arg origin "$controller_approval_origin" \
  '[.keys[] | select(.rp_id == $rp) | {credential_id, public_key_cose, rp_id, origins: [$origin]}] |
   select(length > 0)' "$controller_approval_key_state" > fleet-passkeys.json
sudo install -m 0600 fleet-passkeys.json /etc/pilot/fleet-passkeys.json
```

Once configured, create the root-owned `/etc/pilot/fleet-enabled` marker,
start `pilot-fleet-gate.service`, and restart `pilot.service` so it advertises
fleet operation support on its existing v0 link.

The controller presents a saved execution manifest for passkey approval.
It verifies the challenge against the exact saved manifest and the locally
pinned credential. Teardown waits after the console passkey approval until
the customer operator reviews the same manifest on the controller and runs
`confirm-teardown` with its SHA-256. The gate removes processed inbox frames
and retains the manifest, dispatch fence, and receipt in its private state.

```sh
sudo python3 /usr/local/lib/pilot/fleet_gate.py --review-teardown "$operation_id"
sudo python3 /usr/local/lib/pilot/fleet_gate.py --confirm-teardown "$operation_id" --manifest-sha256 "$reviewed_sha256"
```

A dispatch interrupted after recording its fence goes to recovery. Use
read-only reconciliation to check the receipt, then get a fresh approval for
any additional cloud mutations. If Terraform completed and only host setup
was interrupted, the customer operator can retry `fleet_host.py
enroll-and-verify` with that operation's private `handoff.json`. The existing
receipt, certificate authority pin, and canary idempotency key remain bound
to the original approval. Reconcile from the console after host setup succeeds.
The backend and controller are outside the
fleet destroy plan. Their removal needs a separate customer action after
fleet teardown and enrollment revocation.
