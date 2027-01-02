# Customer-side fleet approval gate

For a new AWS connection, use the [v2 provisioner stack](PROVISIONER.md).
The steps below apply to a manually managed controller.

The fleet gate is optional on a controller. It requires Python 3.12, the
runtime contract's Python dependencies and Terraform version, AWS CLI, Git,
and a Pilot build with fleet support. The controller's default instance
profile grants no AWS API access. The AWS admin provisions the separate backend
stack and seeds its exact state key using the runtime contract before enabling
the gate. Pin a reviewed runtime commit and stage its Git objects locally.

Install `fleet_gate.py`, `fleet_host.py`, `fleet_host_remote.py`, and
`fleet_host_bootstrap.sh` under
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
- For `enroll-and-verify`, wait for the recorded instance to bootstrap and
  generate its CSR and authority key there. The helper selects the signed
  regional Ubuntu HTTPS mirror when the instance uses Ubuntu's default archive.
  If cloud-init has stopped and bootstrap is incomplete, it retries the fixed
  runtime bootstrap under a lock. It first saves a report of the failed run, see
  [When the setup of a server fails](#when-the-setup-of-a-server-fails). Pin the host's SSH key through Systems Manager, send the CSR through the
  controller's mTLS identity, and run the fixed runtime `paperplanes-enroll`
  entry point over SSH through Session Manager. Stage trust and private TLS
  over SSH. The helper makes an HTTPS readiness request from the host's VPC
  and verifies one sandbox command against the runtime's local authenticated
  API. The apply approval covers this one labeled sandbox, its fixed command,
  and its cleanup. New placements stay quarantined during verification.
- For `drain-check`, check the exact receipt's host and dependencies, acquire a
  bounded runtime teardown admission fence over SSH, and re-read inventory under
  that fence. The helper stores the returned fence token beside the receipt.
  Confirm there are no protected `ppr.ignore` sandboxes or active placements.
  The gate calls this check before preparing and again before dispatching
  teardown. During Terraform destroy it marks the fence committed, renews the
  lease about every 45 seconds, and releases the fence if destroy aborts before
  commitment. If the lease expires before destroy starts, admission reopens
  automatically; after destroy starts, expiry leaves the node fenced until the
  host is gone.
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
pinned credential before dispatching teardown. The operator can display the
saved manifest on the controller with `review-teardown`. The gate removes processed inbox frames
and retains the manifest, dispatch fence, and receipt in its private state.
Malformed or misaddressed inbox frames go into the root-only `private/rejected`
directory. The controller retains the `destroying` event so it can deliver it
before `empty` even when teardown finishes between heartbeats.

```sh
sudo python3 /usr/local/lib/pilot/fleet_gate.py --review-teardown "$operation_id"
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

## When the setup of a server fails

Cloud-init runs the setup once. If that run fails, the controller first saves a short
report about it. Only then does it run the setup again, one time for each attempt to
connect the server.

On the controller, `journalctl -t paperplanes-fleet-host` shows a `server_setup_failed`
record with the step, script line and exit code, and the path of the report. The reports
are in the private folder of the operation:

| File in `/var/lib/paperplanes-fleet-ops/private/OPERATION_ID/` | Content |
| --- | --- |
| `setup-report-first.txt` | The run by cloud-init. |
| `setup-report-retry.txt` | The latest run by the controller that failed too. |

A report has only lines of a fixed shape: the reason, step, line and exit code, free disk
space and memory, the state of the services, and error numbers of `curl` and the
installer. Other text never leaves the server, as it could hold a secret. The step is
`unknown` if the runtime is v0.1.0-alpha.30 or older, or if the setup could not report it.
The Console gets neither the report nor the step.

The full logs stay on the server, readable by root only: `/var/log/cloud-init-output.log`
for the first run, and `/var/log/paperplanes-setup-retry.log` for the last 256 KiB of the
latest other run.

## Recovered acceptance run

The first private `c8i.4xlarge` Spot run needed these interventions. The fresh
acceptance run must fail if any of them is required again.

| Manual recovery | Cause | Automated handling and regression coverage |
| --- | --- | --- |
| Retired the unapproved operation, regenerated the plan, and approved it again. | Seeded Terraform state represented an absent lineage as an empty string. | The gate emits `null` only for empty state at serial zero. Gate and console fixtures cover the initial state. |
| Switched the instance from the global Ubuntu archive to the Ohio Ubuntu HTTPS archive. Waited for software installation to complete. | The global archive timed out over TLS from the private subnet. A short SSM wait expired during cloud-init. | The receipt-bound helper changes only the official Ubuntu archive, waits for cloud-init, and retries the pinned bootstrap under a lock after a failed run. The shell regression exercises a running boot, a failed boot, and a second call after readiness. |
| Regenerated and repinned the local gateway certificate, then restarted the fixture. | Python's strict chain validation required the gateway authority identifier and the CA subject identifier. | The console certificate generator sets both and its TLS fixture checks that they match. |
| Converted the profile revision to the hosted identifier format, repinned trust, and archived the incomplete runtime config after checking the host had no installed Pilot. | Terraform uses `sha256:<digest>` and the hosted identifier uses `sha256-<digest>`. | The host helper validates both representations against the reviewed digest before setup. Its regression rejects a mismatched digest. |
| Stopped the stalled enrollment process and its curl child, retried the same receipt and CSR, then reconciled through the console. | Enrollment could hold its lock during a stalled HTTPS request. The installer also expected a live mTLS connection before Pilot had connected. | A bounded launcher stops the installer and its children. Retries reuse the host key and CSR. The installer checks the local service, and the helper waits for verified console inventory separately. The regression simulates a timed-out installer and a successful retry without a live connection at installer exit. |
| Verified the exact remaining EIP was detached and scoped to the approval, released it, then removed its stale Terraform state entry. Verified empty and revoked the host. | NAT deletion and EIP detachment completed at different times, leaving one EIP in state after destroy exited. | The gate checks the receipt, approved targets, tags, state serial and detachment before retrying the release. Its regression rejects a foreign allocation and asserts the exact release and state address. |

The local acceptance fixture also needed certificate modules initialized before
WebAuthn helpers, setup writes through the application database role, paired
Pilot renewal settings, and the exact plan route without a trailing slash. The
AWS fixture uses an isolated principal for scoped role assumption, uses the
`servicequotas` IAM namespace, pins the SSH key before opening the reverse
tunnel, and checks S3 delete responses without relying on a quiet response body.
