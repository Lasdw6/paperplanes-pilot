# Pilot v0.1.0-alpha.4 reliability report

<!-- paperplanes-reliability pilot v0.1.0-alpha.4 pending -->

<!-- tested-artifact 983d9923a31ef672ca8214198d6375c89ff1847b 7b41111b2fef1c8f9387db1453eb8d53f643d36c76358eac75d63e861390ec5f -->

Soak gate **flagged**. Release evidence **pending**.

## Monthly runtime availability

Paperplanes targets **99.9% availability per UTC calendar month** for self-hosted deployments with at least two On-Demand hosts in distinct availability zones. The deployment needs routing that can reach a healthy host and enough capacity on the surviving hosts to serve the workload. A single host and Spot capacity receive no availability SLO.

One scheduled minute is good when an external client can create a fresh sandbox and verify an exec result through the normal placement and failover path within that minute. The SLI is good minutes divided by scheduled minutes. Failed and unobserved minutes consume the 0.1% budget, including during upgrades. A 30-day month permits **43 minutes 12 seconds** of unavailable or unobserved time.

**Monthly fleet SLI unmeasured.** This soak used one Spot host. The deployment conditions below describe the availability target.

### What the deployment can survive

| Failure | Fresh work and surviving sandboxes | Affected sandboxes |
| --- | --- | --- |
| One host lost | A healthy host can serve work when routing moves traffic and capacity is sufficient. | Running sandboxes on the lost host stop. Their memory and host-local storage have no cross-host recovery guarantee. |
| One availability zone lost | A healthy host in another zone can serve work when routing and shared dependencies remain reachable. | Sandboxes in the lost zone become unavailable. Single-zone storage may become inaccessible. |
| Rolling upgrade | Drain and upgrade one host at a time while another serves work. | Sandboxes still running on a host when it restarts stop. |
| Spot reclaim | The eligible On-Demand hosts can carry work displaced from optional Spot capacity. | Sandboxes on the reclaimed host stop. |
| Both hosts, a regional outage, or an unavailable shared dependency | Availability depends on the surviving infrastructure and reachability of shared dependencies. | Sandboxes can become unavailable across the deployment. |

## Environment and provenance

| Field | Observed |
| --- | --- |
| Runtime version and commit | v0.1.0-alpha.11 · dce06bd1e866bc7e64f4ceb889e857ba35cb2377 |
| Installed runtime and release binary SHA-256 | 22942256a849c14e1e531ed12bd578f516d7bf583f7e7991551f07df6b6d66a0 |
| Guest image SHA-256 | d068db5caa31f4106f5ae45b2aac6a055f6bc52cae370ab8b5cd0778d93b0730 |
| Pilot tag and commit | v0.1.0-alpha.4 · 983d9923a31ef672ca8214198d6375c89ff1847b |
| Installed Pilot SHA-256 | 9e99a80a7db25e0758ca186718614b0737a6f33a9967f7da2bfad6907489c34f |
| Pilot release archive SHA-256 | 7b41111b2fef1c8f9387db1453eb8d53f643d36c76358eac75d63e861390ec5f |
| Host and runner | EC2 c8i.4xlarge Spot in us-east-2c, nested KVM, Ubuntu 24.04, 128 GiB gp3 XFS sandbox volume · External Linux runner on WSL with SSH data and observation tunnels |
| Host kernel and Firecracker | 7.0.0-1021-aws · v1.14.1 |
| Sandbox volume | /dev/nvme1n1 · XFS mounted rw,relatime,inode64,logbufs=8,logbsize=32k,noquota |
| Workload profile and load | agent · one lane rotating CI, agent and parked roles |
| Density knee and load fraction | One lane passed (20/20 trials). Two lanes failed two trials. Soak load was 100% of the calibrated knee. |
| Run and start time (UTC) | 0b89906f-e23a-4c4f-a750-a041817ca6ea · 2026-12-07T22:35:05.823Z |
| Requested and measured duration | 6.00 h / 6.00 h |

The draft archive was built and attested from the alpha.4 tag. Its executable reports `0.1.0-alpha.3`, the version retained in the tagged source. The published digest and the downloaded archive matched. [Draft release](https://github.com/Lasdw6/paperplanes-pilot/releases/tag/untagged-9ac64a737065c14f715c) · [Tag build](https://github.com/Lasdw6/paperplanes-pilot/actions/runs/47889952277) · [Runtime release](https://github.com/Lasdw6/Paperplanes/releases/tag/v0.1.0-alpha.11)

## Service-level indicators

Steady state excludes injection, recovery and reconciliation windows. The all-windows column includes the scheduled faults. Create success requires a running sandbox and valid test ID. Exec success requires the expected exit and output, including an expected timeout when requested. Upload requires acknowledgement and download also requires byte equality. Survival includes observed running and parked sandbox-hours.

| SLI | Steady state | All windows |
| --- | --- | --- |
| Create success, all attempts | 3/3 (100.000%) | 5/5 (100.000%) |
| Create success, excluding capacity rejections | 3/3 (100.000%) | 5/5 (100.000%) |
| Create capacity rejection | 0/3 (0.000%) | 0/5 (0.000%) |
| Create latency p50 / p95 / p99 | 161.0 / 167.3 / 167.3 ms | 161.0 / 183.6 / 183.6 ms |
| Create latency p99.9 | 167.3 ms | 183.6 ms |
| Exec success | 760/760 (100.000%) | 805/805 (100.000%) |
| Exec request latency p50 / p95 / p99 | 154.2 / 385.7 / 439.0 ms | 148.9 / 385.7 / 439.0 ms |
| Expected customer deadlines | 79 | 84 |
| Upload acknowledgement | 164/164 (100.000%) | 173/173 (100.000%) |
| Download and byte validation | 164/164 (100.000%) | 173/173 (100.000%) |
| Delete acknowledgement | 2/2 (100.000%) | 3/3 (100.000%) |
| Delete already absent | 0 | 0 |
| Sandbox-hours | 5.682 | 5.991 |
| Unexpected deaths | 0 | 0 |
| Unexpected deaths per 1,000 sandbox-hours | 0.000 | 0.000 |
| One-sided 95% upper death rate per 1,000 sandbox-hours | 527.250 | 500.069 |
| Planned guest losses | 0 | 1 |

- Hosted lease extension succeeded in 10/10 planned trials. The sandbox in each trial stayed running beyond the original deadline and expired at the extended deadline after runtime acknowledgement. Lease run `75126298-ab87-4c75-a6c7-b4c259102021`.
- During the confirmed Pilot restart disconnect, existing guest operations succeeded 4/4 times with 1/1 sentinel verified. During the confirmed gateway partition, they succeeded 6/6 times with 1/1 sentinel verified. Pilot reconnected 4.511 seconds after the gateway impairment ended.

## Fault matrix

The gate flagged all nine faults. Eight fault windows had zero fresh create attempts. The host crash window recorded two successful create-and-exec probes, short of the required three. The harness emitted probes only when its sole workload lane turned over. The agent session occupied that lane through the first eight faults and the parked session held it until the crash. The capacity row measures typed rejections among the five observed create attempts. Storage admission under confirmed pressure remains unmeasured. [Harness issue #135](https://github.com/Lasdw6/Paperplanes/issues/135)

| Fault | Expected behavior | Outcome | Recovery / budget | Failed checks | Failure issue |
| --- | --- | --- | --- | --- | --- |
| kill-server | Replace the server process and preserve the existing guest and marker | fail | unobserved / 30 s | Three fresh create-and-exec round trips | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |
| restart-server | Replace the server process and preserve the existing guest and marker | fail | unobserved / 30 s | Three fresh create-and-exec round trips | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |
| restart-pilot | Replace Pilot, reconnect and preserve local guest operations | fail | unobserved / 30 s | Three fresh create-and-exec round trips | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |
| pilot-loss | Confirm gateway loss and preserve local creates and existing guest operations | fail | unobserved for fresh work / 10 s | Local data-plane availability during the injected interval | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |
| near-full-sandboxes | Reject creates below the disk reserve and preserve existing guest work | fail | unobserved / 60 s | Three fresh create-and-exec round trips and create behavior during confirmed storage pressure | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |
| host-memory-pressure | Preserve existing guest work below the memory reserve without a host OOM kill | fail | unobserved / 60 s | Three fresh create-and-exec round trips | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |
| guest-oom | Kill the workload, increment the guest OOM counter and keep the guest responsive | fail | unobserved / 30 s | Three fresh create-and-exec round trips | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |
| clock-skew | Preserve existing guest work and restore the host clock | fail | unobserved / 30 s | Three fresh create-and-exec round trips | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |
| crash-host | Observe a new boot, verify the fsynced marker offline, reclaim old guests and restore the warm pool | fail | unobserved / 180 s | Three fresh create-and-exec round trips | [#135](https://github.com/Lasdw6/Paperplanes/issues/135) |

The harness assigned `pilot-loss` 0 ms through its existing-guest exec shortcut and marked the round-trip check passed. The event log contains zero fresh creates during the injected interval, so fresh-work continuity remains unobserved. Pilot restarted with a new PID and reconnected during `restart-pilot`. The crash test verified a new boot, the fsynced marker before runtime cleanup, reclamation of the old guest and warm-pool repopulation. All nine faults passed the resource leak and SQLite checks.

## Hosted approval and recovery

These checks ran separately against an isolated console built from Lasdw6/pprplanes main at `9b56c0d15262ba9c54d4a1c9ba18926fe091a224`, with its own PostgreSQL database and migration 027 applied. [Console commit](https://github.com/Lasdw6/pprplanes/commit/9b56c0d15262ba9c54d4a1c9ba18926fe091a224)

| Check | Outcome | Evidence |
| --- | --- | --- |
| Initial approval | pass | The initial approval was consumed. The enrolled host reported ready with data access ready. |
| Expired recovery approval | pass | The unused approval expired after its 30-minute lifetime. The recovery request was denied and the approval remained unconsumed. |
| Fresh recovery approval | pass | A fresh approval was consumed and the replacement recovered the host to ready with data access ready. |
| Recovery approval reuse | pass | Reuse was denied. The ready host session and approval records stayed the same. |

## Evidence and disposition

- The tables retain the completed soak and hosted recovery results. An earlier soak stopped when the workstation runner reset. The replacement run completed the full six hours. [Tested harness](https://github.com/Lasdw6/Paperplanes/tree/066d37d2cc77f2aa25caead7c0ee3c3cc26ebb38/bench/reliability)
- The gate still requires 24 soak hours, 100 sandbox-hours, 1,000 successful creates, 2,000 execs and a passing fault matrix. Eleven scenarios were absent from this run: kill-node, kill-vmm, restart-node, reboot, full-sandboxes, full-state, sqlite-read-only, sqlite-fsync, runner-loss, spot-notice and upgrade. The run recorded one telemetry error and zero final resource findings.
- AWS teardown was verified on 2026-12-08 UTC in us-east-2. The soak instance was terminated, the run security group was absent and no run EBS volumes remained.
- Release disposition remains pending. The alpha.4 release is a draft.
