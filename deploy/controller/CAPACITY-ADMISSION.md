# Host admission under concurrent creates

## Runtime alpha.27 on Ohio Spot

Every offered size reached its full sandbox count both sequentially and in one burst on XFS with reflink. The first excess create returned the capacity error. The c8i.xlarge diagnostic reached three sandboxes and remains outside the offered list.

| Size | Sequential / burst verified | Warm median / p95 (ms) | Cold median / p95 (ms) | Full burst (ms) | Purchase | Zone |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `c8i.2xlarge` | 7 / 7 | 106.5 / 110.0 (n=23) | 1297.1 / 1305.1 (n=24) | 238.9 | spot | `us-east-2b` |
| `c8i.4xlarge` | 16 / 16 | 119.9 / 126.2 (n=23) | 1303.1 / 1315.2 (n=24) | 384.2 | spot | `us-east-2b` |
| `c8i.8xlarge` | 32 / 32 | 125.5 / 131.7 (n=24) | 1307.3 / 1311.5 (n=24) | 806.0 | spot | `us-east-2a` |
| `m8i.2xlarge` | 8 / 8 | 111.1 / 115.7 (n=23) | 1302.9 / 1321.3 (n=24) | 271.6 | spot | `us-east-2a` |
| `m8i.4xlarge` | 16 / 16 | 126.2 / 129.4 (n=23) | 1313.4 / 1332.6 (n=24) | 400.5 | spot | `us-east-2a` |
| `m8i.8xlarge` | 32 / 32 | 130.9 / 138.5 (n=24) | 1314.2 / 1339.9 (n=24) | 816.2 | spot | `us-east-2a` |
| `r8i.2xlarge` | 8 / 8 | 103.1 / 105.1 (n=23) | 1286.5 / 1300.6 (n=24) | 284.6 | spot | `us-east-2a` |
| `r8i.4xlarge` | 16 / 16 | 120.1 / 128.2 (n=23) | 1300.7 / 1307.4 (n=24) | 389.8 | spot | `us-east-2a` |
| `r8i.8xlarge` | 32 / 32 | 130.1 / 135.4 (n=24) | 1317.0 / 1325.0 (n=24) | 842.3 | spot | `us-east-2a` |
| `c8i.xlarge` | 3 / 3 | 107.3 / 110.4 (n=23) | 1303.8 / 1336.9 (n=24) | 176.9 | spot | `us-east-2a` |

Warm creates were confirmed by warm-pool adoption traces. Cold creates used the same resources with cold startup and a confirmed Firecracker boot. Timings run from the local runtime API request to its response on the EC2 host. The p95 uses nearest rank.

Three Spot placements failed before EC2 allocated an instance. Subsequent Spot attempts passed. The test harness corrected its trace settings, serial output and delete concurrency during the run. All 16 attempt inventories were empty after teardown. [Qualification and cleanup receipts](runtime-capacity.alpha27-ohio.json)

## Earlier runtime alpha.24 admission failures

On December 29, 2026, a disposable `c8i.2xlarge` Spot instance in `us-east-2a` ran Ubuntu 24.04 amd64 and Paperplanes `v0.1.0-alpha.24` at commit `35a87feb5097699672c8fcf1c16f10b0471fbea8`. The pinned `agent` profile used a one-vCPU, 1,024-MiB guest and a warm pool of two. The configured maximum was seven sandboxes.

| Test | Result | Host limit | Committed at refusal |
| --- | --- | ---: | ---: |
| `c8i.2xlarge`, seven sequential creates | Seven live sandboxes verified together | | |
| `c8i.2xlarge`, seven concurrent creates | HTTP 409, `capacity_exceeded`, scope `host`, resource `memory` | 13,652 MiB | 12,096 MiB |
| `c8i.4xlarge`, sixteen sequential creates | Sixteen live sandboxes verified together | | |
| `c8i.4xlarge`, sixteen creates submitted to eight concurrent workers | HTTP 409, `capacity_exceeded`, scope `host`, resource `vCPU` | 16 vCPU | 16 vCPU |
| `c8i.xlarge`, three sequential creates | HTTP 409, `capacity_exceeded`, scope `host`, resource `memory` | 5,727 MiB | 5,184 MiB |

The runtime charges 1,728 MiB for each agent guest, including the guest RAM, monitor and drive cache. At the reported refusals the available commitment was 1,556 MiB on the `c8i.2xlarge` and 543 MiB on the `c8i.xlarge`. Both were below the charge for one more guest. The API reports aggregate host commitment, so these runs do not break down the charge by published guests, in-flight creates, or warm spares. [Runtime memory accounting](https://github.com/Lasdw6/Paperplanes/blob/35a87feb5097699672c8fcf1c16f10b0471fbea8/crates/pp-vmm/src/lib.rs) · [Host admission checks](https://github.com/Lasdw6/Paperplanes/blob/35a87feb5097699672c8fcf1c16f10b0471fbea8/crates/pp-vmm/src/firecracker/capacity.rs)

Both offered sizes rejected bursts within their advertised limits. Investigate how warm-spare replenishment and pending creates interact with host admission. A runtime fix should keep the host memory and vCPU guards active and let the advertised count succeed when available guest slots can be satisfied by consuming or reclaiming warm spares. Reproduce with the capacity runner’s `--burst` option and the same release, AMI, profile, and size-appropriate storage settings.
