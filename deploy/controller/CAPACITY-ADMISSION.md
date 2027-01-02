# Host admission under concurrent creates

## Runtime alpha.31 on Ohio Spot, with disk limits and sleep switched on

Every offered size reached its full sandbox count one after another and in one burst, and refused one sandbox more. All 216 cold starts worked. The slowest cold start p95 was 1331 ms. No sandbox sleeps in this test.

| Size | Sandboxes | Cold median / p95 (ms) | Prepared median / p95 (ms) | Burst (ms) | Wait for the template (s) | Zone |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `c8i.2xlarge` | 7 | 1299.2 / 1309.1 | 117.1 / 122.7 (n=23) | 241.5 | 17.3 | `us-east-2a` |
| `c8i.4xlarge` | 16 | 1300.0 / 1313.3 | 125.6 / 131.7 (n=24) | 391.5 | 0.0 | `us-east-2a` |
| `c8i.8xlarge` | 32 | 1313.6 / 1328.6 | 129.4 / 136.2 (n=24) | 861.1 | 0.0 | `us-east-2a` |
| `m8i.2xlarge` | 8 | 1289.9 / 1297.8 | 111.8 / 116.0 (n=23) | 251.4 | 16.2 | `us-east-2a` |
| `m8i.4xlarge` | 16 | 1306.1 / 1314.0 | 127.3 / 130.6 (n=24) | 400.4 | 0.0 | `us-east-2a` |
| `m8i.8xlarge` | 32 | 1313.9 / 1326.4 | 130.0 / 133.0 (n=24) | 840.7 | 0.0 | `us-east-2a` |
| `r8i.2xlarge` | 8 | 1292.2 / 1299.0 | 121.4 / 125.9 (n=23) | 249.9 | 16.3 | `us-east-2a` |
| `r8i.4xlarge` | 16 | 1293.5 / 1302.3 | 124.3 / 127.9 (n=24) | 358.3 | 0.0 | `us-east-2a` |
| `r8i.8xlarge` | 32 | 1317.5 / 1330.8 | 133.4 / 139.9 (n=24) | 794.9 | 0.0 | `us-east-2a` |

These timings are for a server whose template is ready. They do not cover a server that fills up right after its start. Since this release, a create that needs the room stops a template that is still being prepared, and the server prepares it again later. On the 2xlarge sizes this happened in the test, and the template was ready 16 to 17 seconds later. Until then new sandboxes start cold. The first try on `c8i.2xlarge` did not wait for the template yet and failed, because only 17 of 24 sandboxes came from it.

Change against alpha.28. Allowed are 10 % for a median, 15 % for a p95 and 25 % for a burst. Nothing is over the margin.

| Size | Cold median | Cold p95 | Prepared median | Prepared p95 | Burst |
| --- | ---: | ---: | ---: | ---: | ---: |
| `c8i.2xlarge` | -5.5 % | -5.9 % | -8.1 % | -6.9 % | -8.4 % |
| `c8i.4xlarge` | -3.7 % | -4.7 % | -4.5 % | -1.4 % | -3.4 % |
| `c8i.8xlarge` | -5.9 % | -5.5 % | -9.0 % | -8.9 % | +5.0 % |
| `m8i.2xlarge` | -7.5 % | -7.8 % | -14.4 % | -13.0 % | -14.5 % |
| `m8i.4xlarge` | -5.7 % | -6.0 % | -3.7 % | -3.8 % | +5.6 % |
| `m8i.8xlarge` | -3.9 % | -4.9 % | -8.3 % | -10.4 % | -5.1 % |
| `r8i.2xlarge` | -6.3 % | -6.5 % | +6.8 % | +5.1 % | -5.6 % |
| `r8i.4xlarge` | -6.7 % | -7.1 % | -6.2 % | -6.3 % | -16.2 % |
| `r8i.8xlarge` | -5.8 % | -5.5 % | -5.4 % | -3.7 % | -0.4 % |

The same server with disk limits against without them. Allowed are 5 % for a median, 10 % for a p95 and 10 % for a burst. Bold is over the margin.

| Size | Prepared median (ms) | Prepared median | Prepared p95 | Burst | Cold median |
| --- | ---: | ---: | ---: | ---: | ---: |
| `c8i.2xlarge` | 118.1 / 103.5 | **+14.1 %** | **+13.8 %** | -4.9 % | -0.2 % |
| `c8i.4xlarge` | 126.6 / 125.7 | +0.7 % | +1.1 % | +0.7 % | -0.1 % |
| `c8i.8xlarge` | 139.9 / 131.6 | **+6.3 %** | +3.0 % | +8.2 % | -0.2 % |
| `m8i.2xlarge` | 116.7 / 101.2 | **+15.3 %** | **+16.8 %** | -2.6 % | +0.4 % |
| `m8i.4xlarge` | 131.8 / 131.3 | +0.3 % | +1.1 % | +2.8 % | -0.1 % |
| `m8i.8xlarge` | 135.4 / 141.7 | -4.5 % | -3.3 % | **+10.4 %** | -0.3 % |
| `r8i.2xlarge` | 112.7 / 106.0 | **+6.4 %** | +6.8 % | **+12.8 %** | +0.1 % |
| `r8i.4xlarge` | 124.7 / 118.4 | **+5.3 %** | +8.7 % | +0.9 % | +0.4 % |
| `r8i.8xlarge` | 131.4 / 133.7 | -1.8 % | -0.1 % | -1.2 % | +0.1 % |

On small servers the disk limits make prepared starts slower. `m8i.2xlarge` ran three pairs of rounds in alternating order: 116.7, 117.7 and 120.0 ms with the limits, and 101.2, 103.1 and 104.9 ms without them. The larger sizes ran one pair each, so their small differences can be chance. The cause is not known, and neither is whether earlier releases had the same gap. No margin was changed.

The release coordinator accepted the nine lines over the margin after the run, on January 2, 2027, because the limits keep one busy sandbox from slowing down the others. The receipts record this in `accepted_slowdown`.

`c8i.2xlarge` ran first and alone. It was over a margin and stopped the sweep, so its receipt has no `continue_when_slower`. All 10 attempts left nothing behind. [Receipts](runtime-capacity.alpha31-ohio.json)

## Runtime alpha.28 on Ohio Spot, with disk limits

Every offered size reached its full sandbox count one after another and in one burst, and refused one sandbox more. All 216 cold starts worked. The slowest cold start p95 was 1408 ms.

| Size | Sandboxes | Cold median / p95 (ms) | Prepared median / p95 (ms) | Burst (ms) | Zone |
| --- | ---: | ---: | ---: | ---: | --- |
| `c8i.2xlarge` | 7 | 1375.5 / 1390.7 | 127.4 / 131.7 (n=23) | 263.6 | `us-east-2b` |
| `c8i.4xlarge` | 16 | 1350.4 / 1378.3 | 131.6 / 133.6 (n=24) | 405.2 | `us-east-2b` |
| `c8i.8xlarge` | 32 | 1395.3 / 1405.2 | 142.2 / 149.6 (n=24) | 820.4 | `us-east-2a` |
| `m8i.2xlarge` | 8 | 1394.8 / 1407.7 | 130.7 / 133.4 (n=23) | 293.9 | `us-east-2b` |
| `m8i.4xlarge` | 16 | 1384.4 / 1398.0 | 132.1 / 135.7 (n=24) | 379.2 | `us-east-2b` |
| `m8i.8xlarge` | 32 | 1367.4 / 1394.2 | 141.7 / 148.5 (n=24) | 885.7 | `us-east-2b` |
| `r8i.2xlarge` | 8 | 1379.6 / 1389.6 | 113.7 / 119.7 (n=23) | 264.7 | `us-east-2b` |
| `r8i.4xlarge` | 16 | 1385.6 / 1402.1 | 132.5 / 136.5 (n=24) | 427.6 | `us-east-2b` |
| `r8i.8xlarge` | 32 | 1399.2 / 1408.2 | 141.1 / 145.4 (n=24) | 798.2 | `us-east-2b` |

Change against alpha.27. Allowed are 10 % for a median, 15 % for a p95 and 25 % for a burst. Bold is over the margin.

| Size | Cold median | Cold p95 | Prepared median | Prepared p95 | Burst |
| --- | ---: | ---: | ---: | ---: | ---: |
| `c8i.2xlarge` | +6.0 % | +6.6 % | **+19.7 %** | **+19.8 %** | +10.4 % |
| `c8i.4xlarge` | +3.6 % | +4.8 % | +9.7 % | +5.9 % | +5.5 % |
| `c8i.8xlarge` | +6.7 % | +7.1 % | **+13.3 %** | +13.6 % | +1.8 % |
| `m8i.2xlarge` | +7.1 % | +6.5 % | **+17.7 %** | **+15.2 %** | +8.2 % |
| `m8i.4xlarge` | +5.4 % | +4.9 % | +4.7 % | +4.9 % | -5.3 % |
| `m8i.8xlarge` | +4.0 % | +4.0 % | +8.3 % | +7.2 % | +8.5 % |
| `r8i.2xlarge` | +7.2 % | +6.8 % | **+10.2 %** | +13.9 % | -7.0 % |
| `r8i.4xlarge` | +6.5 % | +7.2 % | **+10.3 %** | +6.5 % | +9.7 % |
| `r8i.8xlarge` | +6.2 % | +6.3 % | +8.5 % | +7.4 % | -5.2 % |

Prepared starts are slower on every size, and over the margin on five of them. `r8i.4xlarge` is also over the margin for disk limits: 138.3 ms with them against 130.9 ms without. On the other sizes they stayed within the margins. The cause of the slower starts is not proven here, because each release ran on its own server. No margin was changed, and the `slower` lines are in the receipts.

The slower starts were accepted after the run, on January 1, 2027, because alpha.28 stops a data loss. The slower prepared start of `r8i.4xlarge` with disk limits was accepted the same day as its own decision, because the limits protect other sandboxes on the same server. The receipts file records both decisions in `accepted_slowdown`, and the renderer needs them. `c8i.2xlarge` ran first, before the sweep had `--continue-when-slower`, and stopped that sweep. The other eight sizes ran in a second sweep with the option. So the first receipt has no `continue_when_slower` and no `slow_cold_starts`. Its cold start p95 was 1390.7 ms, below the 3 second stop.

Two Spot placements failed before EC2 allocated a server, and the next zone worked. All 11 attempts left nothing behind. [Receipts](runtime-capacity.alpha28-ohio.json)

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
