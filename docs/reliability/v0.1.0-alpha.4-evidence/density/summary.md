| Trial | N | vCPU / host CPU | Create p50/p95 ms | Exec p50/p95 ms | RSS median MiB/VM | Held | Healthy | Result |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| Baseline | 1 | — | 113.22 / 117.05 | 5.57 / 6.38 | — | — | yes | single VM |
| density-2-attempt-1 | 2 | 0.13 | 124.68 / 165.72 | 5.04 / 6.02 | 187.8 | yes | yes | pass |
| density-4-attempt-1 | 4 | 0.25 | 180.22 / 180.94 | 4.59 / 5.45 | 188.0 | yes | yes | degraded (create p50/p95 regression, fixture p50/p95 regression) |
| density-4-attempt-2 | 4 | 0.25 | 176.55 / 177.14 | 4.81 / 6.36 | 188.0 | yes | yes | degraded (create p50/p95 regression, fixture p50/p95 regression) |
| density-3-attempt-1 | 3 | 0.19 | 163.69 / 164.32 | 4.75 / 6.03 | 187.8 | yes | yes | degraded (create p50/p95 regression) |
| density-3-attempt-2 | 3 | 0.19 | 170.03 / 170.41 | 4.79 / 5.39 | 188.0 | yes | yes | degraded (create p50/p95 regression, fixture p50/p95 regression) |
| density-2-attempt-2 | 2 | 0.13 | 118.76 / 158.91 | 4.93 / 6.81 | 188.0 | yes | yes | pass |

Highest passing count: 2. First failing count: 3
Binding-resource evidence: undetermined
- 1:1 target (16 VMs): above first degradation, highest measured passing N within cap 2
- 2:1 target (32 VMs): above first degradation, highest measured passing N within cap 2
- 4:1 target (64 VMs): above first degradation, highest measured passing N within cap 2
- 8:1 target (128 VMs): above first degradation, highest measured passing N within cap 2
