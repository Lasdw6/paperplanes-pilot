# Reliability soak 2bb28af9-aa59-4054-8ef9-92a442dab20b

Gate **flagged** · target 2 sandboxes · 360.0 minutes

| Window | Create | Capacity | Create p50 / p95 / p99 (ms) | Exec | Exec p50 / p95 / p99 (ms) | File transfer | Delete | Deaths / sandbox-hours |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| all | 99.940% | 1.305% | 114 / 119 / 123 | 99.990% | 146 / 3258 / 3431 | 100.000% | 99.980% | 0 / 10.991 |
| steady | 100.000% | 0.000% | 114 / 119 / 123 | 100.000% | 147 / 3258 / 3416 | 100.000% | 100.000% | 0 / 10.670 |

## Host interruptions (1)

- crash-host at 2026-12-08T17:56:25.524Z · host returned 2026-12-08T17:56:41.059Z · 8 affected observations

| Fault | Result | Recovery | Recovery (ms) | Probe creates (during / total) | Probe capacity rejections | Failed checks |
| --- | --- | --- | --- | --- | --- | --- |
| kill-server | pass | recovered | 9141 | 10 / 10 | 0 |  |
| restart-server | pass | recovered | 10138 | 11 / 11 | 0 |  |
| restart-pilot | pass | recovered | 2826 | 75 / 79 | 0 |  |
| pilot-loss | pass | recovered | 0 | 75 / 81 | 0 |  |
| near-full-sandboxes | fail | recovered | 2834 | 75 / 79 | 69 | create behavior during confirmed storage fault |
| host-memory-pressure | pass | recovered | 2732 | 75 / 89 | 64 |  |
| guest-oom | pass | recovered | 9124 | 10 / 10 | 0 |  |
| clock-skew | pass | recovered | 2769 | 75 / 79 | 0 |  |
| crash-host | pass | recovered | 27551 | 12 / 12 | 0 |  |

Final resource findings none
