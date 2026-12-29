# Host admission under concurrent creates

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
