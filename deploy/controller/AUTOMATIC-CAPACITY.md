# Automatic capacity approval

This slice prepares, signs and records authority for one optional private EC2 slot. The approval service is disabled by default. The customer manager owns a single SQLite journal on its encrypted durable disk and verifies the exact bytes against its existing local owner passkey pins.

## Wire contract

The manager emits sorted, compact ASCII JSON. The closed structural schema lives under `contracts/`; the shared fixture contains the exact UTF-8 bytes up to the file's final line feed. Both implementations check cross-field bounds. The passkey challenge is SHA-256 over the literal plan format identifier, one LF, and those exact plan bytes. A standalone approval grants only demand-triggered launch and verified disposable-extra retirement. It cannot authorize a Terraform operation or manual removal.

A profile is explicitly disposable. Its disk is deleted when the lease ends. The one eligible slot is private Ohio On-Demand c8i.2xlarge. The maximum 30-minute lifetime includes boot, the full possible lease and drain. The journal reserves the lifetime plus 60 seconds of dispatch allowance up front across UTC periods. Fixed compute and storage rates are in USD micros per hour. Per-attempt variable allowance is charged in the start month. The hourly ceiling includes the maximum launch allowances from both months that could overlap a single hour. Unknown work keeps its reservation, and exposure beyond the funded window stays visible. Price expiry, approval expiry, rollback of the observed wall clock, or a missing journal all block new reservations.

Approval is initially off and requires a freshly prepared revision and owner passkey. The owner or the local root operator can turn it off. Re-enabling takes another signed review. The manager accepts an old delivery only as an idempotent replay of its original exact result or a newer scoped request. Records from an old manager epoch never grant authority to a replacement.

The optional root service accepts the `automatic.capacity.v1` controller operation over a Unix socket, under an explicit controller grant. It uses `/etc/pilot/automatic-capacity.json` and a journal in the fleet gate's root-only state directory. Provision the journal once using the service program's `--initialize` command. A running manager must never initialize a replacement for a missing journal. The Console has no access to journal files or AWS credentials.

The launch role, live preflight and runtime admission adapters are qualified separately. Without them this slice records approval state and cannot change AWS resources.
