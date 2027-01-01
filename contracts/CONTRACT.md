# Data center servers, slice 1: connect read-only, then assess

Owner's request (28 Dec 2026): connect a data center server first, assess it, and test the assessment using ordinary AWS servers as stand-ins for data center machines. Later slices install the runtime and migrate from other sandbox systems. **Slice 1 never installs the runtime, never changes disks, and never touches other software on the server.**

Everything is behind `PPR_DATACENTER_SERVERS` in the Console (off by default: no route, no UI, no migration side effect). No AWS dependency anywhere in this path: no instance identity, no metadata service, no role.

## Customer flow
1. Console > Servers > Add servers > **Data center**. Name the site. Choose how many servers may use the code (1 to 50, default 1). A one-time command is shown, valid 1 hour.
2. The customer runs it over SSH on each Ubuntu 24.04 x86-64 server (also works from Ansible with `--yes`):
   - downloads the pinned Pilot archive, checks its SHA-256 (the digest is part of the command, not fetched beside the archive), installs only the Pilot binary, its user, folders and units;
   - runs the assessment locally and **prints the readable report and exactly what will be sent**; asks to continue (`--yes` skips the question, a non-terminal without `--yes` stops before sending);
   - swaps the code for a certificate (key made on the server, never leaves it), connects out, sends the report.
3. The Console shows the server as **Connected, read-only** with its result. "Check again" reruns it. "Disconnect" revokes it and shows the one removal command (`sudo pilot disconnect --remove`), which removes only what we installed.
`sudo pilot assess` (and `--json`) also works alone with no account and no network.

## Read-only means
- No runtime config or token is needed. Allowed operations are exactly `pilot.info` and `pilot.host.assess`. An assess-only Pilot refuses every other operation in code, whatever the Console sends and whatever the config says.
- The collector is a separate one-shot root unit with no network access, a read-only filesystem except one output file, no new privileges, bounded time (60 s), memory and output. The network-facing Pilot runs as the unprivileged `pilot` user and can only start that one unit and read its output.
- It never reads: environment variables, process arguments, container logs, file contents of workloads, secret or key files, volumes. It never calls a changing Docker/containerd/Kubernetes request. It sends counts, sizes, limits, software labels and versions, and image display names under revisions 11 and 12. `--hide-image-names` replaces all image display names with aliases for this connection.
- Assessment must not slow the server: no disk or network benchmarks in slice 1. State clearly that disk speed is not measured.

## Pairing API (Console, public host)
`POST /api/connect/v1/claim`, JSON, max 16 KiB, rate limited by address and by code.
Request: `{"schema":"paperplanes.connect-claim.v1","code":"<code>","csr_pem":"...","hostname":"<server label>","pilot_version":"...","machine_key":"<sha256 of machine-id + account-independent salt, hex>"}`
Response 201: `{"schema":"paperplanes.connect-claim-result.v1","pilot_id":"...","account_id":"...","site":"...","mode":"assess","certificate_pem":"...","client_ca_pem":"...","gateway_url":"wss://...","confirm_phrase":"<4 words>"}`
- Code: at least 128 random bits, shown once, stored hashed, 1 hour, use limit, revocable. Claims are atomic against the limit. A retry with the same code and the same CSR public key returns the same enrollment and does not use another slot. Wrong, expired, used up and revoked codes return the same 403 body; the Console tells the signed-in owner which it was.
- The certificate subject comes from the enrollment, never from the CSR. The CSR signature is verified. Ed25519 or P-256 as the existing gateway supports.
- `confirm_phrase` is derived from the server's public key fingerprint. Pilot computes it itself and compares. Both sides show it. The owner can mark the server confirmed; slice 1 needs it only as a visible state, later slices require it before install.
- Creating or revoking codes and disconnecting servers needs an owner or admin session and is in the audit log. Creating a code needs no passkey, because the result is read-only.

## Operation `pilot.host.assess`
Existing v0 envelope. Params `{}`. Result is the report below, max 256 KiB. One at a time, at most once a minute. The capability is announced in `hello`; the Console never sends it to a Pilot that did not announce it. Older Pilots and Consoles keep working both ways.

## Report `paperplanes.host-assessment.v1` (strict; unknown fields rejected by the Console, unknown check IDs shown plainly)
```
schema, collector_version, collected_at_ms, duration_ms, complete (bool), errors[] {area, code}
system   { hostname, os_id, os_version, kernel, arch, systemd (bool), cgroup_v2 (bool), virtualized (none|vm|container|unknown), vendor, product }
cpu      { model, vendor, sockets, physical_cores, logical_cpus, smt, numa_nodes, virtualization (vmx|svm|none), kvm_device (bool), kvm_create_vm (ok|denied|missing|failed) }
memory   { total_mib, available_mib, swap_mib, hugepages_reserved_mib }
disks[]  { id, model, size_gib, rotational, transport, role[] (system|data|raid_member|lvm|encrypted|unused|unknown), partitions[] {id, size_gib, filesystem, mounted_at_kind (root|boot|data|none), used_gib, layers[] (raid|lvm|crypt)} , fit (whole_disk|no), reason }
network  { interfaces[] {name, speed_mbps, state, address_kinds[] (public_v4|private_v4|v6)}, default_route (bool), ip_forward (bool), firewall (nftables|iptables|ufw|firewalld|none|mixed), transit_range_conflict (bool), dns_ok (bool), outbound[] {target, ok, code}, clock_synced (bool) }
existing[] { kind (e2b|daytona|tensorlake|firecracker|cloud_hypervisor|qemu|gvisor|kata|docker|podman|containerd|kubernetes|nomad|paperplanes), version, confidence (certain|likely), evidence[] (fixed code list), running, stopped, vcpus, memory_mib, disk_gib }
images[]   { name, runtime, size_mib, containers }   (max 500, truncated flag)
workloads[] { kind, vcpu, memory_mib, count }        (grouped sizes of what runs now, max 200)
checks[]   { id, area, result (pass|warn|block), detail_code, values{} }
verdict    { result (ready|needs_changes|not_supported), blocking[], warnings[] }
capacity   { assumes, agent, browser, desktop, ci, limited_by (cpu|memory|disk) } or null with a reason
```
- Exact IP addresses, MACs and serial numbers are not sent. `id` for disks is a stable local label.
- Network tests run in the unprivileged process, not the collector: the Console gateway, the release host. Nothing else is contacted.
- Never guess. Anything not readable is `unknown` with an error code, and `complete` is false. A missing fact can never produce `ready`.
- Checks must use the same rules the runtime enforces today (docs/install.md and the code): KVM create, cgroup v2, Ubuntu 24.04 x86-64, one whole direct drive for XFS with no RAID, LVM or encryption underneath, 198.18.0.0/15 free, systemd. Capacity uses the same reserve and per-type sizes as the Console planner; share the numbers through a fixture both repos test.
- Wording lives in the Console. Pilot's terminal output uses the same check IDs and short plain text with the exact fix. Never say "simply"; no em dashes.

## Fixtures
`contract/fixtures/*.json`: ready, raid, lvm-luks, no-kvm, e2b, daytona, docker-custom, incomplete, oversized, unknown-field. The Pilot builder writes the schema and the first fixtures from real collector output where it can; both repos vendor the same bytes and test them. Disagreements about the contract: change this file through the parent, not by diverging.

---

# Decisions, revision 2 (these win over the text above)

## 1. Unknown, skipped and truncated
- Every fact the collector may fail to read is nullable. `null` means "could not read" and needs an `errors[]` entry `{area, code}`. Enums that already have `unknown` use it instead of null. Any unreadable applicable fact sets `complete=false`. A fact that does not apply is an empty list or its `none` value, with no error.
- `checks[].result` is `pass|warn|block|unknown|skipped`. `verdict.result` is `ready|needs_changes|not_supported|incomplete`.
- Order: any block that cannot be fixed on this machine gives `not_supported`; any other block gives `needs_changes`; otherwise any required check that is `unknown` or `skipped` gives `incomplete`; otherwise `ready`. Each check in the shared rules table says whether it is required and whether it is fixable.
- `pilot assess` alone never touches the network, so network checks are `skipped`, the best verdict is `incomplete`, and the terminal says "No problems found. The network was not checked." `pilot connect` and `pilot.host.assess` run them. Add `mode`: `standalone|connected`.
- Add top-level `images_truncated`, `workloads_truncated` (bool) and `capacity_reason` (code, null when capacity is present).

## 2. Pairing details
- Key fingerprint: lowercase hex SHA-256 of the DER SubjectPublicKeyInfo.
- Confirm phrase: **six** words, not four (four is too few to resist a searched match). Take SHA-256 of the ASCII bytes `paperplanes.connect-confirm.v1`, one zero byte, then the 32 raw fingerprint bytes. Read the first 66 bits, most significant first, as six 11-bit indexes into the BIP-39 English list. Both repos vendor the same list and pin its SHA-256. Join with single spaces. Ship test vectors.
- `machine_key`: lowercase hex SHA-256 of the ASCII bytes `paperplanes.machine-key.v1`, one zero byte, then the 32 lowercase hex characters of /etc/machine-id without a newline. Null if missing or malformed. The Console immediately turns it into an HMAC with a per-account secret and never stores or logs the raw value, so machines cannot be matched across accounts. A repeat inside one account is only a warning (cloned images share IDs), never a refusal.
- Origin: `--console`, default `https://console.paperplanes.sh`. HTTPS only, no redirects. `--console-ca` for private consoles. The generated command always passes the origin. The certificate and gateway in the answer are checked against the key and the enrollment before use.
- Retry: the same code with the same public key returns the same enrollment for 24 hours after the first successful claim, even if the code has expired or is used up. It stops if the enrollment is disconnected. A different key after expiry is refused.
- Revoking a code blocks new claims at once. It also cancels claimed enrollments that have never connected. Servers already connected stay connected; the owner disconnects those separately, and the revoke dialog says so.
- An enrollment that never connects within 24 hours is cancelled.

## 3. What the collector may read
- Local sources only: /proc, /sys, block and filesystem metadata, package and unit names, and local runtime sockets. No Kubernetes API, no kubeconfig, no credentials. Kubernetes is reported as present, with version where a local binary or unit gives it, and its workloads as unknown.
- Use **list** and **version** requests only. Never inspect, logs, exec, events or archive. List answers can contain a command, labels and mounts: decode into a type that has only the allowed fields, drop the raw bytes at once, never log or store them, and test with planted secrets in every other field. Customer docs say "it discards these without storing or sending them", not that it never sees them.
- CPU and memory limits come from the container's cgroup files matched by container ID, not from inspect. No match gives null.
- Containers under containerd or CRI: metadata list only; if that needs more, report unknown.
- A private network namespace would hide the real interfaces, so do not use one. Instead allow only AF_UNIX and AF_NETLINK, deny all IP traffic for the unit, drop every capability not needed for a named read, and test that an IP connection from the collector fails.

## 4. Capacity
- The runtime's own admission rules and built-in agent, browser, desktop and CI profiles on Paperplanes main are the authority. The report's numbers are what the Console shows for these servers; the Console does not recalculate them. A shared fixture holds the inputs and results for at least five machine shapes, made from the runtime's code.
- Each number is for that type alone, on a server used only for Paperplanes, after a fresh install on the best suitable drive, with no oversubscription, no sleeping sandboxes and no backups. `assumes` is the fixed code `dedicated_fresh_install_v1`. `limited_by` is per type: `cpu|memory|disk`; ties report in that order.
- If a number differs from the current AWS planner for the same shape, list the difference in the PR. Do not change the AWS planner.
- `capacity` is null when CPU, memory or a suitable disk is unknown or missing. If a disk is the only thing in the way, use `capacity_reason=no_suitable_disk`.
- Disk fit means "a fresh install on XFS with reflink". Existing ext4 or XFS volumes with data are reported as data, never as free space.

# Decisions, revision 3

## 5. The command
No separate install script. The archive is the normal Pilot release archive, binary at `pilot-linux-x86_64/pilot`, and `pilot connect` installs itself after consent. The Console shows, on one line, values filled in and shell-quoted:
```
d=$(mktemp -d) && curl -fsSL --proto '=https' '<archive URL>' -o "$d/pilot.tar.gz" && echo '<sha256>  '"$d/pilot.tar.gz" | sha256sum -c --quiet - && tar -xzf "$d/pilot.tar.gz" -C "$d" && sudo "$d/pilot-linux-x86_64/pilot" connect --console '<origin>' --code '<code>'
```
A failed step stops the rest. For many servers add `--yes`. `--code-stdin` exists for people who don't want the code in shell history. The question reads from /dev/tty. Pilot removes the code from its own process title where it can, never logs it, and leaves nothing installed if the customer says no or the claim is refused. The archive URL and digest come from Console settings (`PPR_DATACENTER_PILOT_ARCHIVE_URL`, `PPR_DATACENTER_PILOT_ARCHIVE_SHA256`, `PPR_DATACENTER_PILOT_VERSION`); with any missing the feature stays off.

## 6. How the first report travels
1. `pilot connect` runs the check, shows it, gets consent, claims the code, saves the approved report, starts the service.
2. The service connects and announces `pilot.host.assess` in `hello`. The Console asks for it straight away, as it does for "Check again".
3. If an approved report is saved, not yet delivered and under 24 hours old, Pilot returns **exactly those bytes**, so what was shown is what is sent. It is marked delivered only once the Console has acknowledged a later message or asked again; a lost connection resends the same report. This does not count against the once-a-minute limit.
4. After that each request runs a fresh check. The consent text says so: "Paperplanes can repeat this same check until you disconnect."
The claim request carries no report. The Console may refuse or drop a report without affecting the connection.

Before the claim, `outbound[]` covers the Console origin and the release host (`target` is `console` or `releases`). Later checks add `gateway`. No other target.

## 7. Where the shapes live
`contract/host-assessment-v1.schema.json` written by the Pilot worker is the single source for exact field types. Until it lands: any scalar fact is `<type>|null`, enums as listed plus `unknown` where revision 2 says so, lists are always present. The confirm phrase, fingerprint and machine key are defined in revision 2, section 2.

# Decisions, revision 4

## 8. Hardware room and default caps are separate
Our standing rule is that limits follow the hardware, so a large server must not look small because of a shipped default. Each of `capacity.agent|browser|desktop|ci` is:
```
{ "fits": <int>, "limited_by": "cpu|memory|disk", "default_cap": <int|null>, "default_cap_by": "profile|server"|null }
```
- `fits` is what the hardware holds under the runtime's CPU, memory and disk admission rules, ignoring `admission.max_per_node` and the default `--max-sandboxes`.
- `default_cap` is the lower of those two shipped defaults, only when it is below `fits`; otherwise both fields are null.
- If the runtime has a real technical maximum that no setting can raise (for example network slots), it limits `fits`, with `limited_by: "server"`. Name it in the rules table with the code that enforces it.
- The Console leads with `fits`, and when there is a cap adds: "Default settings allow N. This can be raised."

The v0 capability string is `pilot.host.assess`. The Pilot worker owns the shared rules table.

# Decisions, revision 5

## 9. What "removes only what we installed" means
After `pilot disconnect --remove`, the files, folders, units, user and group created by Pilot are gone. The user, group and package lists match the baseline. Existing files and customer-created service overrides are preserved. Allowed differences, and nothing else: the system journal and accounting data, and the backup copies the OS keeps of its user and group files (`/etc/passwd-`, `/etc/group-`, `/etc/shadow-`, `/etc/gshadow-`). The before/after test compares the whole filesystem except /proc, /sys, /dev, /run and a short named list of those paths, and prints any other difference as a failure. The customer page says that log entries stay in the server's own journal.

## 10. Report delivery
A heartbeat acknowledgement counts as delivery only when Pilot sent that heartbeat after the successful response in the same session. A later assess request also counts.

# Decisions, revision 6

## 11. Do not wake sleeping software
Query Docker or Podman only when its service is already running; otherwise report it as present with unknown inventory (`service_not_running`). If the service stops in the moment between the check and the request, systemd could start it again. Accepted, and stated in the customer page.

Unknown inventory never blocks readiness on its own: hardware fit and inventory are separate. It sets `complete=false` and adds a warning naming what could not be read. If other software is found or could be present, `ready` also carries the warning that the server is in use, so nobody installs over it by mistake.

## 12. Capacity before the disk is prepared
The number is an estimate for a fresh install from the size of the drive, minus the filesystem overhead and reserves the runtime applies, with whole sandboxes placed per NUMA node as the runtime does. `assumes` stays `dedicated_fresh_install_v1`. The Console calls it an estimate.

# Decisions, revision 7

## 13. The command cleans up after itself (replaces the command in section 5)
```
( d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && curl -fsSL --proto '=https' '<archive URL>' -o "$d/pilot.tar.gz" && echo '<sha256>  '"$d/pilot.tar.gz" | sha256sum -c --quiet - && tar -xzf "$d/pilot.tar.gz" -C "$d" && sudo "$d/pilot-linux-x86_64/pilot" connect --console '<origin>' --code '<code>' )
```
It runs in a subshell, so the trap does not touch the customer's shell, and the folder is removed on success, decline, failure and Ctrl+C. `pilot connect` must therefore copy the binary into place and never point a unit at the temporary path. The whole-filesystem comparison has no exception for this folder. Test it in bash and sh, for success, decline, a bad checksum and Ctrl+C.

# Decisions, revision 8

## 14. Final command (replaces section 13's)
dash does not run an EXIT trap when Ctrl+C ends the shell, so signals get their own traps:
```
( d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && trap 'exit 130' INT && trap 'exit 143' TERM && trap 'exit 129' HUP && curl -fsSL --proto '=https' '<archive URL>' -o "$d/pilot.tar.gz" && echo '<sha256>  '"$d/pilot.tar.gz" | sha256sum -c --quiet - && tar -xzf "$d/pilot.tar.gz" -C "$d" && sudo "$d/pilot-linux-x86_64/pilot" connect --console '<origin>' --code '<code>' )
```
Both workers test this exact text in bash and dash: success, decline, bad checksum, Ctrl+C during the download, and Ctrl+C at the consent question. Ctrl+C at any point before the claim leaves nothing installed.

# Decisions, revision 9

## 15. Pairing, renewal and the command

- The Console issues codes that start with an alphanumeric character. Pilot also accepts earlier codes that start with a hyphen, in both `--code CODE` and `--code=CODE` form.
- The final command in section 14 uses `--code='<code>'`. The Console quotes the value for the customer's shell. The code is short-lived and limited in uses. Other local users may be able to see it in process listings, and sudo may log it. Use `--code-stdin` to avoid passing the code in a command argument.
- An ambiguous or failed claim keeps the key for a same-code retry. The operator can enter a different code and approve a new report while no enrollment was saved and no install started. After a gateway mismatch, the operator can retry the same code with an explicit exact `--gateway` before an enrollment is saved or installation starts. This keeps the original key and report. After an enrollment is saved, the original pairing inputs are required to resume.
- A claim 403 discards the pending key only for an `application/json` response whose body is exactly an object with `error: "Connection code was not accepted."`. Proxy pages and ambiguous errors keep the key.
- The default gateway must use WSS on the exact configured Console hostname. Pilot rejects local, private, loopback, link-local and metadata addresses on this path, including addresses returned by DNS. An operator can explicitly approve a separate exact gateway with `--gateway wss://host/path`, including a private test hostname. Console-issued claims still return the gateway URL in their enrollment response.
- Assessment certificate renewal reuses the enrolled public key. The Console verifies the new CSR has the same fingerprint. The confirmed words stay tied to the live key. Connect again to change the key.
- The Console applies the data center database migration regardless of the feature flag. The flag still gates routes and UI.

## 16. Evidence, capacity and verdict

- Interface names on the wire are local ordinal labels in the form `interface-<ifindex>`. Raw names never appear in interface or route output. Other labels also reject the common MAC-derived Linux interface names.
- Fit requires the CPU, memory and I/O controllers in cgroup v2. Multiple NUMA nodes also require cpuset. A failed or unreadable required check can never yield `ready`.
- Missing Intel VT-x or AMD-V is fixable in the verdict. Enable it in BIOS or UEFI on bare metal. If it is enabled already, the CPU may lack support. In a VM, enable nested virtualization or use bare metal.
- Check that the drive itself is direct hardware. For every NVMe drive, Pilot looks up the drive's subsystem and all controllers in it, whether Linux shows the drive below the subsystem or below its controller. Exactly one controller, connected by PCIe, is accepted. With more than one, the same drive could be in use through another one, even if only one way to it is listed. A subsystem or controller that cannot be read is refused. Check holders, signatures and mounts on the candidate. Only a whole drive without partitions is a candidate. The check and the setup use the same code, probes and limits for a drive (`crates/pilot/src/assessment/drive.rs`), with one difference: the check runs in a service that may not look into other processes, so only the setup looks for mounts in every mount namespace. The hardware ID, size and sector sizes come from the opened drive itself and count only while the kernel's sequence number for that disk stays the same. The rules are: NVMe, or a SATA or SAS SSD, with a serial number or WWN that no other drive reports, and not a USB drive, network storage or a volume of a RAID controller. Active swap disqualifies its disk and appears as `active_swap`. Other reasons are `second_controller`, `not_pcie`, `unreadable`, and `named_in_settings` for a drive that `/etc/fstab` or `/etc/crypttab` names, or could mean with a name that leads nowhere now. Reading a few places on a drive is a spot check. It does not show that the rest is empty. Setup erases everything on the approved drive, so the drive has to stay unused until setup is done. Setup repeats the connection check while the formatter has the drive open and before every mount until setup is done. Afterwards a second controller no longer stops the mount. `pilot status` and the log report it.
- Report `memory.usable_mib` after deducting reserved huge pages. Capacity also deducts each NUMA node's own huge-page pool. Disk estimates reserve for both fully written sandbox files and the runtime's admission charge in the worst case.
- Report `started_at_ms` and `inventory_partial`. Size and namespace limits preserve complete rows already read and set `inventory_partial=true`. This marks `complete=false` and gives a warning. It does not prevent readiness when the required facts and capacity are known.
- The Console recomputes verdict and blocking and warning lists from the report and shared rules. A block on an unfixable rule yields `not_supported`. Other blocks yield `needs_changes`. Without blocks, a missing capacity, a required unknown or skipped check, or standalone mode yields `incomplete`. Otherwise the report is `ready` with an empty blocking list. For the first approved report, the unenrolled gateway check can be skipped. The approved reply can be replayed as specified above. Every fresh check starts collection after its request and cannot reuse cached output. The collector rate limit uses a saved start time only if it is at or before the current time, so a clock rollback does not block a new check with a report dated in the future.
- The collector mounts /run read-only while retaining access to the dedicated output file and read requests over runtime sockets. It restricts syscalls and clock changes, denies privilege changes through SUID or SGID modes, disables core dumps, and hides common local credential files.

## 17. Removal

Install and removal use a root-only lock file. Removal targets the assessment units by name, including a unit whose file was deleted. The installer records the binary digest before copying it. Removal preserves a replacement binary, and preserves any normal Pilot and the service account it is using. Removal leaves customer `pilot-assess.service.d` overrides in place and names their folders. The command names anything it preserves. Unexpected files in assessment configuration and state are removed without dereferencing symlinks. The earlier before-and-after bookkeeping exceptions still apply.

# Revision 10

- The gateway HTTPS probe uses the gateway link's trust roots, including the OS trust store when no explicit CA was configured. It verifies the server certificate and name. It sends no enrollment credentials. Console and release probes retain their own existing trust settings.
- A network interface without a reported speed uses `speed_mbps: null` without a read error. This includes inactive links and drivers that do not implement speed reporting. A real speed read or parse failure still adds an error. Missing speed alone does not make a report incomplete.
- In the CPU and memory limits reported for a container and its runtime, a null limit may also mean the container's cgroup has no local limit (`max`). No read error is added for a successfully read unlimited value. Read CPU and memory independently. A missing or invalid applicable limit still marks the report incomplete. A runtime aggregate is null for any dimension that has an unbounded container limit or could not be fully read.
- These exceptions extend the null rule in revision 2. Field types, check rules and the wire schema ID are unchanged. The ready fixture now has a null link speed and no errors.

# Revision 11

- Pilot uses a stable per-server alias for an image name it cannot safely report and for every image in hide-names mode. Both use the same alias, `image-` followed by 24 lowercase hexadecimal digits. Aliased rows retain their other inventory facts and do not affect completeness. The clear-name catalogue excludes references in the alias format. If the alias key is unavailable, Pilot reports that read failure and omits the rows that need an alias.
- Clear image names come from an exact public repository catalogue in Pilot. The catalogue covers selected paths in Docker Hub (including implicit Docker Hub references), GHCR, Quay, Public ECR, registry.k8s.io, GCR, Microsoft Container Registry, and the E2B vendor registry. The exact catalogue is in `crates/pilot/src/assessment/names.rs`. A reference with credentials, a scheme, a port, or an unlisted repository gets an alias. For a listed repository, Pilot strips valid SHA-256 or SHA-512 digests. It includes a version with an optional lowercase `v`, a one- or two-digit major, and up to two further dot-separated components of one to three digits each. It also includes `latest`, `stable`, `lts`, or these exact variant tags: `alpine`, `bookworm`, `bullseye`, `debian`, `dev`, `jammy`, `noble`, `slim`, and `trixie`. One variant may follow a version after a hyphen. Unapproved tags are omitted and the listed repository stays visible. Product detection uses the local reference, and only a plain version from the tag can appear in the product row.
- The claim and report use a `host-` alias derived from the machine label or the fixed word `server` if that label is unavailable. CPU model and vendor, system vendor and product, disk model, full kernel release, and the operating system ID and version retain their source text after trimming. Pilot limits these labels to 128 printable ASCII bytes. It withholds the whole value when it resembles an address or matches a local hostname, MAC address, serial number, UUID, or asset tag. Pilot reads the identifiers locally for comparison. The identifiers themselves never leave the server. A withheld label is null without a read error and appears as "Not reported". Filesystem and transport names use fixed lists. Software versions, disk aliases, and interface indices follow their existing rules.
- A recheck drops vanished containers from the sampled counts. New active IDs during the recheck mark the inventory partial and produce an error for the affected runtime.
- Inventory sources report the facts they provide. An image reference without a size, a product recognized by its image or process, or a cgroup limit of `max` can leave fields null without making the report incomplete. These are separate from known-in-use evidence, which still produces its own warning.
- Failed, timed-out, truncated or unparsable reads mark the report incomplete. The collector records the affected source in `errors[]`. It still reports denied runtime access and a stopped service whose inventory it did not read. CPU and memory limit errors are separate. A missing active container cgroup has its own error.
- `host-assessment-v1.rules.json` defines the closed `errors` catalogue as area to code to one customer-facing sentence. The collector emits only the listed combinations. The wire schema accepts any area and code that match the bounded lowercase identifier pattern, so a new code does not invalidate a report. The Console uses the exact pair to find a sentence. For an unknown pair it displays the fixed `unknown_error_message` from the rules and does not display the identifier text.

# Revision 12

- Before preparing the report for approval, Pilot generates a random 32-byte label key for the connection. The host, image, disk, and partition aliases use that key with separate host, image, and disk domains. The `host-` value in the claim is the one shown in the first report. Retries, later reports, service restarts, reboots, and certificate renewal keep the same aliases. A new connection after removal gets a new key and new aliases. The claim's `machine_key` still follows revision 2. Interface labels are local ordinal indices, with no machine identifier in their derivation.
- The label key is stored in the root-only pending receipt and in the assessment settings with the same file protection as the client key. It is never sent, displayed, or logged. Offline `pilot assess` uses the local machine label when available. With no alias key, the offline host label is `server` and image rows needing an alias are omitted with the existing error. Connected collection always requires a valid stored key.
- Only the kernel field recognizes a numeric `N.N.N-ABI` prefix before checking for addresses. Any flavour that follows is checked for addresses and local identifiers, and the whole kernel value is still checked against local identifiers. Adjacent whitespace and punctuation alone do not count as IPv6 compression. Ordinary IPv4, IPv6, and MAC address shapes in the other fields are still withheld.
- A board or chassis asset tag equal to the local system vendor or product is ignored for label matching. Serial numbers, UUIDs, and the hostname still take part in matching. Public operating system IDs can match the hostname, such as the common hostname `ubuntu` on Ubuntu.
- Package versions may retain a date-style major such as `20240807.0`. Pilot strips recognized Debian `+ds` and `+dfsg` repack suffixes from package versions. The clear image tag rule from revision 11 still applies. Wire field types and fixtures are unchanged.
