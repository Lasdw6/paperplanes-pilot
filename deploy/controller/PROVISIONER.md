# AWS provisioner controller v2

The deployment stack installs Pilot v0.1.0-alpha.19, Terraform 1.14.3, the pinned
runtime module and the fleet approval gate. It creates a customer-owned
SSE-S3 bucket with versioning, public access blocking, a TLS-only policy and
native S3 state locking. The controller has no inbound access.

## Launch

In guided AWS setup, enroll an approval passkey. The browser exports its
public key directly from the authenticator. Paste the downloaded pin into
`ApprovalPasskey` in CloudFormation. Keep the passkey itself with the account
owner.

Supply two distinct availability zones in the selected region. In the default
managed endpoint mode, guided setup supplies a hostname under
`run.paperplanes.sh` and the stack creates its public Route 53 hosted zone in
your AWS account. After your Pilot enrolls, the console verifies and delegates
the four nameservers. ACM and runtime records stay in the customer zone.
Choose `byo` in CloudFormation to enter your own hostname and public zone ID.
For private endpoints, use the runtime's existing private setup.
The stack creates the certificate, state bucket, IAM roles, SSH key and runner.
The AWS identity launching the stack needs permission to create its resources
and acknowledge named IAM roles. The initial template supports one runtime
in a new VPC with NAT and public HTTPS through an ALB.

The On-Demand `t3.small` controller defaults to Unlimited CPU credits so it
can burst during installation and Terraform planning. AWS can charge for
surplus credits. Set `ControllerCpuCredits` to `standard` in CloudFormation
to cap usage at earned credits.

Guided setup uses this controller size even when the backup cleanup offer is off.
The cleanup service caps memory at 384 MiB with swap disabled and puts working
files on the controller's disk. If the runtime is killed during a preview,
the controller can report an interruption and keep the bucket safe.

Provide the base64-encoded hosted enrollment document in `HostedTrust` and
its independently verified SHA-256 in `HostedTrustSha256`. Use your account's
pinned data-signing and authorizer keys, the installation ID shown in guided
setup, the exact data origin and the primary availability zone. Verify the
account, host, origin and release profile before submitting the document.
These are public pins. Leave TLS private keys, AWS credentials and passkey
private keys out of CloudFormation entirely.

The instance role authenticates the controller enrollment and can assume
three customer-account roles. The plan role can read the scoped inventory and
state and take the Terraform lock. The apply role can provision or remove the
specific runtime installation. Compute writes use installation tags, IAM
writes use exact names and the runtime role's permissions boundary, and Route
53 record changes use the fixed hosted zone, record names and types. The host
role can use SSM to reach tagged runtime instances and read quota and backend
metadata. An instance firewall rule restricts IMDS credentials to root.
Pilot runs unprivileged and sends filesystem requests to the root-owned gate.
AWS IAM permissions stay on the customer controller.

## Readiness and approval

Send a v0 Pilot request with operation `fleet.capabilities.v1` and empty
parameters to get the live readiness and supported settings. Use
`fleet.preflight.v1` with `instance_type`, `purchase` and ordered
`availability_zones` for the exact candidate. Both return the shapes defined
in [the fleet diagnostics contract](../../contracts/pilot-protocol/v1/fleet-capabilities.json).
A controller with compatible runtime and Terraform release pins reports
`supported.sandbox_internet: true`. The gate accepts internet access only
when the reviewed revision sets `network.egress` to
`nat-with-sandbox-internet`. Existing `nat` revisions keep their previous
egress. The saved Terraform plan and its passkey approval cover the AWS
security group changes and, for public endpoints, a listener rule blocking
requests from the host NAT IP. The controller verifies the public route from
outside that NAT before the host runs the sandbox smoke check. The canary
checks public DNS and TCP against independent public providers and probes
the metadata address without sending an HTTP request. Pilot marks the server
verified only when the results match the approved mode. Resumed verification
always rechecks the endpoint. It reuses the sandbox check only for the same
approved plan and mode, for up to two minutes.

A controller with a compatible module also reports
`supported.sandbox_internet_toggle`. Its initial Terraform plan includes the
host transport and public listener guard in both modes. The installation's
approved launch manifest records that it supports live changes. The controller
prepares each later firewall plan against that verified installation, checks the
owner's passkey against the exact plan bytes, and uses its pinned host identity
to apply the change over the existing private management connection. The host
blocks forwarding for existing and new guests together. Opening access uses a
two-minute kernel lease. If the operation stops before a successful canary and
commit, the lease expires and the host blocks guest forwarding. A dispatched
close can finish after passkey expiry. The controller records success after the
guest canary checks the requested mode. Earlier hosts
keep their original mode and lack the installed firewall control.

The Console with migration 079 must be ready before a controller sends the new
launch manifest field. Build the controller against the compatible Terraform
module and a pinned runtime and guest image that support the guarded Internet
profile. The configuration changes use the existing Pilot fleet transport. Check
`journalctl -t paperplanes-fleet-host` for background close outcomes and SSH over
SSM timings against the eight-second command budget.

An EC2 dry run confirms tag-scoped VPC authorization. EC2 offering and Service
Quotas checks confirm the configured type and available regional vCPU quota.
Offerings confirm that a type is sold in an AZ. They cannot guarantee available
capacity at launch.
The `dns_delegation` check compares public DNS with the exact Route 53
nameservers before the gate prepares or applies a managed endpoint.

Network quota checks read through the guarded AWS transport and use fresh
inventory. The local socket budgets 13 seconds for capabilities and 15 seconds
for candidate preflight, including a second for the reply. Every round runs
every check, and starts only after the work of the round before it has ended. To
see the start time, duration and outcome of
each network quota request, look for `network_preflight_call` records in
`journalctl -u pilot-fleet-diagnostics.service`. These records omit request
parameters and response contents.

Preparation still compiles the locally pinned inputs and saves an exact
Terraform plan. The customer approves the saved manifest with the enrolled
passkey. The root gate verifies that assertion against its AWS-side trust pin
and checks the state lineage, serial and saved plan hash before applying.

### AWS guardrails and audit

CloudFormation pins the operating region, one On-Demand or Spot host, the
release-reviewed instance type and the AMI ID. `AllowedAmiOwners` is a
comma-separated list of AWS account IDs. Its default is Canonical's commercial
AWS account. `RuntimeVpcCidr` sets the private VPC. The saved plan must use the
private host subnet and host security group created for that VPC. The guard checks
the installation's `PaperplanesDeployment`, `Name` and `ppr.owner` tags, the
regional tagged host inventory, and a persistent `MaxAppliesPerHour` limit. The
default permits two approved apply attempts per hour. The default AWS mutation
rate is 300 requests per minute, shared across processes by the controller.
Existing stacks stay on the versioned template pinned to their setup attempt.
That template and its verified bundle preserve the enrollment, identity and
approval contract the manager was created with. A newly published revision
applies to new setup attempts. Keep the original template available for setups
already in progress.

Bootstrap parameters such as `MaxAppliesPerHour` are part of the EC2 launch
template's user data. Changing one creates a launch template version and
requires manager replacement, so the next manager boots with the new values.
If the stack uses the [controller stack policy](stack-policy.json),
CloudFormation refuses the replacement and rolls back the parameter update.
Treat changes to bootstrap parameters or template revision as a planned
manager replacement.

During manager startup, a temporary transport failure while checking the
host role's AWS identity is retried in place. Each attempt has an eight-second
deadline. Once local preparation succeeds, the manager records it before
waiting for enrollment. If enrollment has to restart, completed preparation
is reused.

The stack binds the IAM runner's launch permissions to the selected type, region,
AMI and installation tags. The plan role reads state and writes or releases its
lock. The bootstrap role can seed only an absent state object with an empty,
conditional write. The apply role can launch resources, and the separate
teardown role can destroy reviewed resources without launch permissions. Only
the controller role can write to the `controller` audit stream. The Console
links to `/paperplanes/<stack-name>/audit`.

Terraform, its S3 backend, and the controller's AWS CLI use loopback SDK
endpoints. The controller checks each operation against the applicable IAM
role's action list before it signs and sends the request. It checks the exact
S3 state and lock keys, the configured region, and the launch type, AMI,
count, network and tags. The launch template must be a numbered version
owned by the installation and may supply only the required resource tags.
Immediately before dispatching a launch, the broker counts live tagged hosts
and conditionally reserves the installation's host slot in its versioned S3
state bucket. This ledger binds the launch to the approved manifest, the saved
plan hash and the approved host count. The broker checks the expiry again just
before dispatch and enforces the approved On-Demand or one-time Spot market.
Teardown releases the slot only for a confirmed matching instance ID and
preserves the consumed approval. If the launch outcome is unknown, check EC2
inventory for the installation tags and use the approved abandoned-fleet
cleanup path if the controller cannot confirm the launch. Public ACM requests
can include the exact runtime hostname as their sole SAN and must apply
installation tags at creation. The broker records the returned ARN in S3 and
checks it before any later certificate tag or delete request.
Terraform and the AWS CLI run with synthetic
credentials in a systemd scope that can reach only loopback. Bootstrap verifies
that the scope blocks access to EC2 metadata. Terraform providers are fetched
into a local mirror before the scope starts. The runtime keeps the pinned
Terraform lock file.

Session Manager control requests use the same broker. Host bootstrap and
host-key reads use the versioned stack SSM document with an enumerated
`Operation` parameter. SSH sessions use the AWS SSH document on port 22.
The plugin uses a
single-use loopback WebSocket that forwards only the AWS-returned session at
the regional `ssmmessages` endpoint. The SSH host key still authenticates the
runtime. The broker retains the input, credentials and AWS responses in memory.
The audit event contains `time_ms`, `op`, `request_id`, `resource_ids`,
`guard_decision`, `caller`, `error_code`, and `result`. The caller is the Console
fleet operation UUID when a fleet operation is active. SSM parameter names are
represented by their SHA-256 digests. Before a mutation can reach AWS,
CloudWatch must acknowledge its `intent` record. An audit delivery failure at
that step refuses the mutation. The following `result` shares the `event_id`
and records the AWS request ID when available. Reads emit one `result`, and
rejected requests emit a `denial`. The controller writes results and denials
to a local outbox and retries delivery after an interruption. Consumers
deduplicate CloudWatch retries by `(event_id, phase)`. The controller records
a pending result on disk before sending an intent. If the response is lost,
the pending result ages into `response_unknown` once its request lease is no
longer held. A slow request keeps the lease until it records a result or exits.

The broker uses IMDSv2 to get its own identity. The audit stream writer has
access to the one stream and its delivery calls end the audit chain. It cannot
audit its own write recursively. AWS CloudFormation performs stack creation
and AWS's SSM Agent on the runtime maintains its service channels using its
dedicated IAM role. Those managed service calls occur outside the controller.
During Connect, the Console sends the STS proof and describes the role-only
stack before a controller or its CloudWatch stream exists. Setup verification
and launch evidence reads from Console use the read-only status role. Guided
one-stack setup creates this role in the manager stack.

The runtime Pilot policy advertises sandbox creation for the pinned profile.
The hosted controller path checks the locally enrolled host and profile
authority. Hosted data tokens and DPoP bind command access to one sandbox
and generation, and the SDK talks directly to the runtime. Legacy Pilot
guest exec and file operations stay disabled. The legacy create RPC cannot
create a sandbox from an enrolled hosted profile.

## Remove an installation

Install the AWS CLI. For managed DNS, install `dig` (`dnsutils` on Debian
and Ubuntu or `bind-utils` on Amazon Linux). Update your Pilot checkout
before running the cleanup tool so it can read `PPR_CLEANUP_TOKEN`.

Empty the runtime and prepare a Fleet teardown in the console. Review the
resources, type `DELETE` followed by the installation ID, and approve the
exact manifest with the owner passkey. Keep the controller enrolled while the gate acquires
the runtime teardown fence, destroys the approved resources, verifies the
original cleanup receipt, and revokes the runtime host certificate. If the
Runtime reports tagged volumes or interfaces, Fleet confirms that each one is
still attached to the CloudFormation controller and set to delete on
termination before it can verify teardown. Wait until
Fleet shows **Teardown verified** (`empty`), then select **Retire controller**
in Settings. For a managed endpoint,
verify public DNS no longer delegates to the Route 53 nameserver set (the
cleanup tool rechecks this) and allow the 60-second parent TTL to elapse
before deleting the hosted zone. The console marks teardown in its
delegation inventory, removes parent NS records, and exposes
`/api/setup/self-hosted/aws/managed-dns/teardown` when public delegation is
gone. On the server's page, choose **Get AWS cleanup command**. Paste the
command in Bash or zsh from the updated Pilot checkout. It prompts for your
AWS CLI profile and reads the Console credential without echoing it.
On Windows, run the command in WSL with Linux Python and the AWS CLI installed
inside WSL.
The credential expires in two hours and can only read this installation's DNS
clearance and abandonment status. It is passed in `PPR_CLEANUP_TOKEN`.
Operators can still use `PPR_ACCESS_KEY` with the reviewed stack ARN:

```sh
python3 deploy/controller/delete_provisioner.py --profile customer --stack-arn "$stack_arn"
```

Fleet publishes `empty` only after the runtime verifies the post-destroy state
and the controller verifies live AWS inventory. Initial teardown and recovery
use the same verification. A durable `empty` result is published after the
progress snapshot and has a matching check ID in its per-check snapshot.
A restart discards an `empty` result whose snapshot cannot be verified. The teardown role reads the exact CloudFormation
stack and its S3 evidence versions through the guarded, audited AWS transport.
Incomplete evidence, including a pending ACM request, blocks completion.

The cleanup tool verifies empty Terraform state and tagged runtime inventory,
asks for the exact ARN, stops the controller, clears state versions, deletes
the stack and rechecks its tracked resources and the runtime tags. It writes
`aws-cleanup-audit.json` only after those checks pass. The audit log group and
stream survive stack deletion or replacement. Their events expire after
`AuditRetentionDays` (30 days by default). Delete the retained group manually
once you no longer need it.

### Recover teardown during an audit outage

Teardown mutations, including Terraform state and lock writes, pause whenever
the controller cannot get a CloudWatch acknowledgement. Some resources may
already have been removed when an outage starts. Restore access to the stack's
`controller` stream and verify the controller's clock and IAM writer role.
Once audit delivery resumes, use Fleet to reconcile the teardown against live
inventory. Review and approve a fresh teardown manifest if Fleet requires one.

The controller sends waiting records together over one connection. A read fails
unless CloudWatch accepts its result record. A change starts only after
CloudWatch accepts its intent record. If delivery of any record fails, it stays
in the outbox and the controller sends it again. The controller moves a file it
cannot read as an audit record to the dead-letter directory.

CloudWatch can reject older events after its ingestion or retention window
closes. The controller preserves those records in
`/var/lib/paperplanes-fleet-ops/private/aws-audit-dead-letter/` and continues
replaying the outbox. For another persistent rejection, inspect the matching
historical JSON file in the root-only `aws-audit-outbox/` directory. If you
confirm that CloudWatch cannot ingest it, record the reason in your incident
notes and move that specific record to the dead-letter directory:

```sh
sudo python3 /usr/local/lib/pilot/fleet_gate.py --acknowledge-audit-event "$event_id" --audit-phase "$phase"
```

Use `intent`, `result` or `denial` for the phase. Preserve dead-letter records
with your teardown evidence. Each new mutation still requires its own CloudWatch
acknowledgement.

### Take over cleanup after emergency revocation

Use **Emergency revoke** in Settings when the controller must be disconnected
immediately. The console requires a typed confirmation, a reason, and a
passkey approval. This cuts off controller-driven teardown and can remove the
managed DNS delegation while AWS resources remain. The console marks the fleet
as abandoned and records the revocation. Open account setup to review the
recorded resources, stack ARN, and `PaperplanesDeployment` inventory tag. Use
**Abandon fleet and take over cleanup** and give a separate passkey approval
before replacing the connection. Stack deletion also removes the status role
the console uses to check that stack.

In the AWS console, open the deployment's account
and region. Compare the saved teardown manifest with Resource Groups Tag
Editor and the individual service inventories. Match `PaperplanesDeployment`,
`ppr.owner` and the recorded resource IDs before deleting resources. After
reviewing sandbox data and retained disks, terminate the EC2 host, cancel its
Spot request, and remove its EBS volumes and networking resources. Delete
the installation's load balancer and target groups before deleting its
ACM certificate, subnets or security groups. Remove its NAT gateway and release
its Elastic IPs. In the EC2 console, filter **Network Interfaces** to the VPC
and check **Elastic IPs** for addresses still associated with its resources.
Wait until the VPC has no remaining network interfaces or public addresses
before detaching the internet gateway. If AWS reports a dependency error,
wait a couple of minutes and retry. Then clear the routes and delete the VPC.
Remove the installation's runtime IAM instance profile and role, and review
any runtime logs and exact DNS records listed in the manifest. For a BYO DNS
zone, remove the installation's records and leave the zone in place.

After runtime inventory is empty, preserve the state and audit evidence you
need and remove the provisioner stack using the approved cleanup command
below. The stack owns the controller and its backend; the audit group and
stream are retained.

CloudFormation owns `StatusRole` and `ManagedRuntimeZone` in the provisioner
stack. If someone deletes the stack directly while the controller is still
enrolled, CloudFormation removes the role the console uses to inspect Route 53.
The console then checks the saved nameserver set directly. It retires the
delegation after at least three consecutive negative checks spanning 15 minutes.
An authoritative response resets that window. Routine removal retires the
controller and clears the parent delegation before stack deletion.

When a stack update switches to BYO or replaces its hosted zone, the verifier
uses `GetHostedZone` on the saved zone ID. The status role can read zone
metadata by ID after those updates. Existing stacks whose role can only read
the current zone use the same DNS evidence window if that read is denied.

Review and clean up the runtime resources in the customer account before
removing the provisioner stack. Once the tagged inventory is empty, use the
same reviewed stack ARN and append `--abandoned-fleet` to the cleanup command.
Use **Get AWS cleanup command** for the exact stack ARN and a scoped credential.
For an archived installation, first open its exact stack in CloudFormation.
Confirm in Servers that the stack still exists to get the command. When AWS
shows the stack was deleted, confirm deletion in Servers to finish the entry.
Operators can set `PPR_CONSOLE_ORIGIN` and `PPR_ACCESS_KEY`. The console must confirm approved
abandonment for the exact stack. The tool checks tagged inventory and looks up
recorded IDs directly using versioned Terraform state and the controller's
launch and certificate ledgers. It also checks the exact runtime IAM role,
instance profile and records in configured BYO Route 53 zones. The operator
profile needs permission to list, read and delete S3 object versions and to
inspect live EC2, ACM, CloudFormation, IAM, and Route 53 resources. The
inventory checks the stack's physical VPCs and subnets, every VPC in the recorded
state, and any live VPC that matches the runtime CIDR in CloudFormation. An
installation creates exactly one runtime VPC, always with its tags. The controller
names a leftover that carries the tags or is in its records, and says to delete it.
An untagged VPC that only has the same CIDR does not block a removal or a new launch.
The cleanup tool runs when the controller's own checks may be gone, so it always stops
on such a VPC and names the NAT gateways, Elastic IPs, interfaces and instances in it.
Confirm who owns those resources before deleting them. If the VPC belongs to something else,
rerun the same command with `--unrelated-vpc` and its ID. The audit records that
choice. If the VPC is the installation's and its tags were removed, delete everything
the tool listed in it. AWS keeps and bills an Elastic IP after its NAT gateway is
deleted, and an untagged one that no record names can't be found again. The option never clears a VPC that carries the installation's tags or is in
its records. The inventory checks instances, ENIs, attached
EBS volumes, and associated Elastic IPs regardless of tags. Detached EBS volumes
and unassociated Elastic IPs are checked through recorded IDs and deployment
tags. The tool confirms EC2 tag matches by ID so a stale tag-index entry can
clear only after EC2 confirms the resource is gone. If the recorded history is
incomplete or a lookup fails, the check never passes. The tool also
checks ACM primary names and SANs, even when the certificate ledger has no ARN.

Before stopping the controller, the tool durably records every discovered
identity and the S3 version fingerprint in the versioned cleanup journal. On
resume it rechecks every saved identity, including volumes and interfaces that
have since detached. New controller volumes and interfaces are tagged at
launch with the stack ARN and deployment name. Cleanup scans both tags
independently across all Availability Zones in the stack's region.

A surviving delete marker makes the S3 history incomplete. The sole exception
is a marker on the exact `terraform.tfstate.tflock` object for the installation,
and only when its `terraform.tfstate` object has no delete markers. Unresolved
EC2 launches or ACM requests and unreadable sources also prevent certification.

If cleanup is interrupted, rerun from the updated Pilot checkout with the same
stack ARN, fleet cleanup mode and output path. Keep the `.pending` file
beside the output path and get a fresh Console cleanup credential if needed.
After stopping the controller and rechecking teardown evidence, the tool
saves the reviewed bucket and S3 versions before removing any version. It can
then finish a partial purge, including one that has already emptied the
bucket. The journal binds that evidence to the exact account, region, stack
ARN, bucket and controller. Live inventory is checked again before requesting
stack deletion. If CloudFormation is already deleting the stack, the tool
waits and verifies the result. For `DELETE_FAILED`, review the failed resources
in the exact stack's Events tab and contact Paperplanes support for assisted
cleanup.

If an older tool already removed S3 evidence before recording completion,
contact Paperplanes support for manual AWS review. Provide the stack ARN,
the cleanup error, the Events tab failure reasons if present, and the original
`.pending` journal if available. Preserve the surviving bucket versions and
keep the controller stopped. A missing, mismatched or unsupported journal
also requires manual review when evidence of a prior cleanup remains.

Managed DNS mode, hostname and zone come from CloudFormation. The Console
must confirm clearance and the authoritative parent must have no remaining
delegation for that hostname, including on resume. Each Console status read
retries temporary connection and service failures for up to two minutes,
respecting `Retry-After`.

## Guided host capacity

The controller reads `max_sandboxes` from the Console's digest-verified
`HostedTrust` document. A release rendered with `scale_with_hardware: true`
loads the count and gp3 size, IOPS and throughput per instance type from the pinned
runtime module's `guided-capacity-v1.json`. Bootstrap requires the trust count
to match that entry. The deployment manifest passes those settings to Terraform,
the runtime server, the installed agent profile, and Pilot. Older bundles keep
their recorded count and volume. The warm pool size controls prelaunching.
Firecracker has 4,096 network slots per host. Pilot's 60 requests/minute
policy applies to legacy RPCs. The hosted gateway and runtime separately
limit create concurrency. The runtime retains disk commitments after
sandbox retirement until authorized deletion. The node's default disk
bandwidth policy sizes each sandbox's share for four active sandboxes.
At higher density, provisioned EBS bandwidth and IOPS still bound
aggregate performance. The renderer turns on `sandbox_disk_limits` for every
new deployment, so the server tells the runtime what its sandbox volume can do.
It refuses a runtime module without this setting (before alpha.28). Turning it
on for an existing deployment replaces the server and deletes its sandbox volume.

The renderer also turns on `sleep_enabled` once the pinned runtime module has that
setting. Then a sandbox type or profile can let its idle sandboxes sleep. Without such
a type nothing sleeps. An own server gets the same through the runtime installer's
`--sleep-enabled` option. What changes on a server that allows sleep:

- **Number of sandboxes.** The maximum stays the same and counts awake sandboxes.
  Sleeping ones come on top, as far as the disk allows. While at least one sandbox
  sleeps, new sandboxes leave one place free, so that it can wake.
- **Disk room.** Today a sleeping sandbox keeps its whole disk reservation and adds its saved
  memory. The volume of each size was planned with room for twice the sandboxes, so no
  size needs a larger volume. The table shows the room for the 1 GiB agent with a 4 GiB
  disk while the server also runs its maximum.
- **Waking** needs a free place. On a full server it fails with a capacity error, and
  the caller can try again.
- **Memory size.** At 125 MiB/s, sandboxes with 2 GiB or more usually do not fall asleep
  by themselves, because saving them takes too long.

| Server | Most awake | Can sleep as well, all memory in use |
| --- | --- | --- |
| c8i.2xlarge | 7 | 11 |
| m8i.2xlarge | 8 | 12 |
| c8i.4xlarge | 16 | 18 |
| c8i.8xlarge | 32 | 31 |
| r7iz.metal-16xl | 64 | 56 |
| c7i, m7i and r7i.metal-24xl | 96 | 80 |

These numbers are calculated from the runtime's disk rules. They are not measured, and
prepared warm sandboxes take some of the same room.

For this setup flow, pin Pilot alpha.19 for both the controller and host.
The host installer checks the ceiling Pilot writes and rejects mismatches.
Publish the updated controller bundle before the Console chooses limits
that differ from the published defaults. Existing enrolled servers retain
their configured ceilings. Measured capacity becomes
available once the runtime implements `GET /hosted/v1/capacity`, the Console
acknowledges `hosted.capacity.v1`, and Pilot supports both. Either host
component can be upgraded first. Pilot uses legacy inventory for older
runtime or Console versions.

The currently published setup files are:

| File | Published identity | Version ID |
| --- | --- | --- |
| Controller template | `templates/v0.1.0-alpha.10/ad10b3a5eca94302bb963494c1fcf2546e477fa3e6a0ea77f6de001507603d3b/controller.json` | `0ecf7AqVqMY5fZ1iVPfl9XYpkVC6bXIb` |
| Controller bundle | SHA-256 `06a187e482f66d2135af7c6aad07252f189c0f3f17a441f6587182c0c46bcf24` | `OjsbPWqBt3VFg4r.ibHfoMWMplS2vJve` |

## Guided host upgrades

New setups enable owner-approved upgrades during the receipt-bound host
handoff. [Provisioner bootstrap](provisioner_bootstrap.py#L124) checks the
owner registration from the reviewed CloudFormation parameters and writes
the controller's root-only `fleet-passkeys.json`.
[The gate](fleet_gate.py#L793) uses that same file to verify the passkey
assertion over the exact prepared plan.
[The handoff](fleet_host.py#L364) reads the pins from that protected local
file and sends their public credential data over the existing host-key-pinned
setup channel. [The host helper](fleet_host_remote.py#L130) passes it to the
root executor, which writes `approval-passkeys.json` and checks that Pilot
can read and validate it before enabling the timer.

The reviewed controller bundle carries the publisher's public release
keys. The host pins its installed digests and advertises
`hosted.operations.signed-releases.v1` once the executor is enabled. Setup
reports `host_operations_setup_failed` before its installed receipt if
validation or enable fails. Older
setup bundles keep their existing behavior. Later upgrades use the outbound
Pilot connection and local executor.
See the [Console protocol](../../contracts/pilot-protocol/v1/README.md#console-handoff-for-signed-upgrades)
and [release signing instructions](https://github.com/Lasdw6/Paperplanes/blob/main/docs/host-release-signing.md).

## Build a release

Use a newly tagged Pilot build and a runtime installer from these changes.
The selected Pilot and runtime must pass the release reliability gate and
be publicly released before the template goes live. The renderer downloads the published
archive anonymously from GitHub and verifies its exact size and SHA-256
before rendering. Use a Git checkout containing the reviewed runtime module
commit and stage the approved x86-64 AWS Session Manager plugin RPM. Supply
a release pins JSON document with these fields:

- `pilot_artifact` with the new release tag in `version`, exact `bytes` and
  lowercase `sha256` from the reviewed release artifact.
- `runtime_amis` mapping supported regions to reviewed Canonical Ubuntu AMI IDs.
- Optional `instance_types` mapping reviewed instance types to `nested` or
  `metal`. Include the default `deployment.instance_type` and verify each type
  is priced by the pinned runtime module and the Console catalog.
  The On-Demand C8i defaults include `c8i.2xlarge` and `c8i.4xlarge`. The
  16 GiB instance uses the pinned agent profile with `start.pool_size=2` before
  runtime installation. Its Ohio compute price is $0.37484 per hour.
  The [guided price snapshot](provisioner_summary.py) includes larger nested
  and metal options in Ohio. Allowlist a type after verifying the pinned
  Ubuntu amd64 AMI, the intended Availability Zones, enrollment and removal
  on that type. See [AWS runtime size qualification](#aws-runtime-size-qualification).
  Match the Console's `PPR_AWS_SETUP_INSTANCE_TYPES` list to
  the immutable template's `RuntimeInstanceType.AllowedValues`.
- Set `scale_with_hardware` to `true` at the top level of the release pins to
  use the runtime module's per-type limits and provisioned gp3 settings.
  Pin a runtime and module with the scaled profile bootstrap. Set the
  Console's `PPR_AWS_SETUP_SCALED_CAPACITY_TEMPLATE_URL` to this exact
  immutable template URL.
- `deployment` with the fixed runtime contract fields. Include contract version
  1, host count 1, instance type, virtualization, purchase, sandbox volume and
  capacity, VPC CIDR, management and guest egress, runtime and Pilot artifact
  pins, plus the profile revision and build digests. The stack supplies account,
  region, installation name, endpoint, state, zones, boundary and SSH public key.
- `profile_ref` and `starter_profile` with the approved profile ID, label and
  resource limits. Set `spot_ceiling_hourly_usd` for a legacy Spot release.

Early stacks pin a management AZ ID that offers `t3.small` in each region.
The runtime AZs come from the account's live offerings. The On-Demand rate is
the maximum compute rate for an early Spot plan. The manager checks the live
Spot price in the selected AZs before applying. The Console setup offers
On-Demand in this release.

The controller can choose the hostname and public Route 53 zone for its DNS
and ACM session tags after the customer approves a plan. IAM limits the tag
keys. A principal with access to the controller role can supply tag values for
another public zone and hostname in the same account. The manager's signed
plan, zone ownership check and AWS request guard enforce the approved values.
Bootstrap sessions do not use these tags.

Use `enabled_setup_regions` to choose which qualified regions this template
offers. Start with Ohio, and add other regions as they pass. The four-region
capacity catalog stays in the controller bundle. The enabled list and receipts
stay outside it, so adding a region preserves the bundle checksum. The generated
`console-settings.json` contains the matching `PPR_AWS_SETUP_REGIONS` setting.

Publication requires a passing private acceptance receipt for each enabled
region and a passing public managed-address receipt from Ohio. Render candidates
with `--test-early-stack` and copy `bundle-file-digests.json` into each receipt.
Record `test_endpoint` as `private` or `public-managed`. Record the pinned
instance and AMIs, manager enrollment, owner approval, sandbox check, and
complete cleanup. The public run uses the production runtime module, including
public setup, certificate validation and DNS removal. Record
`managed_dns_verified`, `public_tls_verified` and
`parent_ns_cleanup_verified` for the public receipt.

The publisher checks the test bundle checksum and every file digest, including
files inside its runtime Terraform archive. A test gateway CA can differ. The
private run can also include a test runtime certificate, the private endpoint
setting and the exact transport actions derived from the private endpoint policy in `release.json`, and the reviewed
private endpoint changes in `compute.tf`, `deployment.py`, `endpoint.tf`,
`network.tf` and `outputs.tf` inside the runtime module. The test Console
address is a CloudFormation setting. The publisher prints the actual permitted
differences for each receipt and rejects any change to the bundled manager
source or Pilot archive.

The [capacity release pins example](release-pins.capacity.example.json) is
an overlay for the last reviewed release pins. Its Pilot archive fields are
filled after publishing the archive. Use its verified public byte count and
SHA-256, and set the Terraform module commit to the pinned runtime tag commit.

Use the capacity receipts of exactly the runtime that the overlay names. They are
linked in [the capacity results](CAPACITY-ADMISSION.md). Copy `qualified` into
`runtime_capacity_acceptance` in the release pins, copy `accepted_slowdown` into
`runtime_capacity_accepted_slowdown`, and use the Ohio AMI from those receipts.
Receipts of an earlier release only serve as the comparison, and the renderer
refuses them for this one.

`sleep_enabled` in a capacity receipt only says that sleep was switched on during the
measurement. No sandbox sleeps in that test. That sandboxes really fall asleep and wake
with their data is shown separately, by check 9 of the release test on AWS: a sandbox
sleeps, its files go to S3, and it wakes again. Don't offer sleep before that check
has passed for the same runtime.

The overlay also sets `sandbox_backups` and `backup_cleanup`. They put the two
options into the package and switch nothing on. The stack's `SandboxBackups`
parameter stays `off`, and then servers make no backups. Only the manager can
take the `BackupCleanupRole`, and only that role can delete backup objects. The
sandbox server never can. Before the Console offers a template with backups, it must know
this runtime commit as one with a cleanup manager. Otherwise the manager refuses
the plan, because the reviewed backup storage differs from its own.

`sandbox_sleep_storage` gives the stack the `SandboxSleepStorage` parameter. The
overlay sets its default to `off`, so a stack keeps sleeping sandboxes only on
the server unless the customer or the Console chooses `on`. Keep `off` until the
Console sends the parameter itself. With `on` as the default, a Console that
doesn't know the parameter gets stacks whose plans the manager refuses, because
the reviewed plan doesn't name the storage. Every stack from this package has
the bucket, the cleanup role and their permissions, also with `off`. AWS keeps
the bucket when the stack is deleted, and the Console names it after the removal.
Don't remove this pin from a later package. See
[sleeping sandboxes in the same bucket](../../docs/guided-backup-cleanup.md#sleeping-sandboxes-in-the-same-bucket).

`extra_server` adds the manager's role for one more server during busy times. Nothing
starts until the owner chooses a server type and a monthly limit in the Console and
approves both with a passkey. Setups with an address longer than 58 characters get no
extra server.

`CLEANUP_RUNTIME_COMMIT` in `guided_backup.py` must name the same runtime
commit, and a test checks that. Compare the runtime's `backup-gc` code before you change it.

| Field | Source |
| --- | --- |
| `pilot_artifact.bytes` | Exact byte count of `pilot-linux-x86_64.tar.gz` in the selected Pilot release |
| `pilot_artifact.sha256` and `deployment.pilot.archive_sha256` | The same lowercase SHA-256 of that archive |
| `deployment.runtime.commit` | The full peeled commit SHA of the selected runtime release tag |
| `deployment.runtime.checksums_sha256` | Lowercase SHA-256 of the runtime release's `SHA256SUMS` file |
| `--runtime-commit` | The full reviewed runtime module commit containing `deploy/terraform/aws`. Use the selected public runtime tag commit when reviewing the module as shipped. |
| `--bundle-url` | The publication URL for the exact rendered bundle |

Carry forward the reviewed `runtime_amis`, `profile_ref` and `starter_profile`
when their inputs still match the new release. Re-verify any regenerated inputs.

`deployment.profile_revision` and `deployment.build_digest` name files of the
pinned runtime release, and the overlay has the values for it. Nothing on the
server compares them with those files, so check them for every runtime:

- `build_digest` is the checksum of `rootfs.ext4.zst` in `SHA256SUMS`.
- `profile_revision` is the SHA-256 of `profiles/agent.json` with
  `start.pool_size` set to 2, as compact JSON with sorted keys. Set the
  Console's `PPR_AWS_SETUP_SCALED_CAPACITY_PROFILE_REVISION` to the same value
  in the same step as the new template. Enrollment fails if they differ. To
  check, compare the setting with `deployment.profile_revision` in the
  `release.json` of the published bundle.

The renderer derives the bundle's size and SHA-256. Record the published template
key, its object version ID, and the bundle's SHA-256 and object version ID
after publication.

Run the pinned Linux binary enrollment check against the verified archive
and filled-in release pins before rendering. It checks the host version gate
and runs Pilot's enrollment validation for both guided instance limits.

```sh
PPR_TEST_PILOT_ARCHIVE="$verified_pilot_archive" PPR_TEST_RELEASE_PINS="$verified_pins" \
  python3 -B -m unittest discover -s deploy/controller -p test_pinned_pilot_enrollment.py
```

```sh
python3 deploy/controller/render_provisioner.py \
  --runtime-tree "$runtime_tree" --runtime-commit "$runtime_commit" \
  --release-pins "$verified_pins" \
  --release-signing-key "$release_signing_public_der" \
  --session-plugin-rpm "$verified_session_plugin_rpm" \
  --bundle-url "$release_https_url" --output-dir dist/aws-provisioner
```

Pass `--release-signing-key` once per trusted P-256 DER public key, including
both keys during a planned signing key rotation. Use a reviewed
`deployment.runtime.installer_commit` containing the upgraded executor and
Spot interlock if the pinned runtime tag predates the installer changes.

Before uploading, plan every server that the new package offers:

```sh
python3 deploy/controller/check_release_plans.py dist/aws-provisioner/pilot-controller-v2.tar.gz \
  --prices console-prices.json --output release-plans
```

It takes each region, size, address type and setting, with sandbox internet and
backups on and off. For each one it runs the package's own prepare step with the
pinned Terraform and AWS provider, then the guard's check of the saved plan. It
uses no credentials and creates nothing, so it doesn't show that AWS accepts a
plan. It needs Linux, Python 3.12 and a download of Terraform and its providers.
`--prices` is a file with the Console's monthly limit for each size:
`{"us-east-2 c8i.4xlarge": {"off": 630.24, "on": 701.06}}`, with backups off and
on. The limit is the Console's price plus 1%, and at least one dollar more. The
manager refuses a plan above it. The check fails for any refused plan and lists
sizes with less than 1% left, which means the package is dearer than the Console
says.
Use `--only us-east-2 --only backups-on` for a part of the list.

Upload the exact bundle to the HTTPS URL. Run the same command again with
`--publish-template s3://BUCKET/KEY` to publish the template. The publish step
requires versioning and verifies the public Pilot archive and public bundle
before uploading. The installer verifies the bundle, the inner Pilot
archive and Terraform against their respective pins. The bundle includes
the hash-pinned Linux Python wheels' contents for manifest validation.

The manager stack includes the named read-only status role. New attempts can
omit `ExpectedAccountId` and let the Console discover the account through
signed controller enrollment. When supplied, the account and region must
match the stack. Publish this as a new object version and use that exact
version for `PPR_AWS_SETUP_ONE_STACK_TEMPLATE_URL`. The revision identifier
stays `pilot-controller-v2`. Existing attempts keep their original template
URLs and parameters.

New v2 instances use the stack-owned profile's deterministic name. EC2 can
start after the controller policy attachment while Standard CloudFormation
finishes stabilizing the profile. The verified bundle starts Terraform
preparation during package installation, including the provider lockfile
check. Console enrollment continues to require a completed stack.

### AWS runtime size qualification

The [candidate catalog](runtime-capacity-candidates.json) covers 15 sizes,
including the two existing C8i choices. Its capacity values are proposed
limits. The nested entries use Intel C8i, M8i and R8i with EC2 nested
virtualization enabled. The bare-metal entries use native KVM. Verify the
nested virtualization feature, amd64 AMI, and offerings in the intended
Availability Zones with EC2. [AWS nested virtualization documentation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html)

Run qualification from Windows with the verified `pprplanes` profile in
`us-east-2`. Pass the reviewed Ubuntu AMI, public runtime release pins, and
the exact Terraform module commit used by the manager. The host checks that
the pinned module configures XFS with reflink, then verifies those features
on the mounted test volume.

The nine-size C8i, M8i and R8i sweep runs both workloads on each host and
checks the combined cost ceiling before it creates anything. It runs up to
three independent hosts when quotas allow, with AWS CLI calls serialized
through the shared lock. Use a new directory for the receipts.

```powershell
python deploy/controller/capacity_acceptance.py --sweep `
  --account $ApprovedAccount --ami-id $ReviewedAmi --ami-owner $AmiOwner `
  --runtime-tag $RuntimeTag --runtime-commit $RuntimeCommit `
  --runtime-checksums-sha256 $RuntimeChecksumsSha256 `
  --terraform-module-commit $TerraformModuleCommit `
  --sandbox-disk-limits --earlier deploy/controller/runtime-capacity.alpha27-ohio.json `
  --purchase spot --parallel 3 --budget-usd 10 --evidence ohio-capacity
```

`--sandbox-disk-limits` writes the same disk settings on the server as the
Terraform module does for `sandbox_disk_limits`, and stops if the module has
another rule. The server checks that the running node process and the kernel
have these limits. After the qualification it repeats the timed creates without
the limits and then with them again, so the setting can be judged apart from
the release. Both rounds start when the node has prepared its warm template.
They also report how long that took and how many sandboxes had to start cold.
One pair of rounds can differ by chance. `--repeat-comparison SIZE` repeats both
rounds twice more on one size, in alternating order, after everything else.

`--earlier` compares each size with the results of an earlier release. The
timings for it come from the qualification. It first fills the server one by
one, and a create that needs the room stops a warm template that the node still
prepares. So the qualification waits for the template before the burst, for at
most three minutes, and fails if that is not enough. `template_waited_s` in the
result says how long it took, and `template_gave_way` how often a create had
stopped the template. The timings are for a server whose template is ready.
They do not cover a server that fills up right after its start: there, new
sandboxes start cold until the template is ready. `template_ready` says
whether it was ready before the burst and before the warm creates.

The first size runs alone. A failure there, or any size that is slower
than the margins in `capacity_acceptance.py`, stops the sweep from starting
more servers. So does a result that comes less than four minutes before the
server ends itself, a cold start p95 above 3 seconds, or a server that
launched and did not pass every check. `--continue-when-slower "DECISION"`
starts the next sizes although one is slower. It changes no margin, and the
other reasons still stop the sweep. Each result keeps its `slower` lines and
records the text, so write down who decided it and why. At the end the sweep prints a line for each size with every
purchase option it tried and the seconds from boot to the result.

Every server also compares the running program, the kernel, the guest image and
the `pp-guest` inside it with the release's `SHA256SUMS`, and fails on a
difference. AWS calls run one at a time under the shared lock, with three
seconds between them, and status is read every 30 seconds. At the end the sweep
checks that no resource with a `ppr-capacity-` tag and no test stack is left.

For one candidate, replace `--sweep` with the instance type and `--both`,
omit `--parallel`, and pass a new JSON file to `--evidence`. To rerun part of the sweep, supply
`--only` once per size and use the remaining budget. Add `--probe-xlarge`
to include the smaller C8i as a diagnostic.

Use Spot where capacity allows it. A successful Spot or On-Demand run qualifies
the hardware for either purchase option and records the option used.
Check Standard EC2 vCPU quota before the run, particularly for 64- and
96-vCPU metal instances. The test creates a dedicated tagged stack, uses
encrypted root and sandbox volumes. It creates the full count sequentially,
verifies every guest and the admission limit, and clears the sandboxes. It
then starts one concurrent request per planned slot and repeats the checks,
including refusal of one request beyond the limit. The instance
terminates itself after 18 minutes. The runner deletes the stack on exit and
uses AWS describe calls to check for remaining resources. The cost estimate
includes the bounded compute, gp3 and IPv4 charges and an allowance for data.
If the first size fails, the sweep starts no others. After a later failure it
records the failure and continues with the other sizes.
If Spot capacity is unavailable, it tries other zones and then On-Demand
when the remaining budget covers another attempt. Use the receipts to
check teardown and the accompanying guest logs to diagnose failed workloads.
Warm latency samples require a runtime trace for adoption from the warm
pool. Cold samples use the same profile resources with cold startup and
require a Firecracker boot trace. The burst duration runs from the start
of the simultaneous requests to the last create response.
[Runtime admission results](CAPACITY-ADMISSION.md)

Each size in a new template, including the two existing C8i sizes, requires
hardware-scaled release pins and a passing qualification receipt. Put each
receipt in the release pins' `runtime_capacity_acceptance` array and list the
size and virtualization mode in `instance_types`. The renderer checks both
workloads, excess-request refusal, cleanup, XFS with reflink, and the matching
region, AMI, runtime commit, checksum and Terraform module commit. When the
deployment in the pins has `sandbox_disk_limits`, it also requires the checked
release files, the disk settings of that size, complete timings with and
without the limits, and the list of `slower` timings, which may be empty.

The renderer refuses a receipt with `slower` timings until someone accepts them.
Put each decision in the release pins' `runtime_capacity_accepted_slowdown`
list: `accepted_at`, `accepted_by`, `reason`, the runtime's commit and checksum
as `runtime_commit` and `runtime_checksums_sha256`, and under `slower` the exact
lines for each size. It counts for that runtime release and those timings only.
Write a separate decision for timings that were accepted for another reason.
`--continue-when-slower` does not replace it, because that option only lets the
sweep measure the next sizes.
IAM conditions and the manager's guarded transport
continue to use the one instance type chosen in the stack. The template pins
the exact slot limit and gp3 size, IOPS and throughput for that choice.
Carry those values into the Console catalog with the matching regional
compute and volume prices. [AWS Ohio Linux On-Demand price data](https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/ec2-ondemand-without-sec-sel/US%20East%20%28Ohio%29/Linux/index.json)

### Private end-to-end acceptance

For a disposable acceptance run in the `pprplanes` profile and `us-east-2`,
use a dedicated tagged `t3.small` for the Console and gateway. Allow inbound
TCP 443 to the gateway and restrict the separate Console HTTPS port to the
operator's IPv4 address. Set `--test-origin` to the instance's EC2 public DNS
name and `--test-gateway-ca` to the public CA certificate that signed its TLS
certificate. The controller and host still use their separate mTLS client
identities.

Use `--test-run ppr-accept-<eight-hex-digits>` and
`--test-private-runtime-certificate` with a server certificate for
`runtime.<run>.test` signed by the same CA. Store its key in the run's
SecureString at `/paperplanes/acceptance/<run>/tls-key`. The controller's
scoped HostRole reads the key through the guarded transport, and the runtime
uses local name resolution inside its VPC. From an SSM session on that host,
exercise sandbox create, exec, files and delete with the test CA. The private
test runners have no Route 53 or ACM permissions. A plan-selected acceptance
stack still owns its managed zone. The private runtime does not use that
zone or publish a public address.

Record timings from Connect to the first sandbox. Tag test resources
`ppr.test=<run>`. The 12 On-Demand vCPU limit covers the staging `t3.small`,
one `t3.small` controller and one `c8i.2xlarge` runtime. Use trap-based cleanup
and audit `us-east-2`, `us-east-1` and `us-west-2`, including the staging
network, keys, certificates and parameter.

See [FLEET.md](FLEET.md) for the manual controller and recovery procedures.

## Early manager setup

An early template connects the AWS account before the owner chooses a server.
The stack enrolls the controller and pins the owner passkey, regional runtime
AMI, server allowlist and VPC CIDR. The saved plan and the owner's signature
bind the one runtime instance, purchase option, ordered Availability Zones,
hostname and Route 53 zone choice. The manager takes sandbox count and gp3
settings from the release's hardware table. Older stacks continue using their
stack-selected size and endpoint.

The early template's `RuntimeSelectionMode` output is `plan`.
`ManagedRuntimeZoneId` is the public hosted zone created by CloudFormation.
The controller reports the zone ID and name servers in `fleet.capabilities.v1`
so the Console can verify and delegate the managed address while the owner
chooses a server. An approved own-domain plan uses its selected customer
zone. CloudFormation owns the managed zone until stack teardown. AWS STS
tags scope the runtime's record permissions to the selected hostname and zone.

The [early-stack pins](release-pins.early-stack.example.json) contain reviewed
AMI and instance availability metadata for Ohio, N. Virginia, Oregon and
Ireland. Apply these as an overlay to the normal release pins. Hardware
evidence is shared across regions for the same runtime and module build. Each
region additionally requires its own successful owner-approved stack,
sandbox and teardown receipt before the renderer will offer it. The private
acceptance flag requires a separate gateway CA and origin and forbids
publishing. [Regional price snapshot](early-stack-prices.json)

Frankfurt, London, Tokyo, Singapore, Sydney, and Canada Central are further
candidates from the AWS family catalog. Each still needs per-size and
per-account Availability Zone checks, reviewed AMIs and prices, and a passing
setup receipt. [Amazon EC2 instance types by Region](https://docs.aws.amazon.com/ec2/latest/instancetypes/ec2-instance-regions.html)

