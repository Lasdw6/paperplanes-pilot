# Changelog

## Unreleased

- After a lost connection, a server comes back at once, also while a sandbox still loads its
  backup or a release still runs. Before, it waited for them, up to 30 minutes, and could
  not be managed meanwhile. What was running goes on and is not started twice, and access
  can be taken away in the meantime.
- Taking away a customer's key no longer waits for a sandbox that is being created.
- A release or confirm of one sandbox that never got a clear answer no longer keeps the
  whole server from getting sandboxes. Only this sandbox can't be placed there until its
  order has an answer. A release that is still running does not hold up other sandboxes
  either.
- The Console now learns when a delete waits for the confirmation after a restart
  (`boot_confirmation_required`), and when a server has really released a sandbox
  (`placement_released`). Before, both looked like any other error.
- When a moved sandbox started and its time ended before the Console saw the result, Pilot
  now says so. Before, the Console never got an answer, and a delete of the sandbox waited
  as well.
- When a sandbox could not be moved because its time was too short to load the backup, the
  Console now gets this reason (`deadline_exceeded`). Before, it was `creation_failed`.
- New servers can let idle sandboxes sleep, as soon as the pinned runtime can switch it
  on. Nothing sleeps unless its sandbox type or profile asks for it. Needs a runtime
  newer than v0.1.0-alpha.28.
- The server check and the setup now use the same rules for the sandbox drive. Before, the
  check called an empty partition, a hard disk, a USB drive or network storage suitable,
  and setup then had no drive to offer. The check now says that a whole, empty NVMe drive
  or SSD is needed. `partition` is gone from `fit` in the report.
- Accept data center NVMe drives that can have several controllers, as long as only one is
  connected. Setup refused them before. With a second controller, every NVMe drive is now
  refused, also when Linux shows only one way to it.
- Say why a drive can't be used: a second controller, not connected by PCIe, could not be
  read, or named in the server's own settings.
- Setup reads the hardware ID and the size from the drive that it opened, and checks the
  connection again right before it formats the drive and before it mounts it.
- A server that is set up keeps its sandbox drive when a second controller appears.
  `pilot status` then shows a warning. When `multipathd` makes its own device from both
  ways, sandboxes can't start, and the warning says what to do.
- Find drives that `/etc/fstab` or `/etc/crypttab` names with escaped characters, and refuse
  a drive when such an entry leads nowhere and could mean it. Notes, mount points, and entries
  for memory, network or optical drives do not count.
- A setup that stops because of the approved drive says why: a second controller, not
  connected by PCIe, or named in the server's own settings.
- `pilot datacenter-remove --disk-lost` also works when the drive breaks while it is cleared.
- Tell the Console whether sleep is on at a server. It can then offer sleep only there.
  Sandboxes that are still asleep stay visible and can be woken everywhere.
- Report why an idle sandbox cannot sleep, when the runtime says so.
- When the Console asked a server to hand over a sandbox and never got a clear answer, a later
  confirmation can now settle that. The server no longer stays closed for it. It waits until the
  old request can't arrive any more, which is 90 seconds after its signature expired.
- Prepare for sleeping sandboxes in S3. The setup package can offer the stack setting
  `SandboxSleepStorage`. It is not offered yet, and nothing changes in a setup without it.
  - It is chosen when the stack is created. Changing it in CloudFormation later replaces
    the manager: a running server goes on as before, and the daily cleanup stops. The
    bucket and its rights stay, so sandboxes in S3 can still wake.
  - The manager reports `off` only after it has proof that no sandbox is left in S3.
    Servers can never delete from the bucket.
  - The manager gives a server the setting only after it has checked that its cleanup
    program knows sleeping sandboxes and has the rights it needs.
  - Tell the Console how many sandboxes sleep on the server and how many in S3, and why
    a server keeps them. Update the Console first: older versions don't know these fields.
- When a server is too full to wake a sandbox, or cannot put one to sleep, say clearly
  that the order was not carried out. Before, the outcome was reported as unknown.
- When S3 does not answer a wake, say that the sandbox is still asleep and can be woken again.
  Update the Console first: older versions don't know this answer.
- Price a setup with sandbox backups on. The manager did not know that the S3 network
  endpoint is free, so it refused every such plan. Setups with backups off did not have this problem.
- Tell the Console while a server still checks its sandbox image after a start, or
  when that check failed, and again as soon as the check ends. Before, the server
  counted as ready while it refused every new sandbox. Needs a runtime newer than
  v0.1.0-alpha.28.

## v0.1.0-alpha.18

Install fresh. Setups from earlier alphas are not carried over. The runtime stays
v0.1.0-alpha.28.

- When a sandbox cannot wake or be deleted yet because it is being saved or put to
  sleep, tell the Console that the order was not carried out. The Console can then
  order it again. A delete that the server accepted stays final.
- Open and restore automatic backups from the Console again. Runtime v0.1.0-alpha.24
  and later send a new field with a backup's details, and Pilot refused the whole answer.
- Offer sleep, wake and moves between servers to the Console as soon as the runtime
  supports them. The Console decides whether it uses them. The settings
  `PILOT_HOSTED_PLACEMENT` and `PILOT_HOSTED_POWER` are gone.
- Waking a sandbox no longer makes Pilot reconnect. A reconnect kept new sandboxes
  from starting on that server for about 20 seconds.
- The setup package can now keep sandbox backups in an S3 bucket in the customer's
  AWS account and clean up old ones from the manager. Both are off in every setup.
  The package is about 15 MB larger, also with backups off.
  - Backups off: the same AWS resources and permissions as without this change.
  - Backups on adds six resources: an encrypted private bucket, its policy that
    refuses unencrypted connections, a cleanup role, and three policies that let the
    setup create, change and remove one S3 network endpoint. The bucket stays when the
    stack is deleted.
  - Only the manager can use the cleanup role. The role can delete only backups, their
    data and its own work files in this bucket. The sandbox server can list, read and
    add backups but never delete them.
  - Cleanup stops before it deletes more than half of the stored backups without a
    normal reason. Backups of deleted sandboxes, and older backups of a sandbox that
    keeps a newer one, are normal.

Not offered yet:

- Backups in guided setup, and cleanup of old backups. Until cleanup is switched on,
  every backup is kept.

## v0.1.0-alpha.17

Install fresh. Setups from earlier alphas are not carried over.

- Pair the guided setup with runtime v0.1.0-alpha.28. A new server tells the
  runtime what its sandbox volume can do, so saving one sandbox's memory leaves
  room for the others.
- Show backup problems and stuck cleanup from newer servers. Earlier versions
  dropped the whole health report when it had a field they did not know.
- Report a failed sandbox create as failed when the server gives a reason that
  Pilot does not know. Before, the result was missing.
- Support sleep settings per sandbox type, and show whether a server waits for a
  confirmation after a reboot. Both need runtime v0.1.0-alpha.28 or later.

Not offered yet:

- Moving sandboxes between servers, and sleep and wake from the Console.
- `pilot datacenter-remove --disk-lost`, which removes a data center server
  whose sandbox disk is broken or gone. It leaves the disk alone.

## v0.1.0-alpha.16

- Prepare a server plan on managers that reach AWS slowly. The manager sends
  waiting audit records together over one connection, and a new round of checks
  starts only after the earlier one has ended.
- Fail an AWS read unless CloudWatch accepted its own audit record. One old,
  early or damaged record no longer holds back the others.
- Run every setup check in every round. The manager no longer reuses a result
  from the last minute.

## v0.1.0-alpha.15

- Install and remove Pilot on a data center server.
- Remove guided AWS servers with the reviewed name and a passkey approval.
  Recover network resources left by an interrupted launch.
- Keep the manager available when AWS refuses to delete a stack with a server.
  Show when the manager is retrying the removal inventory check.
- Prepare the Elastic Load Balancing service-linked role before the first
  approved public server launch.


## v0.1.0-alpha.14

- Choose the AWS server size after opening the manager stack. Review the
  selected size, sandbox capacity, storage and estimated cost before passkey
  approval. The manager checks the approved placement and limits before it
  launches a server.
- Recover removal after the manager restarts during a launch or Terraform fails
  after allocating a server. Removal presents the discovered resources for
  passkey approval and retains the separate deletion confirmation.
- When a removal is blocked by resources that Terraform does not track, stop
  after about a minute and list what is left in the order to delete it. Finish
  the removal by itself once everything it tracked is gone.
- Release the approved public address after removing a launch that failed.
- Keep the AWS region and size catalog gated by qualification results.
  Publishing the binary does not change the templates or Console rollout.

## v0.1.0-alpha.13

- Guided AWS setup creates one stack containing the manager and the read-only
  status role. Manager startup overlaps verified Terraform preparation with
  package installation and retries transient enrollment and AWS identity errors
  in place.
- Require a verified AWS capacity receipt for each offered size. Qualification
  checks sequential and simultaneous sandbox creation on XFS with reflink,
  including refusal of one request past capacity.
- Pair the guided setup with runtime v0.1.0-alpha.27 and Firecracker 1.14.1.
  The runtime fixes warm-spare admission during concurrent creates and repeat
  idle sleep. Follow the runtime release's upgrade instructions for existing
  hosts before migrating to database schema 15.

## v0.1.0-alpha.12

- Report configured sandbox types to Console and relay type changes and restores
  when the runtime supports them. Keep reporting enrolled profiles if the
  first catalog read fails.
- Keep guided setup running through short Console outages. Guided setup
  supports sandbox backups and daily cleanup, with owner approval for stopped
  cleanup and protection against stale cleanup previews.
- Pair the guided setup pins with runtime v0.1.0-alpha.24. An existing alpha.23
  server needs to be drained before its database migrates from schema 9 to 14.

## v0.1.0-alpha.11

- Turn sandbox internet access on or off on a running server after an owner's
  passkey approval. The controller confirms the firewall state and keeps retrying
  the close after a change it could not confirm. The public AWS setup pairs this
  with runtime v0.1.0-alpha.23 and
  a Console that accepts `managed_guest_egress`.
- Set sandbox limits and disks from the chosen server's hardware when
  `scale_with_hardware` is set, and allow longer for bare metal setup.
- Removal no longer waits on an unrelated network that uses the server's address
  range, once AWS confirms that the server's own recorded network is gone and the
  controller's records prove that every apply finished. Without both, the check stays inconclusive and names what it found. The cleanup
  command always asks: rerun it with `--unrelated-vpc` to confirm that a network with
  the same range belongs to something else.
- Report what the last removal check found, which request it answers, and when the
  next one runs, in the controller's readiness report.
- Keep checking, and report what is left, when resources remain that Terraform no
  longer tracks.

## v0.1.0-alpha.10

- Carry owner-approved upgrades to the host together with their signed release
  statements. Guided setup can install the release public keys that the host
  uses to verify them.
- Report the host updater's own replacement and accept the next upgrade once
  that result is final.

## v0.1.0-alpha.9

- Relay the runtime's disk-release confirmations to Console after it asks for
  them. New guided servers release a finished sandbox's disk once any owed
  backup is complete.
- Verify owner passkey approval before queueing a host upgrade.
- Resume interrupted AWS controller cleanup, show its progress and run its
  read-only checks concurrently.

## v0.1.0-alpha.8

- Report the runtime's measured default-profile capacity and remaining resources
  after Console acknowledges `hosted.capacity.v1`. Continue to send legacy
  inventory when Console or the runtime lacks support.
- Carry the reviewed guided sandbox ceiling through deployment and host enrollment.

## v0.1.0-alpha.3

- Hosted enrollment now requires a provisioned per-host Ed25519 authority key at
  `/etc/pilot/hosted-enrollment.json.authority.der`. Pin the public key to the
  enrollment before starting Pilot. Follow the
  [provisioning](docs/hosted-enrollment.md#provision-the-host-authority-key) and
  [rotation](docs/hosted-enrollment.md#rotate-or-remove-the-key) steps.
- The console counterpart is [Lasdw6/pprplanes PR #16](https://github.com/Lasdw6/pprplanes/pull/16).
  Roll out the authorizer first, then the gateway, then migrations 016 and 017,
  then Pilot clients.
- For hosted mode, pair Pilot with a runtime that implements the pinned hosted
  v1 contract, including lifecycle operations, signer-set installation, durable
  revocation, and delete receipts. [Runtime contract pin](contracts/pilot-protocol/v1/runtime-pin.json)
- `pilot --version` reports the full prerelease version. The `pilot version`
  command reports the same version.
