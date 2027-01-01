# Guided backup cleanup draft

The cleanup release flag is off by default. Leave the Console template offer unset until the pinned runtime and manager pass the local fault tests and live AWS acceptance.

Only the customer’s own manager can assume the cleanup role. Its read permissions include backup contents under the account’s backup prefix, since S3 requires read access to conditionally delete an object with `If-Match`. The exact delete and read scopes cover manifests, chunks, the three self-test objects under each host, and the cleanup chunk journal. The role can also read and update `coordination.json`, `maintenance/cleanup-started`, `maintenance/cleanup-policy.json`, and `maintenance/cleanup-chunks-v1.json` under that prefix. Runtime servers retain their existing backup access.

The manager obtains a Console lease and audits the preview before apply. Tiered retention keeps every snapshot in the last two hours, the latest per UTC hour through 24 hours, and the latest per UTC day through seven days. The latest live snapshot and pinned restore sources remain protected. Preview and apply share a 30-minute deadline. Runtime lock batches are at most 60 seconds. Reports contain counts, bytes and fixed outcome codes. An expired Console lease allows a future run to try acquiring the runtime lock. Removing a stuck registration requires the runtime’s fencing proof.

Cleanup stops before it deletes anything when more than half of the stored backups or backup data would go without a normal reason. Two reasons are normal: the sandbox was deleted, or the sandbox keeps a newer backup. So the stop catches unusual deletions. A large normal cleanup, for example after many sandboxes were deleted, goes ahead without approval.

A stopped cleanup keeps its exact preview on the manager. Console receives its digest, the reason and thresholds, candidate and stored counts and bytes, affected sandbox count, and date range. Object names and the preview itself stay on the manager. A passkey decision is bound to the preview digest and verified deployment. Console acknowledges that decision before the manager can launch the apply. A stopped, interrupted or replaced manager keeps the shared bucket paused. Discard starts a read-only preview and leaves cleanup paused until the owner approves the new digest. A preview that would delete a last live snapshot can only be checked again.

Cleanup pauses on a bucket with S3 Versioning enabled or suspended. S3 retains object versions after an ordinary delete in those buckets, so the runtime cannot report reclaimed space. Sandbox backups remain available.

The build reads the pinned runtime release’s SHA256SUMS, checks the checksum of the Linux Paperplanes binary, then includes that binary in the manager bundle. The manager checks the binary again during bootstrap. Update the pin in both repositories when the reviewed runtime commit is published.

The runtime’s S3 gateway endpoint has no separate endpoint policy. The runtime’s IAM policy and permissions boundary limit it to the account’s backup namespace and grant list, read, and write access. The maintenance role handles deletion.

## Sleeping sandboxes in the same bucket

The release pin `sandbox_sleep_storage` offers the stack setting `SandboxSleepStorage`. Its value, `off` or `on`, is the default of that setting. Without the pin, the template has no such setting. A package can only offer it if the pinned runtime's cleanup program knows sleeping sandboxes, and the build checks that.

The setting only decides whether servers may make new copies. CloudFormation can't know whether it was ever `on`. So every stack that offers the setting has the bucket, the rights and the cleanup role, also with `off`. An empty bucket costs nothing. Changing the setting never adds or removes any of them, and sandboxes in S3 can still wake after `off`.

With `off`, the manager works out the rest:

| What the manager finds | State | A new server |
| --- | --- | --- |
| Sandboxes are left in S3 | `emptying`, `sandboxes_left` | Can wake them |
| S3 can't be listed | `emptying`, `unknown` | Can wake sandboxes from S3 |
| Nothing is in S3, but the settings of the current server can't be read | `emptying`, `unknown` | Gets no storage, unless backups are on |
| Nothing is in S3, but the server was made with the setting on | `emptying`, `server_makes_copies` | Gets no storage, unless backups are on |
| Nothing is in S3, and the server can't make copies | `off` | Gets no storage, unless backups are on |

Don't publish a later package without the pin: an update to it would take the rights away. Don't change `ExistingSandboxBackupBucket` while sandboxes are in S3 either, because servers and cleanup only reach the bucket that it names.

- **Saved memory can contain passwords and keys.** It stays in the customer's bucket. Anyone who can read that bucket can read it.
- Servers can list, read and write, never delete. The cleanup role can list, read and delete `sleep/`.
- The cleanup role has these rights also with backups only. The runtime never removes its mark that a bucket had sleeping sandboxes. If the role lost the rights after that, all cleanup would stop, backups included.
- The daily cleanup runs while the manager has a working server. Without a server, files stay in the bucket until there is one again.
- Before a plan gives a server the switch, the manager checks its cleanup program and asks S3 for each right. It reads and deletes a name that doesn't exist, so nothing in the bucket changes. If something is missing, the plan is refused and says what.

The daily report has a `sleep` part if the package offers the setting:

| Field | Meaning |
| --- | --- |
| `sleep.state` | `on`, `emptying` or `off` |
| `sleep.reason` | Why it is still `emptying` |
| `sleep.sandboxes` | How many sandboxes have files in `sleep/`. Missing if that is not known |
| `reason: sleep_rights_missing` and `missing_rights` | Cleanup stopped because the role lacks `list`, `read` or `delete` |

A cleanup that waits for the owner's approval counts sleeping files apart from backups, in `summary.sleeping`.

A running server keeps the settings that it was made with. The manager refuses a plan that would replace it. Until the runtime can take the switch while it runs, a change only reaches a new server.
