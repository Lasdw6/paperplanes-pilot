# Guided backup cleanup draft

The cleanup release flag is off by default. Leave the Console template offer unset until the pinned runtime and manager pass the local fault tests and live AWS acceptance.

Only the customer’s own manager can assume the cleanup role. Its read permissions include backup contents under the account’s backup prefix, since S3 requires read access to conditionally delete an object with `If-Match`. The exact delete and read scopes cover manifests, chunks, the three self-test objects under each host, and the cleanup chunk journal. The role can also read and update `coordination.json`, `maintenance/cleanup-started`, `maintenance/cleanup-policy.json`, and `maintenance/cleanup-chunks-v1.json` under that prefix. Runtime servers retain their existing backup access.

The manager obtains a Console lease and audits the preview before apply. Tiered retention keeps every snapshot in the last two hours, the latest per UTC hour through 24 hours, and the latest per UTC day through seven days. The latest live snapshot and pinned restore sources remain protected. Preview and apply share a 30-minute deadline. Runtime lock batches are at most 60 seconds. Reports contain counts, bytes and fixed outcome codes. An expired Console lease allows a future run to try acquiring the runtime lock. Removing a stuck registration requires the runtime’s fencing proof.

Cleanup stops before it deletes anything when more than half of the stored backups or backup data would go without a normal reason. Two reasons are normal: the sandbox was deleted, or the sandbox keeps a newer backup. So the stop catches unusual deletions. A large normal cleanup, for example after many sandboxes were deleted, goes ahead without approval.

A stopped cleanup keeps its exact preview on the manager. Console receives its digest, the reason and thresholds, candidate and stored counts and bytes, affected sandbox count, and date range. Object names and the preview itself stay on the manager. A passkey decision is bound to the preview digest and verified deployment. Console acknowledges that decision before the manager can launch the apply. A stopped, interrupted or replaced manager keeps the shared bucket paused. Discard starts a read-only preview and leaves cleanup paused until the owner approves the new digest. A preview that would delete a last live snapshot can only be checked again.

Cleanup pauses on a bucket with S3 Versioning enabled or suspended. S3 retains object versions after an ordinary delete in those buckets, so the runtime cannot report reclaimed space. Sandbox backups remain available.

The build reads the pinned runtime release’s SHA256SUMS, checks the checksum of the Linux Paperplanes binary, then includes that binary in the manager bundle. The manager checks the binary again during bootstrap. Update the pin in both repositories when the reviewed runtime commit is published.

The runtime’s S3 gateway endpoint has no separate endpoint policy. The runtime’s IAM policy and permissions boundary limit it to the account’s backup namespace and grant list, read, and write access. The maintenance role handles deletion.
