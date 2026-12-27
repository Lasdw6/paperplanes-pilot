# Guided backup cleanup draft

The cleanup release flag is off by default. Leave the Console template offer unset until the pinned runtime and manager pass the local fault tests and live AWS acceptance.

The manager is the only fleet component that can assume the maintenance role. The role can delete backups within the account’s backup folder. The runtime decides which objects are eligible for removal. The role can list and read that namespace and update its coordination object. Runtime servers retain their existing backup access.

The manager obtains a Console lease, previews seven-day retention, audits candidate counts and bytes, and gives the same preview to the runtime for apply. Preview and apply share a 30-minute deadline. Runtime lock batches are at most 60 seconds. Reports contain counts, bytes and fixed outcome codes. An expired Console lease allows a future run to try acquiring the runtime lock. Removing a stuck registration requires the runtime’s fencing proof.

Cleanup pauses on a bucket with S3 Versioning enabled or suspended. S3 retains object versions after an ordinary delete in those buckets, so the runtime cannot report reclaimed space. Sandbox backups remain available.

The build reads the pinned runtime release’s SHA256SUMS, checks the checksum of the Linux Paperplanes binary, then includes that binary in the manager bundle. The manager checks the binary again during bootstrap. Update the pin in both repositories when the reviewed runtime commit is published.

The runtime’s S3 gateway endpoint has no separate endpoint policy. The runtime’s IAM policy and permissions boundary limit it to the account’s backup namespace and grant list, read, and write access. The maintenance role handles deletion.
