# Real runtime replies

Unchanged `GET /v0/healthz` replies, one folder for each runtime build. The test
`real_runtime_replies_reach_the_console` reads every folder, so that a field a
new runtime adds cannot stop the Console's recovery report unnoticed.

For each runtime release, run it with sleep enabled and save two replies:

- `health.json` without backups.
- `health-with-backup.json` with `PP_BACKUP_BUCKET` set.

Do not write these files by hand. If the test fails on a new folder, either add
the new field to the contract on both sides, or to the list in the test.

| Folder | Runtime | Source |
| --- | --- | --- |
| `v0.1.0-alpha.27` | commit `7eafa71e`, `paperplanes` SHA-256 `be37bac62cdaae7a603b24449c3598b551335de3ed22dbe407c259b92e63c1c8` | Released program in a VM with real Firecracker sandboxes. The backup address did not answer, so its state is `failed`. |
| `v0.1.0-alpha.28` | commit `7cb48b9e`, `paperplanes` SHA-256 `945c8949c291985ab88dd6653607bab262c39286ef3bcb0b839a98a07f2f8d19` | Released program, installed by Pilot's data center setup in a VM with real Firecracker sandboxes. Same backup address. |
| `commit-b15181f2` | commit `b15181f2`, `paperplanes` SHA-256 `669569b978834ced85efdeae249133565a46786f6529b05df5cbdfc066322a1d` | Unreleased build with the server restart fix, same VM and backup address. |
