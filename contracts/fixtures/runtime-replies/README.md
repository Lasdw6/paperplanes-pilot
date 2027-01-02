# Real runtime replies

Unchanged `GET /v0/healthz` replies, one folder for each runtime build. The test
`real_runtime_replies_reach_the_console` reads every folder, so that a field a
new runtime adds cannot stop the Console's recovery report unnoticed.

For each runtime release, run it with sleep enabled and save three files:

- `health.json` without backups.
- `health-with-backup.json` with `PP_BACKUP_BUCKET` set.
- `hosted.jsonl` with the answers to every hosted operation, capacity and
  features: `method`, `path`, `status` and `response`, one answer of each kind.
  Save them between Pilot and the runtime while a Console uses two servers:
  create, change, list, back up, restore as a copy, move to the other server,
  sleep, wake, drain, revoke and delete. Restart Pilot once while a sandbox
  runs, because the Console confirms a sandbox only after a new connection.
  Leave out the requests, because they hold signed orders. The test
  `recorded_answers_of_every_hosted_operation_reach_the_console` sends each
  answer through the checks that Pilot uses for the Console. It fails when the
  runtime release in `release-pins.capacity.example.json` has no such file.

Do not write these files by hand. If the test fails on a new folder, either add
the new field to the contract on both sides, or to the list in the test.

| Folder | Runtime | Source |
| --- | --- | --- |
| `v0.1.0-alpha.27` | commit `7eafa71e`, `paperplanes` SHA-256 `be37bac62cdaae7a603b24449c3598b551335de3ed22dbe407c259b92e63c1c8` | Released program in a VM with real Firecracker sandboxes. The backup address did not answer, so its state is `failed`. |
| `v0.1.0-alpha.28` | commit `7cb48b9e`, `paperplanes` SHA-256 `945c8949c291985ab88dd6653607bab262c39286ef3bcb0b839a98a07f2f8d19` | Released program, installed by Pilot's data center setup in a VM with real Firecracker sandboxes. Same backup address. `hosted.jsonl` comes from two VMs with working backup storage. |
| `v0.1.0-alpha.31` | commit `215920e1`, `paperplanes` SHA-256 `f118fa1ada308e7e1a45c398177c645fc59907dfb707133efb1759985875d871` | Released program in two VMs with real Firecracker sandboxes and working backup storage (MinIO). The health files come from one of them, with the same backup address that does not answer. |
| `commit-b15181f2` | commit `b15181f2`, `paperplanes` SHA-256 `669569b978834ced85efdeae249133565a46786f6529b05df5cbdfc066322a1d` | Unreleased build with the server restart fix, same VM and backup address. |
