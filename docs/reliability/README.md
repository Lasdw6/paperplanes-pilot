# Pilot release reliability checklist

1. Tag the candidate on the reviewed commit. The release workflow builds, attests, and stages the exact Pilot archive and checksums in a GitHub draft.
2. Download the draft archive and checksum file with `gh release download VERSION` and verify the attestation before installing the candidate using the [Pilot install guide](../install.md). Enroll a dedicated test Pilot and record the archive and installed binary SHA-256.
3. Run the [runtime reliability checklist](https://github.com/Lasdw6/Paperplanes/blob/main/docs/reliability/README.md) with this Pilot and the tested runtime. Collect the Pilot restart and gateway partition evidence alongside the data-plane results. Link any failures to their issues and record the owner's release decision when required.
4. From the runtime checkout, use `bench/reliability/report.mjs --component pilot --version VERSION` with the measured soak and lease reports and metadata. Put the output at `docs/reliability/VERSION.md` in this repo and submit it in a PR.
5. Once the report reaches `main`, dispatch the Release workflow with the version. It verifies the report against the tag and the staged archive checksum, attaches the report, and publishes the draft.
