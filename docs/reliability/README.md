# Pilot release reliability checklist

1. Tag the candidate on the reviewed commit. The release workflow builds, attests, and stages the exact Pilot archive and checksums in a GitHub draft.
2. Download the draft archive and checksum file with `gh release download VERSION` and verify the attestation before installing the candidate using the [Pilot install guide](../install.md). Enroll a dedicated test Pilot and record the archive and installed binary SHA-256.
3. Run the [runtime reliability checklist](https://github.com/Lasdw6/Paperplanes/blob/main/docs/reliability/README.md) with this Pilot and the tested runtime. Collect the Pilot restart and gateway partition evidence alongside the data-plane results. Link any failures to their issues and record the owner's release decision when required.
4. From the runtime checkout, generate the runtime and Pilot reports in one `bench/reliability/report.mjs` invocation with the same soak report, raw exec events, lease report, release metadata, and any fault or fleet evidence. Use the runtime version for `--version` and this checkout's `docs/reliability` directory for `--pilot-output-dir`. The generator reads the Pilot version from the shared metadata. Link the canonical runtime evidence and metadata from the report and submit `docs/reliability/VERSION.md` in a PR.
5. Once the report reaches `main`, dispatch the Release workflow with the version. It verifies the report against the tag and the staged archive checksum, attaches the report, and publishes the draft.

For the alpha.4 follow-up, test the runtime build with the warm-admission fix.
Use both the runner API route and the fixture's independent loopback path.
Keep the automatic package guard active on the runner and fixture through the
final checkpoint. Record the build hashes, the pressure window, the admitted
and rejected creates, and any host telemetry retries or gaps. Preserve the
original alpha.4 report alongside the repeat evidence.
