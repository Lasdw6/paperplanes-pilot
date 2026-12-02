# Install Pilot on Ubuntu 24.04

Use an x86-64 Ubuntu 24.04 host with systemd and outbound access to the console gateway. Install the compatible [Paperplanes runtime](https://github.com/Lasdw6/paperplanes-runtime/releases) and issue distinct `operate` and `admin` tokens. Keep the runtime on loopback when both services share a host.

## 1. Verify and install the Pilot binary

From a private staging directory, download a [Pilot release](https://github.com/Lasdw6/paperplanes-pilot/releases) that includes `pilot setup` and its checksums. Use an authenticated [GitHub CLI](https://cli.github.com/manual/gh_auth_login). Set `version` to the release tag.

```sh
set -eu
umask 077
version='REPLACE_WITH_RELEASE_TAG'
repo=Lasdw6/paperplanes-pilot
archive=pilot-linux-x86_64.tar.gz
gh release download "$version" --repo "$repo" --pattern "$archive" --pattern SHA256SUMS
sha256sum --check SHA256SUMS
gh attestation verify "$archive" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$version"
tar -xzf "$archive"
sudo install -m 0755 pilot-linux-x86_64/pilot /usr/local/bin/pilot
```

## 2. Enroll and start Pilot

In the Paperplanes console, go to **Settings → Connections → Self-hosted fleet**, name the Pilot, and select **Create Pilot and download bundle**. Transfer the ZIP to the host's private staging directory. It contains a private key.

```sh
sudo pilot setup --bundle pilot-enrollment.zip
```

Setup installs root-controlled configuration and credentials, provisions the replay journal, and enables and starts `pilot.service`. It prompts for tokens with input hidden. For automation, add `--tokens-stdin` and pipe the operate and admin tokens in that order, one per line. For a bundle without `pilot.toml`, also pass `--gateway-url wss://gateway.example.com/pilot` and `--approval-origin https://console.example.com`, or enter them at the prompts. Use `--approval-origin` with older configs that omit it and `--approval-rp-id` when the RP ID differs from the browser origin's host.

The current console bundle enables create, pause, resume, and human-approved delete for the `agent` profile, with a two-sandbox cap. Add `--read-only` to keep inventory access only. With an older bundle, choose lifecycle access at the prompt or pass `--allow-lifecycle --profile agent --max-sandboxes 2`. Repeat `--profile` for each allowed profile. Use `--runtime-url` for a different literal loopback or HTTPS runtime origin. Re-running setup for the same enrollment preserves the installed config, tokens, keys, and journal.

## 3. Enroll a passkey while Pilot runs

Run `sudo -u pilot pilot approval-key challenge`, paste the challenge into **Register approval passkey** in the Pilot's console settings, and complete user verification. Transfer the downloaded JSON to the host within 15 minutes and import it.

```sh
sudo install -m 0600 -o pilot -g pilot paperplanes-passkey-registration.json /var/lib/pilot/registration.json
sudo -u pilot pilot approval-key add --registration /var/lib/pilot/registration.json
sudo pilot status
```

The default `hardware` policy requires a trusted authenticator with user verification, such as a supported YubiKey with a FIDO2 PIN. For synced passkeys that provide no attestation, explicitly choose `--allow-unattested-passkeys` at setup. Pilot prints and audits a trust-on-first-use warning for each such enrollment. See the [threat model](threat-model.md) for authenticator roots and the independent Ed25519 CLI signer.

Rotate by enrolling a replacement and then running `sudo -u pilot pilot approval-key remove --credential-id <old-id>` using the old registration's `credential_id`. The service stays running. Preserve `/var/lib/pilot` across upgrades and follow the [recovery procedure](threat-model.md#certificate-renewal-and-recovery) if credentials expire.

## 4. Verify the first sandbox

`sudo pilot status` shows the console connection, runtime reachability, active certificate expiry, passkey policy, key fingerprints, and replay journal health. In **Fleet → Create sandbox**, choose the newly connected Pilot and an allowed profile, then approve with the enrolled passkey. Verify the new sandbox by running a command through the runtime. Human approval is required for each delete.

To exercise early certificate renewal, run `sudo pilot renew --now` while connected and check the expiry with `sudo pilot status`. If startup or the connection fails, inspect `sudo journalctl -u pilot.service -n 50 --no-pager`.
