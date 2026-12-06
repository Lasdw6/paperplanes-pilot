# Install Pilot on Ubuntu 24.04

Use an x86-64 Ubuntu 24.04 host with systemd and outbound access to the console gateway. Install the compatible [Paperplanes runtime](https://github.com/Lasdw6/Paperplanes/releases) and issue distinct `operate` and `admin` tokens. Keep the runtime on loopback when both services share a host.

Pilot release operators can follow the [release reliability checklist](reliability/README.md) to validate a staged candidate.

If this host will serve the hosted sandbox API, prepare the independently verified trust bundle and enable the runtime's data listener before running setup. [Hosted runtime enrollment](hosted-enrollment.md)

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

If the Pilot host has no GitHub CLI credentials, run the download, checksum and attestation commands on your workstation. Capture the digest of the attested archive with `sha256sum "$archive"`. On the Pilot host, run the following as one Bash block from a private staging directory. It downloads the same pinned archive and verifies it before unpacking it.

```bash
(
set -euo pipefail
umask 077
version='REPLACE_WITH_RELEASE_TAG'
archive=pilot-linux-x86_64.tar.gz
verified_sha256='REPLACE_WITH_VERIFIED_SHA256'
curl --fail --silent --show-error --location --proto '=https' \
  "https://github.com/Lasdw6/paperplanes-pilot/releases/download/$version/$archive" -o "$archive"
printf '%s  %s\n' "$verified_sha256" "$archive" | sha256sum --strict --check
tar -xzf "$archive"
sudo install -m 0755 pilot-linux-x86_64/pilot /usr/local/bin/pilot
)
```

## 2. Enroll and start Pilot

In the Paperplanes console, go to **Settings â†’ Connections â†’ Self-hosted fleet**, name the Pilot, and select **Create Pilot and download bundle**. Transfer the ZIP to the host's private staging directory. It contains a private key.

```sh
sudo pilot setup --bundle pilot-enrollment.zip
```

Before writing anything, setup displays the effective gateway URL, TLS trust source, WebAuthn relying party ID, and allowed browser origins. The hosted defaults are \`wss://pilot.paperplanes.sh/v0\`, WebPKI verification with the system trust store, RP ID \`console.paperplanes.sh\`, and origin \`https://console.paperplanes.sh\`. Setup warns when bundle values differ and shows both values. The ZIP supplies the Pilot client certificate and key, the per-account client CA for renewals, and the identity, which must match the certificate's URI SAN. Any bundled policy is shown as a suggestion.

Setup installs root-controlled configuration and credentials, provisions the replay journal, then enables and starts \`pilot.service\`. It reads runtime tokens at hidden prompts. For automation, pipe the operate and admin tokens in that order, one per line, and pass \`--tokens-stdin\`. This flag requires redirected input. Use \`--runtime-url\` for a different literal loopback or HTTPS runtime origin.

### Opt in to additional operations

The default policy enables health, sandbox list and get, profile list, and Pilot info. For interactive setup, enter the exact additional operation names when prompted. If you choose create, also enter the allowed create profiles and a positive sandbox limit. Setup displays all selected operations, profiles, and limits before asking for confirmation. Press Enter for read-only access or pass \`--read-only\` to skip the selection prompt.

For non-interactive setup, use \`--allow-ops\` with exact operation names. The following example grants create, pause, resume, and human-approved delete. It allows the \`agent\` profile for create and caps active sandboxes at two.

\`\`\`sh
sudo pilot setup --bundle pilot-enrollment.zip --tokens-stdin \
  --allow-ops runtime.sandboxes.create,runtime.sandboxes.pause,runtime.sandboxes.resume,runtime.sandboxes.delete \
  --allow-profiles agent --max-sandboxes 2 < /path/to/private-runtime-tokens
\`\`\`

Create requires both \`--allow-profiles\` and \`--max-sandboxes\`. Exec and file access each require an explicit grant (\`runtime.sandboxes.exec\`, \`runtime.sandboxes.files.read\`, or \`runtime.sandboxes.files.write\`). A delete always requires a fresh human approval.

### Self-hosted consoles and local tests

Set the trust values explicitly when enrolling against a self-hosted or local console. Take the server CA PEM from a trusted local source. Repeat \`--webauthn-origin\` for each allowed browser origin. Pass \`--console-ca\` for a private server CA. It replaces the system trust store for the console connection.

\`\`\`sh
sudo pilot setup --bundle pilot-enrollment.zip --tokens-stdin \
  --console-url wss://127.0.0.1:8443/v0 --console-ca ./local-console-ca.pem \
  --webauthn-rp-id localhost --webauthn-origin https://localhost:3000 \
  < /path/to/private-runtime-tokens
\`\`\`

Setup uses the bundle's client CA separately for certificate renewal. Re-running setup for the same enrollment preserves the installed config, tokens, keys, and journal. For an older installation, review the local console trust and operation grants in \`/etc/pilot/pilot.toml\`.

## 3. Enroll a passkey while Pilot runs

Run `sudo -u pilot pilot approval-key challenge`, paste the challenge into **Register approval passkey** in the Pilot's console settings, and complete user verification. Transfer the downloaded JSON to the host within 15 minutes and import it.

```sh
sudo install -m 0600 -o pilot -g pilot paperplanes-passkey-registration.json /var/lib/pilot/registration.json
sudo -u pilot pilot approval-key add --registration /var/lib/pilot/registration.json
sudo pilot status
```

The default `hardware` policy requires a trusted authenticator with user verification, such as a supported YubiKey with a FIDO2 PIN. For synced passkeys that provide no attestation, explicitly choose `--allow-unattested-passkeys` at setup. Pilot prints and audits a trust-on-first-use warning for each such enrollment. See the [threat model](threat-model.md) for authenticator roots and the independent Ed25519 CLI signer.

To change an existing installation after deciding to accept unattested passkeys, set `attestation_policy = "any"` under `[policy]` in `/etc/pilot/pilot.toml`, restart `pilot.service`, and issue a fresh registration challenge. Rerunning setup preserves the installed policy.

Run approval-key commands as the Pilot service user so it owns and can read the state and lock. Rotate by enrolling a replacement and then running `sudo -u pilot pilot approval-key remove --credential-id <old-id>` using the old registration's `credential_id`. The service stays running. Preserve `/var/lib/pilot` across upgrades and follow the [recovery procedure](threat-model.md#certificate-renewal-and-recovery) if credentials expire.

## 4. Verify Pilot

`sudo pilot status` shows the console connection, runtime reachability, active certificate expiry, passkey policy, key fingerprints, and replay journal health. In **Fleet â†’ Create sandbox**, choose the newly connected Pilot and an allowed profile, then approve with the enrolled passkey. Verify the new sandbox by running a command through the runtime. Human approval is required for each delete.

To exercise early certificate renewal, run `sudo pilot renew --now` while connected and check the expiry with `sudo pilot status`. If startup or the connection fails, inspect `sudo journalctl -u pilot.service -n 50 --no-pager`.
