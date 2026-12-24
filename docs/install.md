# Install Pilot on Ubuntu 24.04

Use an x86-64 Ubuntu 24.04 host with systemd and outbound access to the console gateway. Install [Paperplanes runtime v0.1.0-alpha.20](https://github.com/Lasdw6/Paperplanes/blob/main/docs/install.md) and issue distinct `operate` and `admin` tokens. Keep the runtime on loopback when both services share a host.

Pilot release operators can follow the [release reliability checklist](reliability/README.md) to validate a staged candidate.

If this host will serve the hosted sandbox API, prepare the independently verified trust bundle and enable the runtime's data listener before running setup. [Hosted runtime enrollment](hosted-enrollment.md)

## 1. Verify and install the Pilot binary

From a private staging directory, download the published
[Pilot v0.1.0-alpha.10 release](https://github.com/Lasdw6/paperplanes-pilot/releases/tag/v0.1.0-alpha.10)
with an authenticated [GitHub CLI](https://cli.github.com/manual/gh_auth_login).
Pilot v0.1.0-alpha.10 pairs with
[runtime v0.1.0-alpha.20](https://github.com/Lasdw6/Paperplanes/releases/tag/v0.1.0-alpha.20).

```sh
set -eu
umask 077
version='v0.1.0-alpha.10'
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
version='v0.1.0-alpha.10'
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

In **Settings**, expand **Self-hosted fleet**. Name the Pilot and select **Create Pilot and download bundle**. Transfer `pilot-<pilot-id>.zip` to a private staging directory on the host. The ZIP contains a private key. Replace `<pilot-id>` below with the ID in your downloaded filename.

### Choose permissions and a passkey before setup

The defaults connect Pilot in **read-only** mode. Fleet hides **Create sandbox** when no connected manual Pilot grants create access and the hosted API is disabled. For lifecycle access, the command below adds create, pause, resume and delete to the default inventory permissions. It limits creation to the `agent` profile and caps active sandboxes at two. Each delete requires fresh human approval.

The default `hardware` policy requires an attested hardware authenticator trusted by Pilot, with user verification, such as a supported YubiKey with a FIDO2 PIN. Have it ready before setup.

For development or alpha testing with a synced passkey, you can explicitly add `--allow-unattested-passkeys` to the first setup command. This allows trust on first use for unattested credentials. Pilot cannot verify their hardware origin, so a compromised console could substitute a software credential during registration. See the [threat model](threat-model.md).

With `--allow-unattested-passkeys`, setup sets `attestation_policy = "any"`. In step 3, `pilot approval-key add` prints the trust-on-first-use warning to standard error after a successful import under this policy. Pilot also records it in the audit log for the key addition. Setup, service startup and challenge generation do not emit this warning.

```sh
sudo pilot setup --bundle 'pilot-<pilot-id>.zip' \
  --allow-ops runtime.sandboxes.create,runtime.sandboxes.pause,runtime.sandboxes.resume,runtime.sandboxes.delete \
  --allow-profiles agent --max-sandboxes 2
```

Review the gateway, TLS trust, WebAuthn relying party ID, browser origins and policy. The hosted defaults are `wss://pilot.paperplanes.sh/v0`, system trust roots, `console.paperplanes.sh` and `https://console.paperplanes.sh`. Setup warns about differences from the bundle. It checks the identity against the certificate URI SAN and uses the account CA for client certificate renewal. Bundled permissions are suggestions.

Enter the runtime's operate and admin tokens at the hidden prompts. For automation, add `--tokens-stdin` and redirect those tokens in that order, one per line. Use `--runtime-url` for a different literal loopback or HTTPS runtime origin. Setup installs root-controlled configuration and credentials, provisions the replay journal and starts `pilot.service`.

For read-only access, replace all three grant flags with `--read-only`. Without grant flags, interactive setup lets you select operations or press Enter for read-only access. Create requires both `--allow-profiles` and `--max-sandboxes`. Exec and file access require separate grants (`runtime.sandboxes.exec`, `runtime.sandboxes.files.read` or `runtime.sandboxes.files.write`).

### Change an existing installation

Rerunning setup for the same enrollment preserves the installed policy, credentials and journal.

#### Opt in to additional operations

To enable lifecycle access on a read-only Pilot, run `sudoedit /etc/pilot/pilot.toml`. Under the existing `[policy]` section, update these three keys in place. Keep the other settings, including the approval key and journal paths. The example retains the default inventory permissions.

```toml
allowed_ops = [
  "runtime.health", "runtime.sandboxes.list", "runtime.sandboxes.get",
  "runtime.profiles.list", "pilot.info", "runtime.sandboxes.create",
  "runtime.sandboxes.pause", "runtime.sandboxes.resume", "runtime.sandboxes.delete",
]
allowed_profiles = ["agent"]
max_concurrent_sandboxes = 2
```

If you accept the development tradeoff above, set `attestation_policy = "any"` in the same section. Validate the configuration as the service user before restarting. Preserve the existing replay journal in `/var/lib/pilot`.

```sh
sudo -u pilot pilot check-config && sudo systemctl restart pilot.service
sudo pilot status
```

After a passkey policy change, use a fresh registration challenge in step 3.

### Self-hosted consoles and local tests

On first setup, supply the local trust values explicitly. Obtain the server CA PEM from a trusted local source. `--console-ca` replaces the system trust store for the console connection. Repeat `--webauthn-origin` for each allowed browser origin. This example uses read-only access.

```sh
sudo pilot setup --bundle 'pilot-<pilot-id>.zip' --tokens-stdin --read-only \
  --console-url wss://127.0.0.1:8443/v0 --console-ca ./local-console-ca.pem \
  --webauthn-rp-id localhost --webauthn-origin https://localhost:3000 \
  < /path/to/private-runtime-tokens
```

## 3. Enroll a passkey while Pilot runs

Run `sudo -u pilot pilot approval-key challenge`, select the matching Pilot under **Settings → Self-hosted fleet**, paste the challenge, select **Register approval passkey** and complete user verification. Transfer the downloaded JSON to the host within 15 minutes and import it.

```sh
sudo install -m 0600 -o pilot -g pilot paperplanes-passkey-registration.json /var/lib/pilot/registration.json
sudo -u pilot pilot approval-key add --registration /var/lib/pilot/registration.json
sudo pilot status
```

Run approval-key commands as the Pilot service user so it owns and can read the state and lock. Rotate by enrolling a replacement and then running `sudo -u pilot pilot approval-key remove --credential-id <old-id>` using the old registration's `credential_id`. The service stays running. Preserve `/var/lib/pilot` across upgrades and follow the [recovery procedure](threat-model.md#certificate-renewal-and-recovery) if credentials expire.

## 4. Verify Pilot

`sudo pilot status` shows the console connection, runtime reachability, active certificate expiry, passkey policy, key fingerprints, and replay journal health. If you enabled lifecycle access, open **Fleet → Create sandbox**, choose the newly connected Pilot and an allowed profile, then approve with the enrolled passkey. Verify the new sandbox by running a command through the runtime. Human approval is required for each delete.

To exercise early certificate renewal, run `sudo pilot renew --now` while connected and check the expiry with `sudo pilot status`. If startup or the connection fails, inspect `sudo journalctl -u pilot.service -n 50 --no-pager`.

## 5. Revoke an incomplete manual enrollment

Revocation requires an approval passkey registered for that Pilot. In **Settings**, expand **Self-hosted fleet**, select **Revoke** beside the Pilot ID and approve with that passkey. If setup stopped before registration and you still control the host and bundle, finish setup for the same enrollment, complete step 3, then revoke it. If you cannot finish registration or use a registered passkey, contact the console operator with the Pilot ID. Keep the ZIP and keys private. Stopping the service or deleting the ZIP leaves the enrollment active in the console.

When retiring the host, verify that the enrollment shows **Revoked** before following the [runtime uninstall procedure](https://github.com/Lasdw6/Paperplanes/blob/main/docs/install.md#uninstall-a-host). Rotating the Pilot certificate keeps the enrollment active. Only pass `--enrollment-revoked` to `paperplanes-uninstall` after revocation.
