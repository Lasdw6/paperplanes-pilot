# Install Pilot on Ubuntu 24.04

Use an x86-64 Ubuntu 24.04 host with outbound access to the console gateway. Pilot v0.1.0-alpha.1 targets the Phase 1 runtime API v0 with scoped tokens and capacity errors. Install the [compatible runtime revision a8f82bf](https://github.com/Lasdw6/Paperplanes/tree/a8f82bff72cde39ed0ecba5dce025278892cac55). Keep the runtime on loopback when both services share a host.

## Download and verify the Pilot release

Once v0.1.0-alpha.1 is published, download its tarball and checksums from [Pilot Releases](https://github.com/Lasdw6/paperplanes-pilot/releases). Install a recent [GitHub CLI](https://github.com/cli/cli/blob/trunk/docs/install_linux.md) with the attestation command and authenticate it with [gh auth login](https://cli.github.com/manual/gh_auth_login).

```sh
set -eu
umask 077
mkdir -p "$HOME/pilot-install"
chmod 700 "$HOME/pilot-install"
cd "$HOME/pilot-install"
sudo apt-get update
sudo apt-get install -y unzip openssl curl

version=v0.1.0-alpha.1
repo=Lasdw6/paperplanes-pilot
archive=pilot-linux-x86_64.tar.gz
gh release download "$version" --repo "$repo" --pattern "$archive" --pattern SHA256SUMS
sha256sum --check SHA256SUMS
gh attestation verify "$archive" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$version"
tar -xzf "$archive"
sudo install -m 0755 pilot-linux-x86_64/pilot /usr/local/bin/pilot
sudo install -m 0644 pilot-linux-x86_64/pilot.service /etc/systemd/system/pilot.service
/usr/local/bin/pilot version
```

## Install the enrollment bundle

Sign in to the Paperplanes console and open **Settings → Connections → Pilots**. Enter a name for this host and select **Create Pilot and download bundle**. Copy the downloaded `pilot-<id>.zip` to the private staging directory on the host as `pilot-enrollment.zip`. It contains the Pilot's private key.

From the staging directory, extract the enrollment files and install them for the service account.

```sh
umask 077
unzip -q pilot-enrollment.zip -d enrollment
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin pilot
sudo install -d -m 0750 -o root -g pilot /etc/pilot
sudo install -d -m 0700 -o pilot -g pilot /var/lib/pilot
for file in pilot.toml console-ca.pem pilot-client-ca.pem pilot-client.pem pilot-client.key; do
  sudo install -m 0640 -o root -g pilot "enrollment/$file" /etc/pilot/
done
sudoedit /etc/pilot/pilot.toml
```

Keep the bundled account and Pilot IDs, gateway URL, certificate, and CA files. Under `[console]`, replace the existing `renewed_credentials` line with `renewed_credentials = "/var/lib/pilot/client-credentials.pem"` so the service can persist new credentials. Under `[runtime]`, keep `http://127.0.0.1:8080` for a local runtime on port 8080. If the runtime is on another host, use its HTTPS origin.

## Configure the scoped runtime tokens

Use two distinct Phase 1 runtime bearer tokens, one with `operate` scope and one with `admin` scope. If the runtime operator has already issued them, create the environment file on the Pilot host and edit it as root.

```sh
sudo sh -c 'umask 077; touch /etc/pilot/runtime.env'
sudo chown root:root /etc/pilot/runtime.env
sudo chmod 0600 /etc/pilot/runtime.env
sudoedit /etc/pilot/runtime.env
```

Set these variables using the token values. systemd reads the root-owned file before starting the `pilot` service user.

```ini
PILOT_RUNTIME_OPERATE_TOKEN=<operate bearer token>
PILOT_RUNTIME_ADMIN_TOKEN=<admin bearer token>
```

If you are provisioning a new runtime and need both tokens, use this command instead. It writes the raw tokens directly to the environment file and their hashes to a separate file. Pass `/etc/pilot/runtime-token-hashes.json` as `--token-config` when installing the runtime.

```sh
sudo sh -s <<'SH'
set -eu
umask 077
set -C
operate=$(openssl rand -hex 32)
admin=$(openssl rand -hex 32)
operate_hash=$(printf '%s' "$operate" | sha256sum | cut -d ' ' -f 1)
admin_hash=$(printf '%s' "$admin" | sha256sum | cut -d ' ' -f 1)
printf 'PILOT_RUNTIME_OPERATE_TOKEN=%s\nPILOT_RUNTIME_ADMIN_TOKEN=%s\n' \
  "$operate" "$admin" > /etc/pilot/runtime.env
printf '[{"sha256":"%s","scope":"operate"},{"sha256":"%s","scope":"admin"}]\n' \
  "$operate_hash" "$admin_hash" > /etc/pilot/runtime-token-hashes.json
SH
```

## Enable lifecycle operations and provision delete approvals

In **Settings → Connections → Pilots**, select **Register approval passkey** in the browser you will use for approvals. Follow the passkey prompt and copy the `[[policy.approval_keys]]` block displayed by the console. The authenticator holds the signing key.

Run `sudoedit /etc/pilot/pilot.toml` to update the existing `[policy]` section. This example enables lifecycle operations on a runtime with the `agent` profile. Set `allowed_profiles` to the profile IDs installed on the host.

```toml
[policy]
allowed_ops = [
  "runtime.health",
  "runtime.sandboxes.list",
  "runtime.sandboxes.get",
  "runtime.profiles.list",
  "runtime.sandboxes.create",
  "runtime.sandboxes.pause",
  "runtime.sandboxes.resume",
  "runtime.sandboxes.delete",
  "pilot.info",
]
requests_per_minute = 60
max_concurrent_sandboxes = 2
allowed_profiles = ["agent"]
replay_journal = "/var/lib/pilot/used-approvals.log"
approval_key_state = "/var/lib/pilot/approval-keys.json"
approval_rp_id = "console.example.com"
approval_origins = ["https://console.example.com"]
attestation_policy = "hardware"
```

Set `approval_rp_id` to the console's WebAuthn RP ID and enter the exact HTTPS origin you trust in `approval_origins`. Source these values from your console deployment. Remove legacy browser-managed WebAuthn and Ed25519 entries when upgrading. Keep independently managed Ed25519 CLI signing keys. The CLI signer is the high-assurance option for independently reviewing and signing the actual approval payload.

### Register a passkey on the Pilot host

1. For a running installation, stop `pilot.service`. Run `sudo -u pilot pilot approval-key challenge` on the host.
2. In **Settings → Connections → Pilots**, select **Register approval passkey**. Paste the challenge line and complete user verification on the authenticator you intend to enroll. Download `paperplanes-passkey-registration.json`.
3. Copy the registration file to the host and run the commands below from the staging directory. Pilot verifies the raw response against the challenge and its local WebAuthn policy. The challenge expires in 15 minutes and each add attempt consumes it.

```sh
sudo install -m 0600 -o pilot -g pilot paperplanes-passkey-registration.json /var/lib/pilot/registration.json
sudo -u pilot pilot approval-key add --registration /var/lib/pilot/registration.json
sudo -u pilot pilot check-config --config /etc/pilot/pilot.toml
# New enrollment only
sudo -u pilot pilot init-state --config /etc/pilot/pilot.toml
```

Preserve `/var/lib/pilot` across upgrades and restarts. The CLI records each key change in the configured audit file or, by default, in `/var/lib/pilot/approval-keys.json.audit.jsonl`.

`hardware` is the default. It requires a verified `packed`, `tpm`, or `android-key` attestation rooted in a trusted authenticator CA. Use a hardware key that supports WebAuthn user verification, such as a YubiKey configured with a FIDO2 PIN. Pilot embeds the Yubico FIDO roots shipped in `attestation-roots.pem`. To customize trust, copy the shipped PEM file into `/etc/pilot` and add or replace roots with independently verified authenticator root certificates, for example from signed FIDO Metadata Service entries. Set `attestation_roots = "/etc/pilot/attestation-roots.pem"` to use that file as the entire trust list. Review and update it locally as device trust changes. Pilot uses the local list offline. [FIDO Metadata Service](https://fidoalliance.org/metadata/), [Yubico attestation roots](https://developers.yubico.com/PKI/yubico-ca-certs.txt)

`any` permits registrations without manufacturer-backed attestation, including none and valid self-attestation. Synced platform passkeys such as iCloud Keychain and Google Password Manager usually return no attestation and require `any`. The CLI prints and audits a trust-on-first-use warning for each enrollment in this mode. Use a console you trust while registering or rotating the credential.

## Start and verify

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now pilot.service
sudo systemctl status pilot.service --no-pager
sudo journalctl -u pilot.service -n 50 --no-pager
```

Look for `console session established` in the journal. In **Settings → Connections → Pilots**, select **Refresh status** and check that the named Pilot shows **Connected**, its version, and a recent heartbeat. From **Fleet**, select **Create sandbox**, choose the Pilot and a permitted profile, and approve the request. The new sandbox shows **Paperplanes self-hosted** as its provider. To delete it, open its row and complete the passkey verification prompt in the browser where you registered the credential.

If the console stays disconnected, check the service journal, confirm the gateway hostname and port in `pilot.toml` are reachable from the host, and check the host clock. If the console connects but fleet operations fail, check that the runtime is running at the configured URL and that it loaded both token hashes. The loopback health check is `curl --fail http://127.0.0.1:8080/v0/healthz`.

To rotate a passkey, stop Pilot, enroll the replacement, and restart the service to verify approvals with it. After retiring the old credential, stop the service and run `sudo -u pilot pilot approval-key remove --credential-id <old-credential-id>` using the old export's `credential_id`, then restart the service. For lost journal recovery or certificate expiry, see the [threat model](threat-model.md).

## Build locally in WSL Debian

From a checkout of the Pilot repository on WSL Debian or Ubuntu 24.04, use Rust stable and the musl toolchain. The binary is built without a shared-library dependency.

```sh
sudo apt-get update
sudo apt-get install -y build-essential musl-tools
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release -p pilot --target x86_64-unknown-linux-musl
target/x86_64-unknown-linux-musl/release/pilot version
```
