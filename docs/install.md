# Install Pilot on Ubuntu 24.04

Use an x86-64 Ubuntu 24.04 host with a Phase 1 Paperplanes runtime and outbound access to the console gateway. Keep the runtime on loopback when both services share a host.

## Download the Pilot package

Sign in to GitHub and open a successful **CI** run for the Pilot commit you want to install. For a pre-release test, use the CI run linked from the pull request. Download the `pilot-linux-x86_64` artifact from the run's **Artifacts** section. The `static-linux` job builds the binary with `cargo build --locked --release -p pilot --target x86_64-unknown-linux-musl`, verifies it is statically linked, and packages it with the systemd unit and checksums. [Paperplanes Pilot CI](https://github.com/Lasdw6/paperplanes-pilot/actions/workflows/ci.yml)

On the host, create a private staging directory. Copy the downloaded `pilot-linux-x86_64.zip` into it using SSH or another authenticated transfer.

```sh
umask 077
mkdir -p "$HOME/pilot-install"
chmod 700 "$HOME/pilot-install"
cd "$HOME/pilot-install"
sudo apt-get update
sudo apt-get install -y unzip openssl curl
```

Extract and install the package.

```sh
unzip -q pilot-linux-x86_64.zip
tar -xzf pilot-linux-x86_64.tar.gz
(cd pilot-linux-x86_64 && sha256sum --check SHA256SUMS) &&
  sudo install -m 0755 pilot-linux-x86_64/pilot /usr/local/bin/pilot &&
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
```

Append the console's passkey block at the end of `pilot.toml`. Keep the block's `credential_id`, `public_key_cose`, `rp_id`, and `origins` as copied. If you are upgrading an earlier Pilot, remove any legacy Ed25519 keys that were previously generated by the console browser. Retain CLI signing keys managed outside the console.

Validate the config. Run `init-state` once for this new delete-enabled enrollment. Preserve `/var/lib/pilot` across upgrades and restarts.

```sh
sudo -u pilot /usr/local/bin/pilot check-config --config /etc/pilot/pilot.toml
sudo -u pilot /usr/local/bin/pilot init-state --config /etc/pilot/pilot.toml
```

## Start and verify

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now pilot.service
sudo systemctl status pilot.service --no-pager
sudo journalctl -u pilot.service -n 50 --no-pager
```

Look for `console session established` in the journal. In **Settings → Connections → Pilots**, select **Refresh status** and check that the named Pilot shows **Connected**, its version, and a recent heartbeat. From **Fleet**, select **Create sandbox**, choose the Pilot and a permitted profile, and approve the request. The new sandbox shows **Paperplanes self-hosted** as its provider. To delete it, open its row and complete the passkey verification prompt in the browser where you registered the credential.

If the console stays disconnected, check the service journal, confirm the gateway hostname and port in `pilot.toml` are reachable from the host, and check the host clock. If the console connects but fleet operations fail, check that the runtime is running at the configured URL and that it loaded both token hashes. The loopback health check is `curl --fail http://127.0.0.1:8080/v0/healthz`.

To rotate a passkey, register the replacement, add its TOML block, restart Pilot, and switch to the new credential. Remove the retiring block after its approvals expire, then restart Pilot again. For lost journal recovery or certificate expiry, see the [threat model](threat-model.md).

## Build locally in WSL Debian

From a checkout of the Pilot repository on WSL Debian or Ubuntu 24.04, use Rust stable and the musl toolchain. The binary is built without a shared-library dependency.

```sh
sudo apt-get update
sudo apt-get install -y build-essential musl-tools
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release -p pilot --target x86_64-unknown-linux-musl
target/x86_64-unknown-linux-musl/release/pilot version
```
