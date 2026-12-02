# Install Pilot on Ubuntu 24.04

Run Pilot on the runtime host. It connects out to the console over mTLS. The runtime's health endpoint is public on the configured runtime origin. Bind the runtime to loopback or configure HTTPS and restricted network access.

Use the static Linux binary for the host architecture, or build the x86-64 binary on Ubuntu 24.04 or WSL Debian with Rust stable and `musl-tools`.

```sh
sudo apt-get update
sudo apt-get install -y build-essential musl-tools
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release -p pilot --target x86_64-unknown-linux-musl
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/pilot /usr/local/bin/pilot
```

Create the service account and directories. Run these commands from the Pilot checkout.

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin pilot
sudo install -d -m 0750 -o root -g pilot /etc/pilot
sudo install -d -m 0700 -o pilot -g pilot /var/lib/pilot
sudo install -m 0640 -o root -g pilot examples/pilot.toml /etc/pilot/pilot.toml
sudo sh -c 'umask 077; touch /etc/pilot/runtime.env'
sudo chown root:root /etc/pilot/runtime.env
sudo chmod 0600 /etc/pilot/runtime.env
```

Set the account and Pilot IDs, console URL, runtime origin, and operation allowlist in `/etc/pilot/pilot.toml`. Install the enrollment client certificate and its key in `/etc/pilot` along with the console TLS CA and the per-account Pilot CA. Give the files owner `root`, group `pilot`, and mode `0640`. Enable renewal with `client_ca_cert` pointing to the per-account CA and `renewed_credentials = "/var/lib/pilot/client-credentials.pem"`. Pilot creates this bundle on first successful renewal and loads it on restart.

As root, edit `/etc/pilot/runtime.env` to set `PILOT_RUNTIME_OPERATE_TOKEN` and `PILOT_RUNTIME_ADMIN_TOKEN` to distinct tokens issued by the runtime with `operate` and `admin` scopes respectively. Keep the environment file owned by root with mode `0600`. systemd reads it before switching to the `pilot` user. Keep both tokens off the console.

Validate configuration and, for a new delete-enabled Pilot, provision its approval journal once. Set `approval_public_keys_hex` and `replay_journal` to the customer's public keys and a path under `/var/lib/pilot` before provisioning.

```sh
sudo -u pilot /usr/local/bin/pilot check-config --config /etc/pilot/pilot.toml
# For a new delete-enabled Pilot
sudo -u pilot /usr/local/bin/pilot init-state --config /etc/pilot/pilot.toml
```

```sh
sudo install -m 0644 install/pilot.service /etc/systemd/system/pilot.service
sudo systemctl daemon-reload
sudo systemctl enable --now pilot.service
sudo journalctl -u pilot.service
```

Preserve `/var/lib/pilot` across updates. To rotate the approval signing key, add the new public key to the list, restart Pilot and switch the approval signer. Remove the retiring key after its approvals expire, then restart Pilot again. For lost journal recovery and certificate renewal failures, see the [threat model](threat-model.md).
