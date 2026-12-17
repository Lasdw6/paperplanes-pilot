#!/bin/sh
# Runs through SSM only on the receipt's host. Exit 75 means bootstrap is still retryable.
set -eu

case '{{Operation}}' in
    HostKey) exec cat /etc/ssh/ssh_host_ed25519_key.pub ;;
    Bootstrap) ;;
    *) exit 64 ;;
esac

region='${AWS::Region}'
archive=/etc/apt/sources.list.d/ubuntu.sources
bootstrap=/usr/local/sbin/paperplanes-bootstrap
ready=/var/lib/paperplanes-bootstrap/ready

prepare_runtime() {
[ ! -f "$ready" ] || return 0
if [ ! -f "$archive" ] || [ ! -x "$bootstrap" ]; then
    exit 75
fi

# Keep Ubuntu package signature verification and any customer-configured mirror.
# R1's cloud-init replaces the HTTP EC2 archive with the global HTTPS host.
if grep -Eq 'https?://((([a-z0-9-]+\.)?ec2\.)?archive)\.ubuntu\.com/' "$archive"; then
    sed -i -E "s#https?://(([a-z0-9-]+\.)?ec2\.)?archive\.ubuntu\.com/#https://$region.ec2.archive.ubuntu.com/#g" "$archive"
fi

# Let cloud-init finish its own invocation before retrying R1's fixed entrypoint.
cloud_state=$(cloud-init status 2>/dev/null || true)
case "$cloud_state" in
    'status: error'|'status: degraded'|'status: done') ;;
    *) exit 75 ;;
esac
case "$(systemctl show -p ActiveState --value cloud-final.service)" in
    inactive|failed|active) ;;
    *) exit 75 ;;
esac
[ ! -f "$ready" ] || return 0
flock -n -E 75 /run/paperplanes-fleet-bootstrap.lock \
    timeout --kill-after=10s 360s "$bootstrap"
[ -f "$ready" ]
}

prepare_runtime >&2
umask 077
keys=/var/lib/paperplanes-bootstrap/fleet-handoff
install -d -m 0700 "$keys"
cd "$keys"
if [ ! -s client.key ]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
fi
if [ ! -s client.csr ]; then
    openssl req -new -key client.key -subj '/CN=Paperplanes managed runtime' -out client.csr
fi
if [ ! -s authority.der ]; then
    openssl genpkey -algorithm Ed25519 -outform DER -out authority.der
fi
cat client.csr /etc/ssh/ssh_host_ed25519_key.pub
