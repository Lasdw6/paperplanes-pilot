#!/bin/sh
# Runs through SSM only on the receipt's host. Exit 75 means bootstrap is still retryable.
# Exit 76 also means try again, after saving the printed log of the first setup run.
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
first_log=/var/log/cloud-init-output.log
retry_log=/var/log/paperplanes-setup-retry.log
first_log_shown=/run/paperplanes-first-setup-log-shown

# Print the end of a setup log without anything that looks like a secret. Secrets must
# not leave this server, so they are removed here and not in the controller.
# Systems Manager keeps 24,000 characters of output, which leaves room for 16 KiB.
show_log() {
    echo '--- PAPERPLANES SETUP LOG ---'
    # In a longer log the first line can start in the middle of a secret, so drop it.
    { echo; cat "$1"; } | tail -c 65536 | tail -n +2 | LC_ALL=C sed -E \
        -e 's/[[:cntrl:]]/ /g' \
        -e '/-----BEGIN /,/-----END /c\[hidden]' \
        -e 's#(https?://)[^/@[:space:]]+@#\1[hidden]@#Ig' \
        -e 's#(https?://[^?[:space:]"]+)\?[^[:space:]"]+#\1?[hidden]#Ig' \
        -e 's/\b(bearer|basic)[[:space:]]+[^[:space:]"]+/\1 [hidden]/Ig' \
        -e 's/((token|secret|passw(or)?d|credentials?|signature|api_?-?key|access_?-?key(_?id)?|private_?-?key)[^[:space:]:=]{0,20}[:=][[:space:]]*)("[^"]*"|[^[:space:],]+)/\1[hidden]/Ig' \
        -e 's/\b(AKIA|ASIA)[A-Z0-9]{12,}|\beyJ[A-Za-z0-9_.-]{20,}|[A-Za-z0-9+=_-]{48,}|[A-Za-z0-9+/=_-]{100,}/[hidden]/g' \
        -e 's#(^|[[:space:]"])[A-Za-z0-9+/]{40,}={0,2}($|[[:space:]",])#\1[hidden]\2#g' |
        tail -c 16384
}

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
# The next run can hide why the first one failed. Hand over its log before that.
if [ ! -e "$first_log_shown" ] && [ -s "$first_log" ]; then
    show_log "$first_log" >&3
    : > "$first_log_shown"
    exit 76
fi
status=0
flock -n -E 75 /run/paperplanes-fleet-bootstrap.lock sh -c '
    umask 077
    status=0
    timeout --kill-after=10s 360s "$1" > "$2" 2>&1 || status=$?
    [ "$status" -ne 124 ] || echo "The setup took longer than 6 minutes and was stopped." >> "$2"
    exit "$status"' sh "$bootstrap" "$retry_log" || status=$?
[ "$status" -ne 75 ] || exit 75
if [ ! -f "$ready" ]; then
    show_log "$retry_log" >&3
    exit 1
fi
}

exec 3>&1
prepare_runtime >&2
exec 3>&-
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
