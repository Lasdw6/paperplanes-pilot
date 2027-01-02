#!/bin/sh
# Runs through SSM only on the receipt's host. Exit 75 means bootstrap is still retryable.
# Exit 76 means that the first setup run failed. Its report is in the output. The
# controller saves that and then asks for RetrySetup, the only operation that runs it again.
set -eu

operation='{{Operation}}'
case "$operation" in
    HostKey) exec cat /etc/ssh/ssh_host_ed25519_key.pub ;;
    Bootstrap|RetrySetup) ;;
    *) exit 64 ;;
esac

region='${AWS::Region}'
archive=/etc/apt/sources.list.d/ubuntu.sources
bootstrap=/usr/local/sbin/paperplanes-bootstrap
ready=/var/lib/paperplanes-bootstrap/ready
first_log=/var/log/cloud-init-output.log
retry_log=/var/log/paperplanes-setup-retry.log

# Copy only lines of a known shape that cannot hold a secret: the report of the runtime's
# setup script, and the error numbers of curl and the installer. Everything else stays here.
show_report() {
    echo '--- PAPERPLANES SETUP REPORT ---'
    tail -c 1048576 | LC_ALL=C sed -nE '
        s/^(curl: \([0-9]{1,2}\)).*/\1/p
        /^The installer stopped at line [0-9]{1,5}\.$/p
        /^--- Setup report ---$/,/^Setup failed at step /{
            /^Reason: [A-Za-z0-9 ,.'"'"'\/-]{1,160}$/p
            /^Disk \/[A-Za-z0-9\/._-]{0,80}: [0-9]+M free of [0-9]+M$/p
            /^Memory: [0-9]+M free of [0-9]+M$/p
            /^Service paperplanes-(node|server): [a-z-]*, result [a-z-]*, exit [0-9]*, restarts [0-9]*$/p
            /^Failed unit: [A-Za-z0-9@_.\\:-]{1,100}$/p
            /^Setup failed at step "[A-Za-z ]{1,60}" \(line ([0-9]{1,5}|unknown), exit [0-9]{1,3}\)\.$/p
        }' | tail -n 40 | tail -c 8192
}

prepare_runtime() {
if [ -f "$ready" ]; then
    # The first run can fail while it makes this marker safe. Then it does not count.
    sync "$ready" /var/lib/paperplanes-bootstrap || exit 1
    return 0
fi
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
[ ! -f "$ready" ] || exit 75
if [ "$operation" != RetrySetup ]; then
    # A log that cannot be read must not stop the next run either.
    { show_report < "$first_log"; } >&3 2>/dev/null || :
    exit 76
fi
# The setup keeps the lock too: it runs on if only this shell is stopped.
exec 9>/run/paperplanes-fleet-bootstrap.lock
flock -n 9 || exit 75
# Keep the end of the output in memory. So neither a full disk nor a log that cannot be
# written stops the setup, and a run that prints without end cannot fill the disk.
output=$(
    { timeout --kill-after=10s 360s "$bootstrap" 2>&1 && status=0 || status=$?
      printf '\n%s\n' "$status"; } | tail -c 262144)
status=$(printf '%s\n' "$output" | tail -n 1)
(umask 077; printf '%s\n' "$output" > "$retry_log") 2>/dev/null || :
if [ "$status" != 0 ]; then
    # The setup can leave its marker and fail right after that.
    rm -f "$ready"
    printf '%s\n' "$output" | show_report >&3
    [ "$status" != 124 ] || echo 'The setup took longer than 6 minutes and was stopped.' >&3
    exit 1
fi
[ -f "$ready" ]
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
