
#!/usr/bin/env bash
set -euo pipefail

if [ "$EUID" -ne 0 ] || [ "$#" -ne 2 ]; then
    echo "Run this on a disposable systemd host with the Pilot and Pilot unit test binaries." >&2
    exit 2
fi

working=$(mktemp -d /run/pilot-assess-proof.XXXXXX)
trap 'rmdir -- "$working" 2>/dev/null || true' EXIT
snapshot() {
    local output=$1
    python3 - "$output" <<'PY'
import hashlib
import os
import stat
import sys

# Scope the comparison to the Linux installation filesystem. WSL mounts the
# Windows drive and other host filesystems beneath it.
excluded = {
    "/dev", "/proc", "/sys", "/run",
    "/var/log/journal", "/var/log/wtmp", "/var/log/btmp",
    "/var/log/lastlog", "/var/log/faillog",
    "/etc/passwd-", "/etc/group-", "/etc/shadow-", "/etc/gshadow-",
}
accounts = {"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/subuid", "/etc/subgid"}
root = os.stat("/").st_dev
output = sys.argv[1]
with open(output, "w", encoding="utf-8") as listing:
    directories = ["/"]
    while directories:
        parent = directories.pop()
        with os.scandir(parent) as scan:
            entries = sorted(scan, key=lambda entry: entry.name)
        for entry in entries:
            if entry.path in excluded:
                continue
            info = entry.stat(follow_symlinks=False)
            if info.st_dev != root:
                continue
            fields = [repr(entry.path), str(info.st_mode), str(info.st_uid), str(info.st_gid)]
            if stat.S_ISDIR(info.st_mode):
                directories.append(entry.path)
            elif stat.S_ISLNK(info.st_mode):
                fields.append(repr(os.readlink(entry.path)))
            elif stat.S_ISREG(info.st_mode):
                with open(entry.path, "rb") as regular:
                    fields.append(hashlib.file_digest(regular, "sha256").hexdigest())
                if entry.path not in accounts:
                    fields.extend((str(info.st_size), str(info.st_mtime_ns)))
            print("\t".join(fields), file=listing)
PY
    sort -o "$output" "$output"
    systemctl list-unit-files --no-pager --no-legend | sort >"$output.units"
    getent passwd | sort >"$output.users"
    getent group | sort >"$output.groups"
    dpkg-query -W | sort >"$output.packages"
}
snapshot "$working/before"

# Test the production installer, actual systemd activation and restart,
# alias continuity across local retries and reconnect, and production removal.
# A locally signed receipt lets the offline test resume without a gateway.
PILOT_ASSESS_PROOF_BINARY="$1" "$2" \
    --ignored --exact datacenter::install::tests::system_aliases_survive_restart_and_change_on_reconnect --nocapture
PILOT_ASSESS_PROOF_BINARY="$1" "$2" \
    --ignored --exact datacenter::install::tests::system_install_and_remove --nocapture

systemd-run --quiet --collect --wait --pipe \
    --property="RestrictAddressFamilies=AF_UNIX AF_NETLINK" --property="IPAddressDeny=any" \
    /usr/bin/python3 -c '
import errno
import socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(("127.0.0.1", 9))
except OSError as error:
    if error.errno not in (errno.EACCES, errno.EPERM, errno.EAFNOSUPPORT):
        raise
else:
    raise AssertionError("The collector IP restriction did not deny the connection")
'
snapshot "$working/after"
failed=0
for suffix in "" .units .users .groups .packages; do
    if ! diff -u "$working/before$suffix" "$working/after$suffix"; then
        failed=1
    fi
done
for file in "$working"/before* "$working"/after*; do
    rm -f -- "$file"
done
if [ "$failed" -ne 0 ]; then
    exit 1
fi
echo "Filesystem listing, units, local accounts, groups and packages match."
