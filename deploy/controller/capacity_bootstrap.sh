# Appended by capacity_acceptance.py after the instance shutdown timer.
set -Eeuo pipefail
stage=packages
trap 'printf "PAPERPLANES_CAPACITY_FAILED %s:%s\n" "$stage" "$LINENO" >&2' ERR
work=/opt/ppr-capacity
install -d -m 0755 "$work"
cd "$work"
export DEBIAN_FRONTEND=noninteractive
timeout 100 apt-get update -qq
timeout 100 apt-get install -y -qq --no-install-recommends git jq ca-certificates xfsprogs
stage=kvm
modprobe kvm_intel
test -c /dev/kvm

# Only format the separate empty EBS device created with this test instance.
stage=disk
root_partition=$(findmnt -n -o SOURCE /)
root_disk=$(lsblk -n -o PKNAME "$root_partition")
test -n "$root_disk"
disk=""
for attempt in {1..30}; do
  mapfile -t candidates < <(lsblk -bdn -o NAME,TYPE,SIZE | awk -v root="$root_disk" -v bytes="$((DISK_GIB * 1024**3))" \
    '$1 != root && $2 == "disk" && $3 == bytes { print "/dev/" $1 }')
  if [[ ${#candidates[@]} == 1 ]]; then
    disk=${candidates[0]}
    break
  fi
  sleep 1
done
test -b "$disk"
test -z "$(wipefs --noheadings --output TYPE "$disk")"
mkfs.xfs -q -m reflink=1 "$disk"
install -d -m 0755 /var/lib/paperplanes-sandboxes
mount -t xfs "$disk" /var/lib/paperplanes-sandboxes
test "$(findmnt -n -o FSTYPE --mountpoint /var/lib/paperplanes-sandboxes)" = xfs
xfs_info /var/lib/paperplanes-sandboxes | grep -Eq '(^|[[:space:]])reflink=1([[:space:]]|$)'

stage=source
git init -q "$work/runtime"
git -C "$work/runtime" remote add origin https://github.com/Lasdw6/Paperplanes.git
timeout 90 git -C "$work/runtime" fetch -q --depth=1 origin "refs/tags/$RUNTIME_TAG"
test "$(git -C "$work/runtime" rev-parse 'FETCH_HEAD^{commit}')" = "$RUNTIME_COMMIT"
if [[ "$TERRAFORM_MODULE_COMMIT" != "$RUNTIME_COMMIT" ]]; then
  timeout 90 git -C "$work/runtime" fetch -q --depth=1 origin "$TERRAFORM_MODULE_COMMIT"
  test "$(git -C "$work/runtime" rev-parse 'FETCH_HEAD^{commit}')" = "$TERRAFORM_MODULE_COMMIT"
fi
git -C "$work/runtime" show "$TERRAFORM_MODULE_COMMIT:deploy/terraform/aws/host/bootstrap.sh" >"$work/host-bootstrap.sh"
grep -Fq 'mkfs.xfs -m reflink=1 "$disk"' "$work/host-bootstrap.sh"
git -C "$work/runtime" checkout -q --detach "$RUNTIME_COMMIT"
stage=profile
install -d -m 0700 "$work/profiles"
cp "$work/runtime/profiles/"*.json "$work/profiles/"
jq -e --argjson slots "$SLOTS" '
  if .id == "agent" and .start.mode == "warm" and
     .resources.vcpu == 1 and .resources.memory_mb == 1024 and .resources.disk_mb == 4096
  then .admission.max_per_node = $slots | .start.pool_size = ([$slots, 2] | min)
  else error("the pinned agent profile differs from the capacity catalog")
  end
' "$work/runtime/profiles/agent.json" >"$work/profiles/agent.json"
jq '.id = "agent-cold" | .start = {"mode":"cold"}' "$work/profiles/agent.json" >"$work/profiles/agent-cold.json"
python3 - <<'PY'
import hashlib
import json
from pathlib import Path
import secrets

tokens = {scope: secrets.token_hex(32) for scope in ("operate", "admin")}
Path("/root/ppr-capacity-tokens.json").write_text(json.dumps(tokens))
Path("/opt/ppr-capacity/token-hashes.json").write_text(json.dumps([
    {"scope": scope, "sha256": hashlib.sha256(token.encode()).hexdigest()} for scope, token in tokens.items()
]))
PY
stage=install
install -d -m 0755 /etc/systemd/system/paperplanes-node.service.d
printf '[Service]\nEnvironment=RUST_LOG=info,pp_create=info,pp_exec=warn,pp_http=warn\nEnvironment=NO_COLOR=1\n' \
  >/etc/systemd/system/paperplanes-node.service.d/capacity-timing.conf
timeout 600 bash "$work/runtime/install/install.sh" --release "$RUNTIME_TAG" \
  --release-checksums-sha256 "$RUNTIME_CHECKSUMS" --token-config "$work/token-hashes.json" \
  --max-sandboxes "$SLOTS" --profiles-dir "$work/profiles" --sandbox-dir /var/lib/paperplanes-sandboxes
stage=workload
# WORKLOAD
