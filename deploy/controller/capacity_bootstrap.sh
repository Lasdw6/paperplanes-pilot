# Appended by capacity_acceptance.py after the instance shutdown timer.
set -Eeuo pipefail
stage=packages
# This script repeats what the pinned module writes. Stop if the module changed it. The test
# for this script also runs these two functions, so a change is found before a server starts.
check_module() {
  local main rule
  grep -Fq 'mkfs.xfs -m reflink=1 "$disk"' "$1/host/bootstrap.sh" || { echo "RuntimeError: the module formats the disk in another way" >&2; return 1; }
  main=$(sed -nE '/^ *main = \{$/,/^ *\}/p' "$1/compute.tf" | sed -E 's/^ +//; s/ += /=/')
  for rule in throughput=var.deployment.sandbox_volume_throughput iops=var.deployment.sandbox_volume_iops; do
    grep -Fxq "$rule" <<<"$main" || { echo "RuntimeError: the module has no $rule for the main server" >&2; return 1; }
  done
  for rule in 'node_disk_settings = { for key, server in local.servers : key => concat(' \
    'paperplanes-node.service.d/30-disk-limits.conf"' \
    '"PP_NODE_DISK_READ_MIB_PER_SEC=${coalesce(server.throughput, 125)}",' \
    '"PP_NODE_DISK_WRITE_MIB_PER_SEC=${floor(coalesce(server.throughput, 125) * 4 / 5)}",' \
    '"PP_NODE_DISK_WRITE_IOPS=${floor(coalesce(server.iops, 3000) * 4 / 5)}",' \
    'var.deployment.sleep_enabled ? ["PP_NODE_SLEEP_ENABLED=true"] : []'; do
    grep -Fq "$rule" "$1/compute.tf" || { echo "RuntimeError: the module has no line $rule" >&2; return 1; }
  done
}
agent_profile() {
  jq -e --argjson slots "$1" '
    if .id == "agent" and .start.mode == "warm" and
       .resources.vcpu == 1 and .resources.memory_mb == 1024 and .resources.disk_mb == 4096
    then .admission.max_per_node = $slots | .start.pool_size = ([$slots, 2] | min)
    else error("the pinned agent profile differs from the capacity catalog")
    end
  ' "$2"
}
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
stage=module
install -d "$work/module"
git -C "$work/runtime" archive "$TERRAFORM_MODULE_COMMIT" deploy/terraform/aws | tar -x -C "$work/module"
check_module "$work/module/deploy/terraform/aws"
git -C "$work/runtime" checkout -q --detach "$RUNTIME_COMMIT"
stage=profile
install -d -m 0700 "$work/profiles"
cp "$work/runtime/profiles/"*.json "$work/profiles/"
agent_profile "$SLOTS" "$work/runtime/profiles/agent.json" >"$work/profiles/agent.json"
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
stage=limits
install -d -m 0755 /etc/systemd/system/paperplanes-node.service.d
if [[ -n "$DISK_LIMITS" ]]; then
  read -ra limits <<<"$DISK_LIMITS"
  { echo '[Service]'; printf 'Environment=%s\n' "${limits[@]}"; } \
    >/etc/systemd/system/paperplanes-node.service.d/30-disk-limits.conf
fi
if [[ "$SLEEP_ENABLED" == true ]]; then
  # A separate file, because the comparison removes the disk limits for a while.
  printf '[Service]\nEnvironment=PP_NODE_SLEEP_ENABLED=true\n' \
    >/etc/systemd/system/paperplanes-node.service.d/31-sleep.conf
fi
stage=install
printf '[Service]\nEnvironment=RUST_LOG=info,pp_create=info,pp_exec=warn,pp_http=warn\nEnvironment=NO_COLOR=1\n' \
  >/etc/systemd/system/paperplanes-node.service.d/capacity-timing.conf
timeout 600 bash "$work/runtime/install/install.sh" --release "$RUNTIME_TAG" \
  --release-checksums-sha256 "$RUNTIME_CHECKSUMS" --token-config "$work/token-hashes.json" \
  --max-sandboxes "$SLOTS" --profiles-dir "$work/profiles" --sandbox-dir /var/lib/paperplanes-sandboxes
stage=files
curl -fsSL --retry 3 --proto '=https' -o "$work/SHA256SUMS" \
  "https://github.com/Lasdw6/Paperplanes/releases/download/$RUNTIME_TAG/SHA256SUMS"
printf '%s  %s\n' "$RUNTIME_CHECKSUMS" "$work/SHA256SUMS" | sha256sum --check --strict --status
released() {
  local digest
  digest=$(sha256sum <"$2")
  printf 'PAPERPLANES_CAPACITY_FILE %s %s\n' "$1" "${digest%% *}"
  grep -Fxq "${digest%% *}  $1" "$work/SHA256SUMS" || {
    echo "RuntimeError: $1 on this server is not the released file" >&2
    return 1
  }
}
released paperplanes "/proc/$(systemctl show --property MainPID --value paperplanes-node.service)/exe"
released vmlinux /var/lib/paperplanes/assets/linux-x86_64.vmlinux
released guest-protocol /var/lib/paperplanes/assets/agent-rootfs.pp-guest
released upgrade-compat.json /var/lib/paperplanes/assets/upgrade-compat.json
stage=workload
# WORKLOAD
