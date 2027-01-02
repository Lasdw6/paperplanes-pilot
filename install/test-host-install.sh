#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
snippet=$(awk '/^```bash$/ { in_block=1; next } in_block && /^```$/ { exit } in_block' docs/install.md)
pin=$(sed -nE "s/^archive_sha256='([0-9a-f]{64})'$/\1/p" <<< "$snippet")
[[ "$pin" =~ ^[0-9a-f]{64}$ ]] || { echo 'docs/install.md must pin one archive checksum' >&2; exit 1; }

staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
archive=pilot-linux-x86_64.tar.gz
for name in released altered; do
  mkdir -p "$staging/$name/pilot-linux-x86_64"
  printf '%s binary\n' "$name" > "$staging/$name/pilot-linux-x86_64/pilot"
  tar -czf "$staging/$name.tar.gz" -C "$staging/$name" pilot-linux-x86_64
done
read -r released _ < <(sha256sum "$staging/released.tar.gz")
read -r altered _ < <(sha256sum "$staging/altered.tar.gz")

curl() {
  [[ "${@: -2:1}" == -o ]] || return 1
  case "${@: -1}" in
    "$archive") cp "$staging/$served.tar.gz" "$archive" ;;
    SHA256SUMS) printf '%s  %s\n' "$published" "$archive" > SHA256SUMS ;;
    *) return 1 ;;
  esac
}
sudo() {
  [[ "$*" == 'install -m 0755 pilot-linux-x86_64/pilot /usr/local/bin/pilot' ]] || return 1
  cp pilot-linux-x86_64/pilot installed-pilot
}
export staging archive
export -f curl sudo

# run CASE SERVED PUBLISHED PINNED: runs the documented commands against these downloads.
run() {
  mkdir "$staging/$1"
  (cd "$staging/$1" && served=$2 published=$3 bash -c "${snippet//$pin/$4}")
}
refuses() {
  if run "$@"; then
    echo "Install succeeded with $1" >&2
    exit 1
  fi
  # Both files arrived, so a checksum stopped the install, before anything was unpacked.
  [[ -f "$staging/$1/$archive" && -f "$staging/$1/SHA256SUMS" ]]
  [[ ! -e "$staging/$1/pilot-linux-x86_64" && ! -e "$staging/$1/installed-pilot" ]]
}

refuses 'an altered archive' altered "$released" "$released"
refuses 'an altered archive and published checksum' altered "$altered" "$released"
refuses 'another published checksum' released "$altered" "$released"
run good released "$released" "$released"
cmp "$staging/released/pilot-linux-x86_64/pilot" "$staging/good/installed-pilot"
echo 'The documented install accepts the pinned archive and refuses the others.'
