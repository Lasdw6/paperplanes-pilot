#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
snippet=$(awk '/^```bash$/ { in_block=1; next } in_block && /^```$/ { exit } in_block' docs/install.md)
[[ -n "$snippet" ]]

staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
archive=pilot-linux-x86_64.tar.gz
mkdir -p "$staging/fixture/pilot-linux-x86_64" "$staging/bad" "$staging/good"
printf 'fixture binary\n' > "$staging/fixture/pilot-linux-x86_64/pilot"
tar -czf "$staging/$archive" -C "$staging/fixture" pilot-linux-x86_64
read -r digest _ < <(sha256sum "$staging/$archive")

curl() {
  [[ "${@: -2:1}" == -o ]] || return 1
  cp "$staging/$archive" "${@: -1}"
}
sudo() {
  [[ "$*" == 'install -m 0755 pilot-linux-x86_64/pilot /usr/local/bin/pilot' ]] || return 1
  cp pilot-linux-x86_64/pilot installed-pilot
}
export staging archive
export -f curl sudo

snippet=${snippet//REPLACE_WITH_RELEASE_TAG/v0.0.0}
(
  cd "$staging/bad"
  if bash -c "${snippet//REPLACE_WITH_VERIFIED_SHA256/$(printf '%064d' 0)}"; then
    echo 'Install succeeded with an invalid checksum' >&2
    exit 1
  fi
  [[ -f "$archive" && ! -e pilot-linux-x86_64 && ! -e installed-pilot ]]
)
(
  cd "$staging/good"
  bash -c "${snippet//REPLACE_WITH_VERIFIED_SHA256/$digest}"
  cmp "$staging/fixture/pilot-linux-x86_64/pilot" installed-pilot
)
