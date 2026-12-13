#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

directory=$1
repository=$2
version=$3
commit=$4
report=$5
shift 5
expected=("$@")

mkdir -p -- "$directory"
gh release download "$version" --repo "$repository" --dir "$directory"
for asset in SHA256SUMS "${expected[@]}"; do
    test -f "$directory/$asset"
done
for path in "$directory"/*; do
    name=${path##*/}
    case "$name" in
        SHA256SUMS) continue ;;
        "$version.md")
            cmp -- "$report" "$path"
            continue
            ;;
    esac
    printf '%s\n' "${expected[@]}" | grep -Fxq -- "$name" || { echo "Unexpected draft asset: $name" >&2; exit 1; }
done

verify() {
    gh attestation verify "$directory/$1" --repo "$repository" \
        --signer-workflow "$repository/.github/workflows/release.yml" \
        --source-ref "refs/tags/$version" --source-digest "$commit" --deny-self-hosted-runners
}
verify SHA256SUMS
diff -u <(printf '%s\n' "${expected[@]}" | sort) <(awk '{print $2}' "$directory/SHA256SUMS" | sort)
(cd "$directory" && sha256sum --check --strict SHA256SUMS)
for asset in "${expected[@]}"; do verify "$asset"; done
