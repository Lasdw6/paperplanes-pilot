#!/usr/bin/env bash
set -euo pipefail

directory=$1
repository=$2
version=$3
commit=$4
report=$5
component=$6
shift 6
binary=$1
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ && "$commit" =~ ^[0-9a-f]{40}$ ]]
grep -Fx "<!-- paperplanes-reliability $component $version accepted -->" "$report"

fail() { echo "$*" >&2; exit 1; }
read_api() {
    local limit=$1
    shift
    timeout --kill-after=1s "$limit" gh api "$@"
}

release_id=$(read_api 10s "repos/$repository/releases?per_page=100" --paginate --slurp |
    jq -er --arg tag "$version" '[.[][] | select(.tag_name == $tag and .draft == true) | .id] |
      if length == 1 then .[0] else error("expected exactly one matching draft release") end')
[[ "$release_id" =~ ^[1-9][0-9]*$ ]] || fail 'Invalid numeric release ID'
release_path="repos/$repository/releases/$release_id"
report_name="$version.md"
publish_pending=0

draft_confirmed() {
    read_api 5s "$release_path" -H 'Cache-Control: no-cache' |
        jq -e --argjson id "$release_id" '.id == $id and .draft == true' >/dev/null
}

on_exit() {
    local status=$?
    trap - EXIT
    if (( publish_pending )); then
        trap '' HUP INT TERM
        echo "Publication verification failed. Reverting release ID $release_id to draft." >&2
        local poll confirmed=false
        timeout --kill-after=1s 5s gh api -X PATCH "$release_path" -F draft=true >/dev/null || true
        # A lost response can leave the original publication PATCH in flight.
        # Recheck for two minutes, even when the first read shows a draft.
        for ((poll = 0; poll <= 24; poll++)); do
            if draft_confirmed; then
                confirmed=true
            else
                echo "Release ID $release_id did not read as a draft. Reverting it again." >&2
                timeout --kill-after=1s 5s gh api -X PATCH "$release_path" -F draft=true >/dev/null || true
                confirmed=false
                if draft_confirmed; then confirmed=true; fi
            fi
            if (( poll < 24 )); then sleep 5; fi
        done
        if [[ "$confirmed" != true ]]; then
            echo "Could not confirm rollback to draft for release ID $release_id. Inspect the release immediately." >&2
        fi
        exit 1
    fi
    exit "$status"
}
trap on_exit EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

normalize_assets() {
    jq -ce 'map({id,name,size,updated_at,digest,state}) | sort_by(.id) |
      if all(.[]; (.id | type == "number" and . > 0) and (.size | type == "number" and . >= 0) and
        (.name | type == "string") and (.updated_at | type == "string") and
        (.digest | type == "string" and test("^sha256:[0-9a-f]{64}$")) and .state == "uploaded") and
        length == (map(.id) | unique | length) and length == (map(.name) | unique | length)
      then . else error("incomplete or duplicate draft asset identities") end'
}

inventory() {
    read_api 10s "$release_path/assets?per_page=100" --paginate --slurp -H 'Cache-Control: no-cache' | jq -ce 'add // []' | normalize_assets
}

assert_release() {
    read_api 10s "$release_path" -H 'Cache-Control: no-cache' | jq -e --argjson id "$release_id" --arg tag "$version" --argjson draft "$1" \
        '.id == $id and .tag_name == $tag and .draft == $draft' >/dev/null || fail 'Pinned release state or tag changed'
}

assert_tag() {
    local object type sha count=0
    object=$(read_api 10s "repos/$repository/git/ref/tags/$version" -H 'Cache-Control: no-cache' |
        jq -ce --arg ref "refs/tags/$version" 'select(.ref == $ref) | .object') || fail 'Could not resolve remote tag'
    while :; do
        type=$(jq -er '.type' <<< "$object")
        sha=$(jq -er '.sha | select(test("^[0-9a-f]{40}$"))' <<< "$object")
        if [[ "$type" == commit ]]; then break; fi
        [[ "$type" == tag && "$count" -lt 16 ]] || fail 'Remote tag does not resolve to a commit'
        object=$(read_api 10s "repos/$repository/git/tags/$sha" |
            jq -ce --arg sha "$sha" 'select(.sha == $sha) | .object') || fail 'Could not dereference annotated tag'
        count=$((count + 1))
    done
    [[ "$sha" == "$commit" ]] || fail "Remote tag changed from verified commit $commit"
}

assert_inventory() {
    local actual
    actual=$(inventory) || fail 'Could not verify the pinned release asset inventory'
    [[ "$actual" == "$expected_inventory" ]] || fail 'Pinned release asset inventory changed'
}

assert_release true
expected_inventory=$(inventory)
mkdir -p -- "$directory"
asset_rows="$directory.asset-rows.tsv"
jq -r '.[] | [.id,.name,.size,.digest] | @tsv' <<< "$expected_inventory" > "$asset_rows" ||
    fail 'Could not enumerate the verified draft assets'
asset_count=$(jq -er 'length' <<< "$expected_inventory")
[[ "$(wc -l < "$asset_rows")" -eq "$asset_count" ]] || fail 'Draft asset listing is incomplete'
while IFS=$'\t' read -r id name size digest; do
    if [[ "$name" != SHA256SUMS && "$name" != "$report_name" ]]; then
        printf '%s\n' "$@" | grep -Fxq -- "$name" || fail "Unexpected draft asset: $name"
    fi
    read_api 120s "repos/$repository/releases/assets/$id" -H 'Accept: application/octet-stream' > "$directory/$name"
    [[ "$(wc -c < "$directory/$name")" -eq "$size" &&
        "sha256:$(sha256sum "$directory/$name" | cut -d ' ' -f 1)" == "$digest" ]] || fail "Downloaded asset changed: $name"
done < "$asset_rows"

bash "$(dirname -- "$0")/verify-release-assets.sh" "$directory" "$repository" "$version" "$commit" "$report" "$@"
digest=$(awk -v file="$binary" '$2 == file { print $1 }' "$directory/SHA256SUMS")
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
grep -Fx "<!-- tested-artifact $commit $digest -->" "$report"

if [[ ! -f "$directory/$report_name" ]]; then
    assert_release true
    assert_inventory
    # The uploads host takes a raw request body and the numeric release ID.
    uploaded=$( (set +x; printf 'header = "Authorization: Bearer %s"\n' "${GH_TOKEN:?}") |
        curl --config - --fail-with-body --silent --show-error --proto '=https' --max-time 60 \
          -H 'Accept: application/vnd.github+json' -H 'Content-Type: text/markdown' --data-binary "@$report" \
          "https://uploads.github.com/$release_path/assets?name=$report_name" |
        jq -ce '[.]' | normalize_assets)
    jq -e --arg name "$report_name" --arg digest "sha256:$(sha256sum "$report" | cut -d ' ' -f 1)" \
        --argjson size "$(wc -c < "$report")" \
        'length == 1 and .[0].name == $name and .[0].digest == $digest and .[0].size == $size' <<< "$uploaded" >/dev/null ||
        fail 'Uploaded reliability report does not match the accepted report'
    expected_inventory=$(jq -c --argjson uploaded "$uploaded" '. + $uploaded | sort_by(.id)' <<< "$expected_inventory")
fi
printf '%s\n' "$expected_inventory" > "$directory.inventory.json"

assert_release true
assert_inventory
assert_tag
publish_pending=1
timeout --kill-after=1s 10s gh api -X PATCH "$release_path" -F draft=false >/dev/null
assert_release false
assert_inventory
assert_tag
publish_pending=0
