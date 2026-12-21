# shellcheck shell=bash
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# writes the newest release of Go into default.nix beside this file
# without include=all go.dev lists the newest release of each supported version alone, and no release candidate, which
# the released staticcheck and gopls may not read yet

file="$(git rev-parse --show-toplevel)/pkgs/go_latest/default.nix"

read_attr() {
  sed -n "s|^  $1 = \"\([^\"]*\)\";\$|\1|p" "$file"
}

listing="$(curl --fail --silent --show-error --location --retry 5 --retry-all-errors 'https://go.dev/dl/?mode=json')"

newest="$(
  jq --raw-output '
    [.[] | select(.stable)]
    | max_by(.version | ltrimstr("go") | split(".") | map(tonumber))
    | "\(.version | ltrimstr("go")) \(.files[] | select(.kind == "source") | .sha256)"
  ' <<< "$listing"
)"
read -r version sha256 <<< "$newest"
if ! [[ "$version" =~ ^1\.[0-9]+\.[0-9]+$ && "$sha256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "go_latest: go.dev gave no release with the digest of its source: $newest" >&2
  exit 1
fi
hash="$(nix --extra-experimental-features nix-command hash convert --hash-algo sha256 --to sri "$sha256")"

old="$(read_attr version)"
old_hash="$(read_attr hash)"
if [[ -z "$old" || -z "$old_hash" ]]; then
  echo "go_latest: $file holds no version or no hash this script can replace" >&2
  exit 1
fi
if [[ "$old" == "$version" && "$old_hash" == "$hash" ]]; then
  echo "go_latest: already at $version"
  exit 0
fi
if [[ "$(printf '%s\n' "$old" "$version" | sort --version-sort | tail --lines=1)" != "$version" ]]; then
  echo "go_latest: go.dev lists $version as the newest, older than $old" >&2
  exit 1
fi

sed -i \
  -e "s|^  version = \"[^\"]*\";\$|  version = \"$version\";|" \
  -e "s|^  hash = \"[^\"]*\";\$|  hash = \"$hash\";|" \
  "$file"
echo "go_latest: $old -> $version"
