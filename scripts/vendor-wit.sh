#!/usr/bin/env bash
# Vendors the WIT package kn:extension from kn-protocol into crates/kn-extension/wit/ and records
# the commit (kn-dev spec p4/11). The guests are generated from it: rebuild them after a change
# (scripts/build-wasm-guests.sh) and commit the engine's new digest.
set -euo pipefail
cd "$(dirname "$0")/.."
protocol="${1:-../kn-protocol}"
ref="${2:-origin/main}"
if [[ "$ref" == origin/* ]]; then git -C "$protocol" fetch --quiet origin; fi
commit="$(git -C "$protocol" rev-parse "$ref")"
target=crates/kn-extension/wit
rm -f "$target"/kn-extension/*.wit
mkdir -p "$target/kn-extension"
git -C "$protocol" ls-tree --name-only "$commit" wit/kn-extension/ | while read -r file; do
  git -C "$protocol" show "$commit:$file" > "$target/kn-extension/$(basename "$file")"
done
echo "$commit" > "$target/KN_PROTOCOL_COMMIT"
echo "vendored kn:extension from kn-protocol $commit"
