#!/usr/bin/env bash
# The module protocol's contracts for kn-module (kn-dev spec p4/10 C3), copied byte for byte from
# a named kn-protocol ref into crates/kn-module/protocol/, then the generated types
# crates/kn-module/src/protocol/generated.rs regenerated from them with typify (the pinned
# version in Cargo.toml, run by the test `protocol::tests::generated_is_fresh`, never by build.rs).
#
#   scripts/vendor-module-protocol.sh <kn-protocol checkout> <ref>
set -euo pipefail
protocol="${1:?usage: $0 <kn-protocol checkout> <ref>}"
ref="${2:?usage: $0 <kn-protocol checkout> <ref>}"
if [[ "$ref" == origin/* ]]; then git -C "$protocol" fetch --quiet origin; fi
commit="$(git -C "$protocol" rev-parse --verify "$ref^{commit}")"
repo="$(cd "$(dirname "$0")/.." && pwd)"
dest="$repo/crates/kn-module/protocol"

# The vendored set: every path below, at the ref (never the checkout's working tree). Two of the
# distribution's modules are the packer's byte-for-byte vectors (spec p4/08 C22).
wanted() {
  case "$1" in
    modules/kn-notify/*|modules/kn-shell/*) return 0 ;;
    module/openapi.yaml) return 0 ;;
    schemas/module/examples/*) return 0 ;;
    schemas/module/*/*) return 1 ;;
    schemas/module/*.schema.json) return 0 ;;
    schemas/modules/*/*) return 1 ;;
    schemas/modules/*.json) return 0 ;;
    schemas/ports/*/*) return 1 ;;
    schemas/ports/*.json) return 0 ;;
  esac
  return 1
}

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
count=0
while IFS= read -r path; do
  wanted "$path" || continue
  mkdir -p "$stage/$(dirname "$path")"
  git -C "$protocol" show "$commit:$path" > "$stage/$path"
  count=$((count + 1))
done < <(git -C "$protocol" ls-tree -r --name-only "$commit" -- module modules schemas/module schemas/modules schemas/ports)
printf '%s\n' "$commit" > "$stage/SOURCE"

rm -rf "$dest"
mkdir -p "$dest"
cp -R "$stage/." "$dest/"
echo "copied $count module protocol files from kn-protocol $commit"

cd "$repo"
KN_UPDATE_PROTOCOL=1 cargo test -p kn-module --lib -j 8 -- protocol::tests::generated_is_fresh --exact
echo "regenerated crates/kn-module/src/protocol/generated.rs"
