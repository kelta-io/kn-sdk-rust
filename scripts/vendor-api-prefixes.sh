#!/usr/bin/env bash
# The one ownership list used by kn-edge and kn migrate (spec p2/13).
# Phase 2 consumes source commits; tags/releases wait for the full phase.
set -euo pipefail
protocol="${1:-../kn-protocol}"
ref="${2:-origin/main}"
if [[ "$ref" == origin/* ]]; then git -C "$protocol" fetch --quiet origin; fi
prefixes_tmp="$(mktemp)"
trap 'rm -f "$prefixes_tmp"' EXIT
git -C "$protocol" show "$ref:public-api/api-prefixes.yaml" > "$prefixes_tmp"
cp "$prefixes_tmp" crates/kn-routes/public-api/api-prefixes.yaml
echo "copied API-prefix contract from kn-protocol $(git -C "$protocol" rev-parse "$ref")"
