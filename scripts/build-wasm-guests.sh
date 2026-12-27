#!/usr/bin/env bash
# Builds the wasm guests of kn-dev spec p4/11, reproducibly, into `<out>` (default
# `target/wasm-guests` at the repository root):
#
#   kn-extension-stub.wasm   the conformance stub            (crates/kn-extension/stub)
#   kn-extension-net.wasm    the stub that must be refused   (crates/kn-extension/stub-net)
#   kn-js-engine.wasm        the JavaScript engine           (crates/kn-js-engine)
#
# and `<name>.wasm.sha256` beside each (the hex digest and a newline). Two builds of one commit
# give the same bytes, on any machine and in any directory: every input is pinned (the toolchain
# by rust-toolchain.toml, the crates by the lock files, wasi-sdk by its sha256 below) and
# every path that could reach the output is remapped. crates/kn-js-engine/BUILD.md lists the
# inputs; change them there and here together.
#
# Usage: scripts/build-wasm-guests.sh [stubs|engine|all] [--out <dir>]
#        scripts/build-wasm-guests.sh clippy     lints the guest workspaces, warnings denied
# Needs: rustup (it installs the pinned toolchain's wasm targets), curl, tar, sha256sum, and for
# the engine's build tool a C compiler.
#
# The stubs are members of the repository's one Cargo workspace (spec ops/monorepo D4) and build
# from its root manifest; the engine is a workspace of its own under crates/kn-js-engine. Paths
# under kn-sdk-rust/ are remapped to /kn-sdk-rust, as when it was a repository of its own, so the
# engine's digest did not move with the monorepo.
#
# Environment: KN_WASM_GUESTS_WORK (the build directory, default target/wasm-guests-build),
# KN_WASM_GUESTS_HOST_TARGET (the build tool's target directory, default <work>/host: the tool
# runs on this machine and is no part of a guest, so a second build may share it),
# KN_WASM_GUESTS_JOBS (cargo's -j, default 8), KN_WASM_GUESTS_CACHE (where wasi-sdk is kept,
# default ~/.cache/kn-wasm-guests), WASI_SDK (a wasi-sdk of the pinned version already on disk).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$root/.." && pwd)"
what="all"
out="$repo/target/wasm-guests"
while [ $# -gt 0 ]; do
  case "$1" in
    stubs | engine | all | clippy) what="$1" ;;
    --out) out="$2"; shift ;;
    *) echo "usage: $0 [stubs|engine|all|clippy] [--out <dir>]" >&2; exit 64 ;;
  esac
  shift
done
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="${KN_WASM_GUESTS_WORK:-$repo/target/wasm-guests-build}"
host_target="${KN_WASM_GUESTS_HOST_TARGET:-$work/host}"
jobs="${KN_WASM_GUESTS_JOBS:-8}"

toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$repo/rust-toolchain.toml")"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"

# wasi-sdk compiles QuickJS's C for the engine. The archive is checked against this digest.
wasi_sdk_version="34.0"
wasi_sdk_tag="wasi-sdk-34"
wasi_sdk_sha256="b761e3a0721dbae9c09a0059e5fdb2bf917d1b4a8a7b430fb3b5aafb0984b2c4"

# No path of this machine reaches a guest: the checkout, cargo's home, rustup's home, the build
# directory. rustc applies the last matching prefix, so kn-sdk-rust/ wins over the repository.
remap="--remap-path-prefix=$repo=/kn-dev --remap-path-prefix=$root=/kn-sdk-rust --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup --remap-path-prefix=$work=/build"

digest() {
  sha256sum "$1" | cut -d' ' -f1 > "$1.sha256"
  echo "$(basename "$1") $(cat "$1.sha256") $(wc -c < "$1" | tr -d '[:space:]') bytes"
}

stub() { # <package> <artifact name>
  rustup target add wasm32-wasip2 --toolchain "$toolchain" > /dev/null
  RUSTFLAGS="$remap" cargo "+$toolchain" build --profile wasm-guest --locked -j "$jobs" \
    --manifest-path "$repo/Cargo.toml" -p "$1" \
    --target wasm32-wasip2 --target-dir "$work/stubs"
  cp "$work/stubs/wasm32-wasip2/wasm-guest/${1//-/_}.wasm" "$out/$2.wasm"
  digest "$out/$2.wasm"
}

stubs() {
  stub kn-extension-stub kn-extension-stub
  stub kn-extension-net kn-extension-net
}

wasi_sdk() {
  if [ -n "${WASI_SDK:-}" ]; then
    echo "$WASI_SDK"
    return
  fi
  local cache="${KN_WASM_GUESTS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/kn-wasm-guests}"
  local name="wasi-sdk-$wasi_sdk_version-x86_64-linux"
  if [ ! -x "$cache/$name/bin/clang" ]; then
    [ "$(uname -sm)" = "Linux x86_64" ] || { echo "set WASI_SDK to wasi-sdk $wasi_sdk_version for this machine" >&2; exit 69; }
    mkdir -p "$cache/dl"
    curl -fsSL -o "$cache/dl/$name.tar.gz" \
      "https://github.com/WebAssembly/wasi-sdk/releases/download/$wasi_sdk_tag/$name.tar.gz"
    echo "$wasi_sdk_sha256  $cache/dl/$name.tar.gz" | sha256sum -c - >&2
    tar -xzf "$cache/dl/$name.tar.gz" -C "$cache"
  fi
  echo "$cache/$name"
}

engine() {
  rustup target add wasm32-wasip1 --toolchain "$toolchain" > /dev/null
  local sdk manifest="$root/crates/kn-js-engine/Cargo.toml"
  sdk="$(wasi_sdk)"
  # rquickjs-sys reads WASI_SDK; without it, it would download an unchecked one. The cc crate
  # reads the target's CFLAGS before the CFLAGS rquickjs-sys sets, so the sysroot is repeated here.
  # bindgen reads QuickJS's header with wasi-sdk's libclang and finds the compiler's own headers
  # through wasi-sdk's clang, not whatever clang this machine has, or lacks.
  WASI_SDK="$sdk" LIBCLANG_PATH="$sdk/lib" CLANG_PATH="$sdk/bin/clang" \
  BINDGEN_EXTRA_CLANG_ARGS="-resource-dir=$("$sdk/bin/clang" -print-resource-dir)" \
  CFLAGS_wasm32_wasip1="--sysroot=$sdk/share/wasi-sysroot -ffile-prefix-map=$work=/build -ffile-prefix-map=$cargo_home=/cargo -ffile-prefix-map=$sdk=/wasi-sdk" \
  RUSTFLAGS="$remap" cargo "+$toolchain" build --release --locked -j "$jobs" \
    --manifest-path "$manifest" -p kn-js-engine \
    --target wasm32-wasip1 --target-dir "$work/engine"
  # The build tool runs on this machine: it pre-initializes the module (wizer) and makes it a
  # component with the preview1 reactor adapter. Its versions are in the same Cargo.lock.
  cargo "+$toolchain" run --release --locked -j "$jobs" --manifest-path "$manifest" \
    -p kn-js-engine-host --target-dir "$host_target" -- \
    "$work/engine/wasm32-wasip1/release/kn_js_engine.wasm" "$out/kn-js-engine.wasm"
  digest "$out/kn-js-engine.wasm"
}

# Clippy on every guest workspace, each for the target it is built for; the build tool and its
# tests for this machine.
clippy() {
  rustup target add wasm32-wasip1 wasm32-wasip2 --toolchain "$toolchain" > /dev/null
  local sdk manifest="$root/crates/kn-js-engine/Cargo.toml"
  sdk="$(wasi_sdk)"
  cargo "+$toolchain" clippy --profile wasm-guest --locked -j "$jobs" --manifest-path "$repo/Cargo.toml" \
    -p kn-extension-stub -p kn-extension-net \
    --target wasm32-wasip2 --target-dir "$work/stubs" -- -D warnings
  WASI_SDK="$sdk" LIBCLANG_PATH="$sdk/lib" CLANG_PATH="$sdk/bin/clang" \
  BINDGEN_EXTRA_CLANG_ARGS="-resource-dir=$("$sdk/bin/clang" -print-resource-dir)" \
  CFLAGS_wasm32_wasip1="--sysroot=$sdk/share/wasi-sysroot" \
  cargo "+$toolchain" clippy --release --locked -j "$jobs" --manifest-path "$manifest" -p kn-js-engine \
    --target wasm32-wasip1 --target-dir "$work/engine" -- -D warnings
  cargo "+$toolchain" clippy --release --locked -j "$jobs" --manifest-path "$manifest" -p kn-js-engine-host \
    --all-targets --target-dir "$host_target" -- -D warnings
}

case "$what" in
  clippy) clippy ;;
  stubs) stubs ;;
  engine) engine ;;
  all) stubs; engine ;;
esac
