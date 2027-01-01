#!/usr/bin/env bash
# Builds the browser prover into ../public/prover: relaxed/ (fast, needs relaxed
# SIMD) and simd/ (for other browsers, and for the server's key builder).
#
# The output is the same byte for byte on any machine with these two tools,
# and CI checks that the committed files are that output:
# - this nightly Rust, with rust-src (threads in WebAssembly are not stable yet):
#   rustup toolchain install nightly-2026-08-05 --component rust-src --target wasm32-unknown-unknown
# - wasm-bindgen-cli in the version Cargo.lock names; WASM_BINDGEN is its path.
set -euo pipefail
cd "$(dirname "$0")"
NIGHTLY=nightly-2026-08-05
WASM_BINDGEN_VERSION=0.2.132
# of wasm-bindgen-0.2.132-x86_64-unknown-linux-musl.tar.gz from its GitHub release
WASM_BINDGEN_SHA256=b541dbefbab6f8aa68dd86bc0f52a3877bd5ef042bc851639616536ead9bc630
export RUSTUP_TOOLCHAIN=$NIGHTLY
WASM_BINDGEN=${WASM_BINDGEN:-wasm-bindgen}
if [ "$("$WASM_BINDGEN" --version)" != "wasm-bindgen $WASM_BINDGEN_VERSION" ]; then
  echo "needs wasm-bindgen $WASM_BINDGEN_VERSION, found: $("$WASM_BINDGEN" --version)" >&2
  exit 1
fi
# Fat LTO hands module-level assembly to an assembler without SIMD enabled.
export CARGO_PROFILE_RELEASE_LTO=off
# Only here: native tests need unwinding.
export CARGO_PROFILE_RELEASE_PANIC=abort

build() { # <directory> <target features> [cargo flags]
  local flags="-C target-feature=+atomics,+bulk-memory,$2"
  # shared memory for the threads, up to the 4 GiB a 32-bit module can use
  local arg
  for arg in --shared-memory --import-memory --max-memory=4294967296 \
    --export=__wasm_init_tls --export=__tls_size --export=__tls_align --export=__tls_base; do
    flags+=" -C link-arg=$arg"
  done
  # no local paths in the output
  flags+=" --remap-path-prefix=$PWD=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"
  flags+=" --remap-path-prefix=$(rustc --print sysroot)=rust"
  RUSTFLAGS=$flags cargo build --release --lib --target wasm32-unknown-unknown \
    -Z build-std=panic_abort,std "${@:3}"
  "$WASM_BINDGEN" --target web --no-typescript --remove-name-section --remove-producers-section --out-dir "../public/prover/$1" \
    target/wasm32-unknown-unknown/release/qbtc_prover.wasm
}

build relaxed +simd128,+relaxed-simd --features relaxed-simd
build simd +simd128
