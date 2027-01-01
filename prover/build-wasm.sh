#!/usr/bin/env bash
# Builds the browser prover into ../public/prover: relaxed/ (fast, needs relaxed
# SIMD) and simd/ (for other browsers, and for the server's key builder).
#
# Needs a nightly Rust toolchain with rust-src (threads in WebAssembly are not
# stable yet) and wasm-bindgen-cli in the version Cargo.lock names.
# RUSTUP_TOOLCHAIN and WASM_BINDGEN select others than the defaults.
set -euo pipefail
cd "$(dirname "$0")"
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-nightly}
# Fat LTO hands module-level assembly to an assembler without SIMD enabled.
export CARGO_PROFILE_RELEASE_LTO=off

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
  "${WASM_BINDGEN:-wasm-bindgen}" --target web --no-typescript --remove-name-section --remove-producers-section --out-dir "../public/prover/$1" \
    target/wasm32-unknown-unknown/release/qbtc_prover.wasm
}

build relaxed +simd128,+relaxed-simd --features relaxed-simd
build simd +simd128
