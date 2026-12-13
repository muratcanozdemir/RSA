#!/bin/sh
# Build the demo page into web/dist. Needs the wasm32-unknown-unknown target and
# wasm-bindgen-cli at the same version as the wasm-bindgen crate in Cargo.lock.
set -eu
cd "$(dirname "$0")"
cargo build --locked --release --target wasm32-unknown-unknown
rm -rf dist
cp -r static dist
wasm-bindgen --target web --no-typescript --out-dir dist/pkg \
    "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/rsa_demo_web.wasm"
