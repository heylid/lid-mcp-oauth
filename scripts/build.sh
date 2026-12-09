#!/usr/bin/env bash
# Builds every credential type to a component in dist/: dist/<type>.wasm and dist/SHA256SUMS.
#
#   scripts/build.sh [version]
#
# With a version (a release), the files are named <type>-<version>.wasm. The build is
# reproducible: a pinned toolchain (rust-toolchain.toml), Cargo.lock, no paths in the output
# (remapped), no debug info, one codegen unit. scripts/repro.sh builds twice and compares.
#
# The core module is built for wasm32-unknown-unknown, not wasm32-wasip2: Rust's std for
# wasip2 imports wasi:cli, wasi:io and wasi:clocks, which typehost does not link (contract
# §1.1). tools/componentize wraps the module into a component with no WASI adapter.
#
# CARGO_CMD picks the cargo to run (default `cargo`; on the shared laptop, `lid-cargo`).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
cargo=${CARGO_CMD:-cargo}
version=${1:-}
target_dir=${CARGO_TARGET_DIR:-$root/target}
cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}

$cargo build --locked --release -p componentize

# Only the wasm target's crates get these flags (with --target, build scripts and proc macros
# don't), so the host build's cache is not disturbed.
export RUSTFLAGS="--remap-path-prefix=$root=/lid-mcp-oauth --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup"

types=(mcp-oauth)
mkdir -p dist
rm -f dist/*.wasm dist/SHA256SUMS
$cargo build --locked --release --target wasm32-unknown-unknown -p lid-mcp-oauth-type
for t in "${types[@]}"; do
  name=$t${version:+-$version}
  "$target_dir/release/componentize" "$target_dir/wasm32-unknown-unknown/release/${t//-/_}.wasm" "dist/$name.wasm"
done
(cd dist && sha256sum -- *.wasm > SHA256SUMS && cat SHA256SUMS)
