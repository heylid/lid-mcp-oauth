#!/usr/bin/env bash
# Builds the components, then runs every test (the harness loads dist/mcp-oauth.wasm).
#   scripts/test.sh [cargo test args...]      CARGO_CMD picks the cargo (default `cargo`).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
cargo=${CARGO_CMD:-cargo}
scripts/build.sh
LID_MCP_OAUTH_WASM="$root/dist/mcp-oauth.wasm" $cargo test --locked --workspace "$@"
