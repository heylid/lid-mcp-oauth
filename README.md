# lid-mcp-oauth

The MCP OAuth extension for [Lid](https://heylid.com): OAuth 2.1 for remote MCP servers (the
[MCP authorization specification](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)).
It is built into Lid, like [`lid-aws`](https://github.com/heylid/lid-aws): Lid pins a commit of
this repository for the manifest and a release of it for the compiled credential type.

## What it does

It holds the **`mcp-oauth` credential type**: a WebAssembly component that Lid runs inside its
credential service, in a sandboxed wasm runtime. You give it the URL of an MCP server; it finds the
server's authorization server (RFC 9728, RFC 8414, OpenID Connect discovery), uses Lid's client
metadata document or registers a client (RFC 7591), and sends you to sign in (PKCE with S256,
RFC 8707 `resource`). Lid keeps the access and refresh tokens, refreshes them (a rotated refresh
token replaces the old one) and applies the access token as `Authorization: Bearer` to requests
for that server's host, and only that host. The tokens never enter a sandbox. Linear and
Atlassian use it, and so can any remote MCP server you add by hand. A revoked sign-in puts the
credential in `needs_reauth`; "Sign in again" starts the flow again.

The details (discovery order, what is stored, what is refused) are in
[`docs/mcp-oauth.md`](docs/mcp-oauth.md).

## How it is laid out

```
lid-extension.yaml          the extension: name, title, its credential type
credential-types/mcp-oauth/ the `mcp-oauth` type: a Rust crate compiled to a component
wit/0.2.0/                  lid:credential-type@0.2.0, vendored from lid-credentials (see wit/README.md)
harness/                    tests only: runs the component the way Lid's typehost does, against
                            a fake MCP server and authorization server
tools/componentize/         wraps the compiled module into a component (no WASI)
scripts/                    build.sh, repro.sh, test.sh, check-wit.sh
```

## Development

Rust is pinned by `rust-toolchain.toml` (with the `wasm32-unknown-unknown` target).

```sh
scripts/build.sh              # dist/mcp-oauth.wasm and dist/SHA256SUMS
scripts/test.sh               # build, then every test (the harness runs dist/mcp-oauth.wasm)
scripts/repro.sh              # two builds from scratch at different paths; fails if they differ
scripts/check-wit.sh [branch] # wit/0.2.0 against lid-credentials' (needs gh with access to it)
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --target wasm32-unknown-unknown -p lid-mcp-oauth-type --locked -- -D warnings
```

`CARGO_CMD` makes the scripts run another cargo (e.g. a wrapper that limits jobs).

**Why not `wasm32-wasip2`.** Rust's standard library for `wasm32-wasip2` makes the component import
`wasi:cli`, `wasi:io` and `wasi:clocks`, and Lid's host links nothing but its own `host` interface.
The type is built for `wasm32-unknown-unknown` and wrapped into a component by `tools/componentize`
(no WASI adapter); its only imports are `lid:credential-type/host` and `/types`.

**CI** (`.github/workflows/ci.yml`, GitHub-hosted runners: this repository is public): fmt,
clippy, the build, the tests and the reproducibility check. `wit/0.2.0/` is compared with
lid-credentials' from lid-credentials' CI, which can read this public repository (as for
`lid-aws`); `scripts/check-wit.sh` is the same check, run by hand.

## Releases

As [`lid-aws`](https://github.com/heylid/lid-aws#releases): a tag `vX.Y.Z` (on `main`) or
`vX.Y.Z-rc.N` (on an `epic-*` branch, a pre-release) matching the version in
`credential-types/mcp-oauth/Cargo.toml` builds the component twice from scratch, compares, runs
the tests on the result, and publishes `mcp-oauth-<version>.wasm` and `SHA256SUMS`. Lid pins a
release's URL and sha256; **take the sha256 for a pin from a local `scripts/repro.sh <version>`
run on the tagged commit**, not from the release's own files.

A change to a field, to what is stored or to the continuation is a change to every stored
`mcp-oauth` credential in Lid: it must read what earlier versions stored.

## License

MIT, see [`LICENSE`](LICENSE).
