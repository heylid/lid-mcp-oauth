# lid-mcp-oauth: agent instructions

The MCP OAuth extension for Lid: the `mcp-oauth` credential type, a wasm component run by
lid-credentials' `typehost`. Public, MIT. Built-in: Lid pins this repository's commit (lid-profiles,
for `lid-extension.yaml`) and a release's `mcp-oauth-<version>.wasm` by sha256 (lid-credentials).
How work moves across Lid is in `heylid/lid-system-docs` `CONTRIBUTING.md`; this repository came
from epic heylid/lid-system-docs#109, whose contract (§1 threat model, §2 WIT 0.2.0, §4 this type)
binds it. Laid out like `lid-aws`.

## Layout

- `lid-extension.yaml`: the manifest (`credential_types`; the format is lid-system-docs
  `docs/extensions.md`).
- `credential-types/mcp-oauth/src/`: `lib.rs` (metadata, commands, refresh, apply, the component's
  exports), `discovery.rs` (RFC 9728, RFC 8414, OIDC, the client: CIMD or DCR), `token.rs` (the
  token endpoint), `urls.rs` (the checks on every URL), `quirks.rs` (provider quirks as data),
  `fields.rs`, `state.rs` (the stored state and the continuation), `redact.rs`, `net.rs` (the
  `Host` trait the logic is written against, the request budget), `util.rs`.
- `wit/0.2.0/`: vendored from lid-credentials; never edit here (see `wit/README.md`).
- `harness/`: wasmtime with typehost's 0.2.0 linker and limits, a fake network
  (`src/lib.rs`), and the tests (`tests/mcp_oauth.rs`: fake MCP and authorization servers;
  `tests/boundary.rs`). Keep its limits and its `http-request` rules equal to typehost's when
  either changes.
- `tools/componentize/`: core module to component, no WASI.
- `scripts/`: `build.sh`, `repro.sh`, `test.sh`, `check-wit.sh`. `docs/mcp-oauth.md`: the type's
  behavior.

## Commands

```sh
scripts/test.sh                                       # build the component, run every test
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --target wasm32-unknown-unknown -p lid-mcp-oauth-type --locked -- -D warnings
scripts/repro.sh                                      # two builds compared
scripts/check-wit.sh [branch]                         # wit/0.2.0 vs lid-credentials'
```

On the shared laptop, run cargo through `lid-cargo` (`CARGO_CMD=lid-cargo scripts/test.sh`).

## Rules

- **Never print a secret yourself**, not even to check its format: a key, a token, a `.env`
  or credentials file. Load it into an environment variable and check it by its length or by
  a request's status. (Guardrail 7 in
  [CONTRIBUTING](https://github.com/heylid/lid-system-docs/blob/main/CONTRIBUTING.md#guardrails).)
- **Clean up after your tests**: stop every process and remove every container your run
  started, and check (`ps`, `docker ps`) before you report done. A container that was already
  running belongs to other work: never reuse or stop it. (Guardrail 8.)
- **Security is the bar** (the epic's §1). The type talks to servers the user names, so every
  document is hostile: every URL passes `urls::https_url`, every answer is capped and strictly
  parsed, nothing a server says is echoed (an error shows a known error code at most), no
  secret (code, verifier, token, client secret) goes into an error or a log (`redact.rs`), and
  the token is applied only to the host of `server_url`. A new request path needs a hostile-input
  test in `harness/tests/mcp_oauth.rs`.
- **PKCE is S256 only**; the `iss` check stays; `state` is the host's.
- **Imports:** the component may import only `lid:credential-type/host` (and `/types`). No WASI:
  don't switch the build to `wasm32-wasip2`, and don't add a dependency that needs an OS.
- **Quirks are data** (`quirks.rs`): a provider's extra authorization parameters are a row, not
  code.
- **Stored data is a contract:** field names, `state`'s JSON (`v: 1`) and the continuation are
  read by later versions. Changing them needs a version and a reader for the old form.
- **wit/** changes come from lid-credentials only; its CI compares `wit/0.2.0/` with its own
  (`scripts/check-wit.sh` is the local check, using `gh`). **Releases:** as `lid-aws`: the build and tests
  run read-only; only the publish job holds a write token. `vX.Y.Z` tags only on `main`;
  `vX.Y.Z-rc.N` only on an `epic-*` branch (pre-releases for an epic's preview). The crate's
  version is bumped in the same PR. A pin's sha256 comes from a local `scripts/repro.sh
  <version>` on the tagged commit, never from the release notes. Never rewrite a published tag.
  Agents don't push tags unless asked.
- CI runs on GitHub-hosted runners (public repository): never runs-on or self-hosted labels.
