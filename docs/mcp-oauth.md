# The `mcp-oauth` credential type

What the type does at each call of `lid:credential-type@0.2.0` (`wit/0.2.0/`). The contract is
heylid/lid-system-docs#109 (§4 for this type, §1 for the threat model). Times are seconds since
the epoch, from the host's `now()`.

## Metadata

- Slug `mcp-oauth`. **`bound-hosts: server_url`**: the credential's apply host is the host of its
  `server_url`, fixed when it is created. `host-patterns` is empty. Header `authorization`; no body
  hash; `on-response` is not used; delivery `proxy`.
- Fields: `server_url` (kind `url`, required, at most 2 KiB) and `scopes` (string, optional, names
  separated by single spaces, at most 512 characters; the type checks it again by hand and a
  harness test compares the check with the pattern). Also `access_token`, `refresh_token` and
  `client_secret`, optional `secret` fields: the host requires each stored secret to be a
  declared secret field. They are hidden (`shown-when` a value that never occurs) and the form
  `connect` returns holds only `server_url` and `scopes`; the type refuses any other field in the
  user's input.
- Commands: `connect` (new) and `sign_in_again` (existing; the same flow from the stored
  `server_url` and `scopes`, no values). `connect` with no values returns the form.

## Sign-in (`connect`, `sign_in_again`)

1. **Protected-resource metadata (RFC 9728):** `/.well-known/oauth-protected-resource<path>`,
   else the same at the origin, else the `resource_metadata` of the `WWW-Authenticate` header of
   an unauthenticated `POST` to `server_url` (a 401). Its `resource` must be `server_url` (or its
   origin); the first entry of `authorization_servers` is the issuer. Metadata that is not found
   is an error ("this server doesn't publish OAuth metadata"): there is no fallback that treats
   the server's own origin as the authorization server.
2. **Authorization server metadata:** RFC 8414 with the issuer's path inserted, else at the
   origin, else `openid-configuration` (inserted, then appended). Its `issuer` must equal the
   issuer named in step 1 (an exact string comparison). A document that is not JSON, or is for
   another issuer, is skipped; a document that names a URL the type may not use is refused.
   **PKCE `S256` must be listed**, or the server is refused. **The authorization, token and
   registration endpoints must be on the issuer's host** ("this authorization server's endpoints
   are on another host than its issuer"), so a hostile server can't pair a legitimate
   authorization endpoint with a token endpoint of its own, which would get the code and the
   PKCE verifier. A provider that really splits them is a row in `quirks::ENDPOINT_HOSTS`
   (issuer host to the other hosts its endpoints may use); it starts empty. A document of more than 256 KiB is
   refused (the host's cap is 1 MiB).
3. **The client:** if the metadata says `client_id_metadata_document_supported: true`, the
   `client_id` is the `client-metadata-url` the host supplies (lid-credentials serves the
   document). Else dynamic client registration at `registration_endpoint` (`redirect_uris`,
   `client_name: Lid`, the two grant types, `token_endpoint_auth_method: none`); a registration
   that insists on a secret (`client_secret_post` or `client_secret_basic`) is accepted and the
   secret is kept sealed. A new client at each connect. Neither: "this server needs a client
   registered in advance, which Lid doesn't support yet".
4. **The authorization URL** (`open-url`, with the host in the message): `response_type=code`,
   `client_id`, `redirect_uri` and `state` as the host supplied them, `code_challenge` (S256 of a
   43-character verifier from `random-bytes(32)`), `scope` (the field, else the `scope` of the
   `WWW-Authenticate` header when discovery went through one, else the resource's
   `scopes_supported` up to 512 characters, else none), `resource` = the resource metadata's
   `resource` in canonical form (lower-case host, no terminating slash; RFC 8707; it matches
   `server_url`, or its origin), and
   the **quirks** for the authorization server's host (`src/quirks.rs`, data: `auth.atlassian.com`
   gets `audience=api.atlassian.com`). An authorization endpoint with a query of its own keeps
   it; one that already carries a parameter of ours is refused. The continuation holds the verifier, the client (and a DCR
   secret), the endpoints, the issuer, whether the server sends `iss`, and the scopes field.
5. **The callback** (the command again, with the continuation and `code`, `iss`, `error`,
   `error_description`): the **`iss` check** (RFC 9207, on an error response too): when `iss` is
   present it must be the issuer; when the server advertised
   `authorization_response_iss_parameter_supported` it must be present. An `error` becomes an
   error step (the code, and the description cut to 200 characters and redacted). Then the code exchange at the token endpoint (form-encoded: `grant_type`,
   `code`, `redirect_uri`, `code_verifier`, `client_id`, `resource`, and the client secret if any:
   in the body or as Basic) and `store`.

## What is stored

- Secrets: `access_token`, `refresh_token` (if issued), `client_secret` (a DCR secret, if any).
- Fields: `server_url`, `scopes` (if given). State (`v: 1`): `client_id`, `client_auth`
  (`none`, `post`, `basic`), `token_endpoint`, `issuer`.
- `expires-at`: from `expires_in`; **one hour** when it is absent and there is a refresh token
  (the scheduler refreshes only a credential with an expiry); none when there is neither.
- `fetch-hosts`: the token endpoint's host. Never replaced (contract §2): `sign_in_again` returns
  the credential's own, and refuses a sign-in whose token endpoint is on none of them.
- Tokens are checked before they are stored (printable ASCII, at most 16 KiB; `token_type`
  `bearer`).

## Refresh

The refresh-token grant at the stored token endpoint (which must be one of the fetch hosts), with
`resource`. A returned refresh token **replaces** the old one (rotation); if none is returned
the old one stays. `invalid_grant`, `invalid_client`, `unauthorized_client`, `invalid_scope` and
`unsupported_grant_type` (also in an answer with a 2xx status), or no refresh token, answer
`needs-reauth`. A server error, throttling, a redirect, a network failure or an
unreadable answer answer `failed` (the host retries with backoff). The host serializes the
refreshes of one credential (`refresh_one`), so a rotating token is used once.

## Apply

`authorization: Bearer <access_token>`, only for a request to `server_url`'s host (https), and
not after `expires-at`.

## What the type refuses (contract §1)

- Every URL read from a document, and the server URL, must be https on 443 with a DNS name: no IP
  literal in any spelling, no internal name (`localhost`, `.local`, `.internal`, `.svc`,
  `.cluster.local`, `.arpa` and a name without a dot), no user info, no fragment, at most 2 KiB
  (`src/urls.rs`). The host checks again (`SafeResolver`).
- No redirect is followed (a redirect is a miss, and the target is never asked); at most 8
  requests per call (the type counts and stops first); answers are capped (256 KiB for metadata,
  64 KiB for token and registration answers) and parsed strictly.
- An error shows only a known error code, never the server's text (except a callback's
  description, redacted and cut). Every secret the type holds (code, verifier, tokens, a client
  secret) is redacted from every message, also in base64 and URL-encoded forms. A log line
  holds a URL without its query.
- `sign_in_again` runs against an existing credential, so the host lets it reach only the apply
  host and the stored fetch hosts, and fetch hosts are never replaced: a server whose
  authorization server has moved to another host can't be signed in again; the credential is
  deleted and connected anew.
- Known and left as is: the request budget is 8 per call and discovery's worst case uses all of
  them (so a `WWW-Authenticate` scope is read only when discovery went through the probe); the
  Atlassian authorization server's hosts are checked by hand on a preview.

## Tests

`credential-types/mcp-oauth` unit tests (URL checks, PKCE's RFC 7636 vector, token parsing,
quirks, fields). `harness/tests/mcp_oauth.rs` runs the built component in wasmtime with the
host's limits against a fake MCP server and authorization server: CIMD, DCR (with and without a
secret), every discovery fallback, the callback and `iss`, rotation, `invalid_grant`, `apply`,
`sign_in_again`, and hostile metadata (http, IP literals, private names, redirects, 2 MiB and 300
KiB documents, a server without S256, mismatched issuer or resource, token answers that are huge,
malformed or echo a secret).
