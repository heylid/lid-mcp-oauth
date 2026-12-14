//! The `mcp-oauth` credential type (lid:credential-type@0.2.0; contract §4 of
//! heylid/lid-system-docs#109): signs in to a remote MCP server with OAuth (the MCP authorization
//! specification) and applies the access token to that server's requests.
//!
//! The logic is written against [`net::Host`]; the component's exports (wasm32 only) pass the WIT
//! imports in. Nothing here trusts its input: every URL a document names is checked again
//! (§1.2), every answer is size-capped, parsed strictly and never echoed (§1.5).

#[allow(dead_code, clippy::all, unsafe_op_in_unsafe_fn)]
mod bindings {
    wit_bindgen::generate!({ path: "../../wit/0.2.0", world: "credential-type" });
}

pub mod discovery;
pub mod fields;
pub mod net;
pub mod quirks;
pub mod redact;
pub mod state;
pub mod token;
pub mod urls;
pub mod util;

pub use bindings::lid::credential_type::types::{
    AppliesTo, Callback, CommandDef, Delivery, ErrorKind, Field, FieldKind, OnResponseResult, OpenUrlStep, Refreshed,
    Request, ResponseMeta, Step, StepError, Stored, TypeMetadata,
};
use fields::Config;
use net::{Fail, Fetcher, Host};
use redact::Redactor;
use state::{ClientAuth, Continuation, State};
use token::{Auth, TokenError};

pub const SLUG: &str = "mcp-oauth";
pub const HEADERS: &[&str] = &["authorization"];
/// The longest URL an `open-url` step may carry (WIT: 8 KiB).
const MAX_OPEN_URL: usize = 8 * 1024;

pub fn metadata() -> TypeMetadata {
    TypeMetadata {
        slug: SLUG.into(),
        name: "MCP OAuth".into(),
        description: "Signs in to a remote MCP server with OAuth (the MCP authorization specification). The tokens stay in Lid and are applied only to that server.".into(),
        fields: fields::metadata_fields(),
        commands: vec![
            CommandDef { name: "connect".into(), label: "Connect".into(), applies_to: AppliesTo::New },
            CommandDef { name: "sign_in_again".into(), label: "Sign in again".into(), applies_to: AppliesTo::Existing },
        ],
        // The apply host is the host of `server_url`, fixed when the credential is created.
        host_patterns: vec![],
        headers: HEADERS.iter().map(|s| s.to_string()).collect(),
        body_hash: false,
        delivery: Delivery::Proxy,
        on_response: false,
        bound_hosts: Some(fields::SERVER_URL.into()),
    }
}

fn refused(message: impl Into<String>) -> Step {
    Step::Error(StepError {
        kind: ErrorKind::Refused,
        message: message.into(),
    })
}

fn fail_step(f: Fail, red: &Redactor) -> Step {
    let (kind, m) = match f {
        Fail::Refused(m) => (ErrorKind::Refused, m),
        Fail::Provider(m) => (ErrorKind::Provider, m),
    };
    Step::Error(StepError {
        kind,
        message: red.clean(&m, 300),
    })
}

fn field<'a>(s: &'a Stored, name: &str) -> Option<&'a str> {
    s.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn secret<'a>(s: &'a Stored, name: &str) -> Option<&'a str> {
    s.secrets.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

// ---- commands ----

pub fn command<H: Host>(
    h: &mut H,
    name: &str,
    input: &[(String, String)],
    existing: Option<&Stored>,
    continuation: Option<&[u8]>,
    callback: Option<&Callback>,
) -> Step {
    let Some(callback) = callback else {
        return refused("Lid gave no sign-in callback");
    };
    match (name, existing) {
        ("connect", Some(_)) => return refused("connect is for a new credential"),
        ("sign_in_again", None) => return refused("sign_in_again is for an existing credential"),
        ("connect" | "sign_in_again", _) => {}
        _ => return refused("unknown command"),
    }
    if let Some(c) = continuation {
        return finish(h, name, existing, input, c, callback);
    }
    let cfg = if name == "connect" {
        if input.is_empty() {
            return Step::Form((fields::form_fields(), Vec::new()));
        }
        match Config::from_values(input) {
            Ok(c) => c,
            Err(e) => return refused(e),
        }
    } else {
        if !input.is_empty() {
            return refused("sign_in_again takes no values");
        }
        let ex = existing.expect("checked above");
        match Config::from_values(&ex.fields) {
            Ok(c) => c,
            Err(_) => return refused("the credential's settings are unreadable"),
        }
    };
    start(h, name, &cfg, callback)
}

/// Discovery, the client, and the authorization URL.
fn start<H: Host>(h: &mut H, name: &str, cfg: &Config, cb: &Callback) -> Step {
    let red = Redactor::default();
    match start_inner(h, name, cfg, cb, &red) {
        Ok(step) => step,
        Err(f) => fail_step(f, &red),
    }
}

fn start_inner<H: Host>(h: &mut H, name: &str, cfg: &Config, cb: &Callback, red: &Redactor) -> Result<Step, Fail> {
    // The environment's callback URL, as the host gave it, and the host's `state`.
    urls::https_url(&cb.redirect_uri).map_err(|_| Fail::Refused("Lid's callback address is not usable".into()))?;
    if cb.state.is_empty() || cb.state.len() > 256 || !cb.state.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Fail::Refused("Lid's sign-in state is not usable".into()));
    }
    let (found, client) = {
        let mut f = Fetcher::new(h, red);
        let found = discovery::discover(&mut f, &cfg.server_url)?;
        let client = discovery::choose_client(&mut f, &found.server, &cb.redirect_uri, &cb.client_metadata_url)?;
        (found, client)
    };
    let verifier = {
        let bytes = h.random_bytes(32);
        if bytes.len() != 32 {
            return Err(Fail::Provider("Lid's random source gave no bytes".into()));
        }
        util::base64url(&bytes)
    };
    let challenge = util::base64url(&util::sha256(verifier.as_bytes()));
    // The user's scopes, else the `WWW-Authenticate` header's, else the resource's.
    let scope = cfg
        .scopes
        .clone()
        .or_else(|| found.scope_hint.clone())
        .or_else(|| default_scopes(&found.scopes_supported));
    let s = &found.server;
    let mut params: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", &client.id),
        ("redirect_uri", &cb.redirect_uri),
        ("state", &cb.state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ];
    if let Some(sc) = &scope {
        params.push(("scope", sc));
    }
    params.push(("resource", &found.resource));
    let hosts = [
        urls::host_of(&s.authorization_endpoint),
        urls::host_of(&s.token_endpoint),
    ];
    let issuer_host = urls::https_url(&s.issuer).ok();
    let mut all_hosts = hosts.to_vec();
    if let Some(u) = &issuer_host {
        all_hosts.push(urls::host_of(u));
    }
    let extra = quirks::extra_params(&all_hosts);
    for (k, v) in &extra {
        params.push((k, v));
    }
    // An endpoint with a query of its own keeps it, but may not carry a parameter of ours (a
    // duplicate is ambiguous: the server could read either).
    let base = s.authorization_endpoint.as_str();
    if s.authorization_endpoint
        .query_pairs()
        .any(|(k, _)| params.iter().any(|(ours, _)| *ours == k))
    {
        return Err(Fail::Refused(
            "this authorization server's authorization endpoint already carries sign-in parameters".into(),
        ));
    }
    let url = format!(
        "{base}{}{}",
        if base.contains('?') { '&' } else { '?' },
        util::form_encode(&params)
    );
    if url.len() > MAX_OPEN_URL {
        return Err(Fail::Refused("the authorization address is too long".into()));
    }
    let cont = Continuation {
        v: 1,
        command: name.to_string(),
        server_url: cfg.server_url.clone(),
        resource: found.resource.clone(),
        scopes: cfg.scopes.clone(),
        redirect_uri: cb.redirect_uri.clone(),
        client_id: client.id.clone(),
        client_secret: client.secret.clone(),
        client_auth: client.auth,
        token_endpoint: s.token_endpoint.as_str().to_string(),
        issuer: s.issuer.clone(),
        iss_supported: s.iss_supported,
        verifier,
    }
    .encode()
    .map_err(|e| Fail::Refused(e.into()))?;
    let au = urls::host_of(&s.authorization_endpoint);
    Ok(Step::OpenUrl(OpenUrlStep {
        url,
        message: Some(format!(
            "Sign in at {au} to let Lid use {}.",
            urls::host_of(&urls::https_url(&cfg.server_url).map_err(|e| Fail::Refused(e.into()))?)
        )),
        continuation: cont,
    }))
}

/// The resource's `scopes_supported`, when the user gave none: as many as fit in 512 characters.
fn default_scopes(supported: &[String]) -> Option<String> {
    let mut out = String::new();
    for s in supported {
        if !fields::is_scopes(s) {
            continue;
        }
        if out.len() + s.len() + 1 > fields::MAX_SCOPES {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(s);
    }
    (!out.is_empty()).then_some(out)
}

/// The sign-in came back (`input` holds the query's `code`, `iss`, `error`, `error_description`).
fn finish<H: Host>(
    h: &mut H,
    name: &str,
    existing: Option<&Stored>,
    input: &[(String, String)],
    cont: &[u8],
    cb: &Callback,
) -> Step {
    let mut red = Redactor::default();
    let c = match Continuation::decode(cont) {
        Ok(c) => c,
        Err(e) => return refused(e),
    };
    red.add(&c.verifier);
    if let Some(s) = &c.client_secret {
        red.add(s);
    }
    match finish_inner(h, name, existing, input, &c, cb, &mut red) {
        Ok(step) => step,
        Err(f) => fail_step(f, &red),
    }
}

fn get<'a>(input: &'a [(String, String)], key: &str) -> Option<&'a str> {
    input.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn finish_inner<H: Host>(
    h: &mut H,
    name: &str,
    existing: Option<&Stored>,
    input: &[(String, String)],
    c: &Continuation,
    cb: &Callback,
    red: &mut Redactor,
) -> Result<Step, Fail> {
    if c.command != name || c.redirect_uri != cb.redirect_uri {
        return Err(Fail::Refused("the sign-in doesn't belong to this command".into()));
    }
    if let Some(ex) = existing {
        // A sign-in again is for the same server.
        if field(ex, fields::SERVER_URL) != Some(c.server_url.as_str()) {
            return Err(Fail::Refused("the sign-in is for another server".into()));
        }
    }
    if let Some(code) = get(input, "code") {
        red.add(code);
    }
    // Mix-up (RFC 9207 §2.4, contract §1.4), also on an error response: `iss` is the discovered issuer, and required when the server
    // says it sends it.
    match get(input, "iss") {
        Some(iss) if !urls::same_issuer(iss, &c.issuer) => {
            return Err(Fail::Refused(
                "the sign-in came back from another authorization server".into(),
            ));
        }
        None if c.iss_supported => {
            return Err(Fail::Refused("the sign-in came back without its issuer".into()));
        }
        _ => {}
    }
    if let Some(err) = get(input, "error") {
        let code = if (1..=40).contains(&err.len()) && err.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            err
        } else {
            "error"
        };
        let why = get(input, "error_description")
            .map(|d| red.clean(d, 200))
            .filter(|d| !d.is_empty());
        return Err(Fail::Refused(match why {
            Some(w) => format!("the sign-in was not completed ({code}): {w}"),
            None => format!("the sign-in was not completed ({code})"),
        }));
    }
    let Some(code) = get(input, "code").filter(|c| !c.is_empty() && c.len() <= 4096) else {
        return Err(Fail::Refused(
            "the sign-in isn't finished: complete it in the browser".into(),
        ));
    };
    let endpoint = urls::https_url(&c.token_endpoint).map_err(|_| Fail::Refused("the sign-in is unreadable".into()))?;
    // Fetch hosts are never replaced (contract §2): a sign-in again keeps the credential's, and
    // the token endpoint must be on one. A server that moved its authorization server needs a new
    // credential.
    let token_host = urls::host_of(&endpoint).to_string();
    let fetch_hosts = match existing {
        Some(ex) if ex.fetch_hosts.contains(&token_host) => ex.fetch_hosts.clone(),
        Some(_) => {
            return Err(Fail::Refused(
                "this server's token endpoint is on another host than the credential's: delete the credential and connect again".into(),
            ));
        }
        None => vec![token_host],
    };
    let now = h.now();
    let tokens = {
        let mut f = Fetcher::new(h, red);
        let auth = Auth {
            client_id: &c.client_id,
            secret: c.client_secret.as_deref(),
            method: c.client_auth,
        };
        token::request(
            &mut f,
            endpoint.as_str(),
            &auth,
            vec![
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &c.redirect_uri),
                ("code_verifier", &c.verifier),
                ("resource", &c.resource),
            ],
            now,
        )
    };
    let tokens = match tokens {
        Ok(t) => t,
        Err(e) => return Err(e.into_fail()),
    };
    red.add(&tokens.access_token);
    if let Some(r) = &tokens.refresh_token {
        red.add(r);
    }
    let mut secrets = vec![("access_token".to_string(), tokens.access_token)];
    if let Some(r) = tokens.refresh_token {
        secrets.push(("refresh_token".to_string(), r));
    }
    if let Some(s) = &c.client_secret
        && c.client_auth != ClientAuth::None
    {
        secrets.push(("client_secret".to_string(), s.clone()));
    }
    let state = State {
        v: 1,
        client_id: c.client_id.clone(),
        client_auth: c.client_auth,
        token_endpoint: endpoint.as_str().to_string(),
        issuer: c.issuer.clone(),
        resource: Some(c.resource.clone()),
    }
    .encode()
    .map_err(|e| Fail::Refused(e.into()))?;
    let fields = match existing {
        Some(ex) => ex.fields.clone(),
        None => Config {
            server_url: c.server_url.clone(),
            scopes: c.scopes.clone(),
        }
        .to_values(),
    };
    Ok(Step::Store(Stored {
        secrets,
        fields,
        state,
        expires_at: tokens.expires_at,
        fetch_hosts,
    }))
}

// ---- refresh ----

pub fn refresh<H: Host>(h: &mut H, current: &Stored) -> Refreshed {
    let mut red = Redactor::default();
    for (_, v) in &current.secrets {
        red.add(v);
    }
    let st = match State::decode(&current.state) {
        Ok(s) => s,
        Err(e) => return Refreshed::NeedsReauth(e.into()),
    };
    let Some(refresh_token) = secret(current, "refresh_token") else {
        return Refreshed::NeedsReauth("the sign-in has no refresh token: sign in again".into());
    };
    let Some(server_url) = field(current, fields::SERVER_URL) else {
        return Refreshed::Failed("the credential's settings are unreadable".into());
    };
    let Ok(endpoint) = urls::https_url(&st.token_endpoint) else {
        return Refreshed::Failed("the credential's token endpoint is not usable".into());
    };
    if !current.fetch_hosts.iter().any(|f| f == urls::host_of(&endpoint)) {
        return Refreshed::Failed("the credential's token endpoint is not one of its hosts".into());
    }
    let now = h.now();
    let r = {
        let mut f = Fetcher::new(h, &red);
        let auth = Auth {
            client_id: &st.client_id,
            secret: secret(current, "client_secret"),
            method: st.client_auth,
        };
        token::request(
            &mut f,
            endpoint.as_str(),
            &auth,
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("resource", st.resource.as_deref().unwrap_or(server_url)),
            ],
            now,
        )
    };
    match r {
        Ok(t) => {
            // A returned refresh token replaces the old one (rotation); else the old one stays.
            let new_refresh = t.refresh_token.unwrap_or_else(|| refresh_token.to_string());
            let mut secrets = vec![
                ("access_token".to_string(), t.access_token),
                ("refresh_token".to_string(), new_refresh),
            ];
            if let Some(s) = secret(current, "client_secret") {
                secrets.push(("client_secret".to_string(), s.to_string()));
            }
            Refreshed::New(Stored {
                secrets,
                fields: current.fields.clone(),
                state: current.state.clone(),
                // There is a refresh token, so the answer always has an expiry.
                expires_at: t.expires_at.or(Some(now + token::DEFAULT_LIFETIME)),
                fetch_hosts: current.fetch_hosts.clone(),
            })
        }
        Err(TokenError::Grant(m)) => Refreshed::NeedsReauth(red.clean(&format!("{m}: sign in again"), 300)),
        Err(TokenError::Refused(m) | TokenError::Transient(m)) => Refreshed::Failed(red.clean(&m, 300)),
    }
}

// ---- apply ----

pub fn apply<H: Host>(h: &H, req: &Request, current: &Stored) -> Result<Vec<(String, String)>, String> {
    let server = field(current, fields::SERVER_URL).ok_or("the credential has no server")?;
    let server = urls::https_url(server).map_err(|_| "the credential's server is not usable")?;
    let target = urls::https_url(&req.url).map_err(|_| "this credential applies to https requests only")?;
    if urls::host_of(&target) != urls::host_of(&server) {
        return Err(format!("this credential applies to {} only", urls::host_of(&server)));
    }
    let token = secret(current, "access_token").ok_or("the credential has no access token")?;
    if current.expires_at.is_some_and(|e| e <= h.now()) {
        return Err("the credential's access token has expired".into());
    }
    Ok(vec![("authorization".to_string(), format!("Bearer {token}"))])
}

pub fn on_response(_meta: &ResponseMeta) -> OnResponseResult {
    OnResponseResult::Allow
}

// ---- the component's exports ----

#[cfg(target_arch = "wasm32")]
mod component {
    use super::bindings::lid::credential_type::host;
    use super::*;

    struct Wasm;

    impl Host for Wasm {
        fn http(&mut self, req: net::HttpReq) -> Result<net::HttpResp, String> {
            host::http_request(&host::HttpReq {
                method: req.method,
                url: req.url,
                headers: req.headers,
                body: req.body,
            })
            .map(|r| net::HttpResp {
                status: r.status,
                headers: r.headers,
                body: r.body,
            })
        }
        fn now(&self) -> u64 {
            host::now()
        }
        fn log(&mut self, line: &str) {
            host::log(line)
        }
        fn random_bytes(&mut self, n: u32) -> Vec<u8> {
            host::random_bytes(n)
        }
    }

    struct Component;

    impl bindings::Guest for Component {
        fn metadata() -> TypeMetadata {
            super::metadata()
        }
        fn command(
            name: String,
            input: Vec<(String, String)>,
            existing: Option<Stored>,
            continuation: Option<Vec<u8>>,
            callback: Option<Callback>,
        ) -> Step {
            super::command(
                &mut Wasm,
                &name,
                &input,
                existing.as_ref(),
                continuation.as_deref(),
                callback.as_ref(),
            )
        }
        fn refresh(current: Stored) -> Refreshed {
            super::refresh(&mut Wasm, &current)
        }
        fn apply(req: Request, current: Stored) -> Result<Vec<(String, String)>, String> {
            super::apply(&Wasm, &req, &current)
        }
        fn on_response(meta: ResponseMeta) -> OnResponseResult {
            super::on_response(&meta)
        }
    }

    bindings::export!(Component with_types_in bindings);
}
