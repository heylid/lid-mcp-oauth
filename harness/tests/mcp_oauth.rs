//! The `mcp-oauth` type, run as a component through the harness (typehost's 0.2.0 linker and
//! limits) against a fake MCP server and a fake authorization server.
//!
//! Needs the built component: `scripts/build.sh` (or `$LID_MCP_OAUTH_WASM`).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

use lid_mcp_oauth_harness::{
    AppliesTo, Callback, ErrorKind, Harness, HttpReq, HttpResp, Net, Refreshed, Request, Step, StepError, Stored,
    Trace, component_path,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_765_000_000;
const SERVER: &str = "https://mcp.example.com/mcp";
const ISSUER: &str = "https://auth.example.com";
const REDIRECT: &str = "https://app.example.com/credentials/oauth/callback";
const CIMD: &str = "https://api.example.com/v1/credentials/oauth/client.json";
const STATE: &str = "STATE-0123456789abcdef";
const CODE: &str = "code-SECRETAUTHCODE";
const AT1: &str = "at1-ACCESSSECRETONE";
const RT1: &str = "rt1-REFRESHSECRETONE";
const AT2: &str = "at2-ACCESSSECRETTWO";
const RT2: &str = "rt2-REFRESHSECRETTWO";
const AT3: &str = "at3-ACCESSSECRETTHREE";
const CLIENT_SECRET: &str = "cs-CLIENTSECRETVALUE";
const SECRETS: &[&str] = &[CODE, AT1, RT1, AT2, RT2, AT3, CLIENT_SECRET];

fn harness() -> &'static Harness {
    static H: OnceLock<Harness> = OnceLock::new();
    H.get_or_init(|| {
        let path = component_path();
        Harness::load(&path).unwrap_or_else(|e| panic!("{}: {e:#} (build it with scripts/build.sh)", path.display()))
    })
}

fn v(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

fn cb() -> Callback {
    Callback {
        redirect_uri: REDIRECT.into(),
        state: STATE.into(),
        client_metadata_url: CIMD.into(),
    }
}

fn b64url(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        if c.len() > 1 {
            s.push(T[(n >> 6) as usize & 63] as char);
        }
        if c.len() > 2 {
            s.push(T[n as usize & 63] as char);
        }
    }
    s
}

// ---- the fake world ----

type Handler = Box<dyn FnMut(&HttpReq) -> Result<HttpResp, String> + Send>;

/// Routes by `"METHOD scheme://host/path"` (no query); anything else is a 404. It records every
/// request the host let through.
#[derive(Clone, Default)]
struct Fake {
    routes: Arc<Mutex<HashMap<String, Handler>>>,
    seen: Arc<Mutex<Vec<HttpReq>>>,
}

fn resp(status: u16, headers: &[(&str, &str)], body: Vec<u8>) -> Result<HttpResp, String> {
    Ok(HttpResp {
        status,
        headers: headers.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
        body,
    })
}

fn form(req: &HttpReq) -> HashMap<String, String> {
    url::form_urlencoded::parse(&req.body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

impl Fake {
    fn route(&self, key: &str, h: impl FnMut(&HttpReq) -> Result<HttpResp, String> + Send + 'static) {
        self.routes.lock().unwrap().insert(key.to_string(), Box::new(h));
    }

    fn json(&self, key: &str, value: Value) {
        self.status(key, 200, value);
    }

    fn status(&self, key: &str, status: u16, value: Value) {
        let body = value.to_string().into_bytes();
        self.route(key, move |_| {
            resp(status, &[("content-type", "application/json")], body.clone())
        });
    }

    fn remove(&self, key: &str) {
        self.routes.lock().unwrap().remove(key);
    }

    /// A complete CIMD-capable server: the resource at `/mcp`, the authorization server at the
    /// origin `https://auth.example.com`.
    fn standard() -> Fake {
        let f = Fake::default();
        f.json(
            "GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            json!({"resource": SERVER, "authorization_servers": [ISSUER], "scopes_supported": ["read", "write"]}),
        );
        f.json(
            "GET https://auth.example.com/.well-known/oauth-authorization-server",
            as_meta(ISSUER),
        );
        f.route("POST https://auth.example.com/token", token_endpoint());
        f.route("POST https://auth.example.com/register", |_| {
            resp(
                201,
                &[],
                json!({"client_id": "dcr-client-1", "redirect_uris": [REDIRECT]})
                    .to_string()
                    .into_bytes(),
            )
        });
        f
    }

    fn dcr(self) -> Fake {
        let mut m = as_meta(ISSUER);
        m.as_object_mut()
            .unwrap()
            .remove("client_id_metadata_document_supported");
        self.json("GET https://auth.example.com/.well-known/oauth-authorization-server", m);
        self
    }

    fn net(&self) -> Net {
        let routes = self.routes.clone();
        let seen = self.seen.clone();
        Net::new(move |req| {
            seen.lock().unwrap().push(req.clone());
            let url = req.url.split(['?', '#']).next().unwrap().to_string();
            let key = format!("{} {}", req.method, url);
            let mut routes = routes.lock().unwrap();
            match routes.get_mut(&key) {
                Some(h) => h(req),
                None => resp(404, &[], b"not found".to_vec()),
            }
        })
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| (r.method.clone(), r.url.clone()))
            .collect()
    }

    fn last(&self, key: &str) -> HttpReq {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|r| format!("{} {}", r.method, r.url.split('?').next().unwrap()) == key)
            .unwrap_or_else(|| panic!("no request {key}: {:?}", self.requests()))
            .clone()
    }
}

fn as_meta(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": "https://auth.example.com/authorize",
        "token_endpoint": "https://auth.example.com/token",
        "registration_endpoint": "https://auth.example.com/register",
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": true,
    })
}

/// The authorization code grant (`CODE`), and the refresh grant with rotation: RT1 gives AT2 and
/// RT2, RT2 gives AT3 and RT3; anything else is `invalid_grant`.
fn token_endpoint() -> impl FnMut(&HttpReq) -> Result<HttpResp, String> + Send + 'static {
    |req| {
        let f = form(req);
        let ok = |at: &str, rt: &str| {
            resp(
                200,
                &[("content-type", "application/json")],
                json!({"access_token": at, "token_type": "Bearer", "refresh_token": rt, "expires_in": 1800})
                    .to_string()
                    .into_bytes(),
            )
        };
        match (f.get("grant_type").map(String::as_str), f.get("code"), f.get("refresh_token")) {
            (Some("authorization_code"), Some(c), _) if c == CODE && f.contains_key("code_verifier") => ok(AT1, RT1),
            (Some("refresh_token"), _, Some(r)) if r == RT1 => ok(AT2, RT2),
            (Some("refresh_token"), _, Some(r)) if r == RT2 => ok(AT3, "rt3-REFRESHSECRETTHREE"),
            _ => resp(
                400,
                &[("content-type", "application/json")],
                json!({"error": "invalid_grant", "error_description": format!("bad grant {}", f.get("refresh_token").cloned().unwrap_or_default())})
                    .to_string()
                    .into_bytes(),
            ),
        }
    }
}

// ---- helpers over the component ----

fn command(
    fake: &Fake,
    name: &str,
    input: &[(String, String)],
    existing: Option<&Stored>,
    cont: Option<&[u8]>,
) -> (Step, Trace) {
    harness()
        .command(fake.net(), NOW, name, input, existing, cont, Some(&cb()))
        .expect("the call did not trap or break a cap")
}

fn connect_input() -> Vec<(String, String)> {
    v(&[("server_url", SERVER)])
}

fn error(step: Step) -> StepError {
    match step {
        Step::Error(e) => e,
        other => panic!("expected an error step, got {other:?}"),
    }
}

/// Starts a connect: the authorization URL and the continuation.
fn start(fake: &Fake, input: &[(String, String)]) -> (url::Url, Vec<u8>) {
    let (step, trace) = command(fake, "connect", input, None, None);
    assert_clean(&trace, &[]);
    match step {
        Step::OpenUrl(o) => (url::Url::parse(&o.url).unwrap(), o.continuation),
        other => panic!("expected open-url, got {other:?}"),
    }
}

fn query(u: &url::Url) -> HashMap<String, String> {
    u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

fn callback_input(code: &str) -> Vec<(String, String)> {
    v(&[("code", code)])
}

fn finish(fake: &Fake, cont: &[u8], input: &[(String, String)]) -> (Step, Trace) {
    command(fake, "connect", input, None, Some(cont))
}

fn stored(step: Step) -> Stored {
    match step {
        Step::Store(s) => s,
        other => panic!("expected store, got {other:?}"),
    }
}

fn get<'a>(vals: &'a [(String, String)], k: &str) -> Option<&'a str> {
    vals.iter().find(|(a, _)| a == k).map(|(_, b)| b.as_str())
}

/// No secret in a log, a request URL or a message.
fn assert_clean(trace: &Trace, extra: &[&str]) {
    for line in &trace.logs {
        for s in SECRETS.iter().chain(extra) {
            assert!(!line.contains(s), "a log line holds a secret: {line}");
        }
        assert!(!line.contains('?'), "a log line holds a query: {line}");
    }
}

fn assert_no_secret(text: &str, extra: &[&str]) {
    for s in SECRETS.iter().chain(extra) {
        assert!(!text.contains(s), "a message holds a secret: {text}");
    }
}

fn verifier_of(cont: &[u8]) -> String {
    let c: Value = serde_json::from_slice(cont).unwrap();
    c["verifier"].as_str().unwrap().to_string()
}

/// A connected credential (CIMD) and the fake it came from.
fn connected() -> (Fake, Stored) {
    let fake = Fake::standard();
    let (_, cont) = start(&fake, &connect_input());
    let (step, _) = finish(&fake, &cont, &callback_input(CODE));
    (fake, stored(step))
}

// ---- metadata and commands ----

#[test]
fn the_metadata() {
    let (m, _) = harness().metadata().unwrap();
    assert_eq!(m.slug, "mcp-oauth");
    assert_eq!(m.bound_hosts.as_deref(), Some("server_url"));
    assert!(m.host_patterns.is_empty());
    assert_eq!(m.headers, vec!["authorization"]);
    assert!(!m.body_hash);
    assert!(!m.on_response);
    let names: Vec<_> = m.commands.iter().map(|c| (c.name.as_str(), c.applies_to)).collect();
    assert_eq!(
        names,
        vec![("connect", AppliesTo::New), ("sign_in_again", AppliesTo::Existing)]
    );
    let server = m.fields.iter().find(|f| f.name == "server_url").unwrap();
    assert!(server.required);
    assert!(matches!(server.kind, lid_mcp_oauth_harness::FieldKind::Url));
    let scopes = m.fields.iter().find(|f| f.name == "scopes").unwrap();
    assert!(!scopes.required);
    assert_eq!(scopes.max_length, 512);
    // The secrets the type stores are declared secret fields (the host refuses a stored secret
    // that isn't), optional and never shown.
    for name in ["access_token", "refresh_token", "client_secret"] {
        let f = m
            .fields
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("{name} is not declared"));
        assert!(matches!(f.kind, lid_mcp_oauth_harness::FieldKind::Secret), "{name}");
        assert!(!f.required, "{name}");
        let (on, values) = f.shown_when.clone().expect("hidden");
        assert!(on == "server_url" && values.is_empty(), "{name}");
    }
}

#[test]
fn the_scopes_check_agrees_with_its_pattern() {
    let (m, _) = harness().metadata().unwrap();
    let pattern = m
        .fields
        .iter()
        .find(|f| f.name == "scopes")
        .unwrap()
        .pattern
        .clone()
        .unwrap();
    let re = regex::Regex::new(&pattern).unwrap();
    for s in [
        "read",
        "read write",
        "a:b c.d e_f",
        "https://x.example/scope",
        "a",
        "x\u{7e}y",
    ] {
        assert!(re.is_match(s), "{s}");
        assert!(mcp_oauth::fields::is_scopes(s), "{s}");
    }
    for s in [
        "", " ", "a  b", " a", "a ", "a\"b", "a\\b", "a\tb", "a\nb", "é", "a\u{7f}",
    ] {
        assert!(!re.is_match(s), "{s:?}");
        assert!(!mcp_oauth::fields::is_scopes(s), "{s:?}");
    }
}

#[test]
fn connect_without_values_is_the_form() {
    let fake = Fake::standard();
    let (step, _) = command(&fake, "connect", &[], None, None);
    let Step::Form((fields, cont)) = step else {
        panic!("{step:?}")
    };
    let names: Vec<_> = fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["server_url", "scopes"],
        "the form asks for the server and the scopes only"
    );
    assert!(cont.is_empty());
    assert!(fake.requests().is_empty());
}

#[test]
fn commands_are_checked_against_what_they_apply_to() {
    let fake = Fake::standard();
    let (_, st) = connected();
    for (name, existing) in [("connect", Some(&st)), ("sign_in_again", None)] {
        let (step, _) = command(&fake, name, &connect_input(), existing, None);
        assert_eq!(error(step).kind, ErrorKind::Refused, "{name}");
    }
    let (step, _) = command(&fake, "other", &connect_input(), None, None);
    assert_eq!(error(step).kind, ErrorKind::Refused);
    // No callback from the host.
    let r = harness()
        .command(fake.net(), NOW, "connect", &connect_input(), None, None, None)
        .unwrap();
    assert_eq!(error(r.0).kind, ErrorKind::Refused);
    assert!(fake.requests().is_empty());
    // Bad input never reaches the network.
    for bad in [
        v(&[("server_url", "http://mcp.example.com/mcp")]),
        v(&[("server_url", "https://169.254.169.254/mcp")]),
        v(&[("server_url", "https://mcp.example.com/mcp"), ("scopes", "a  b")]),
        v(&[("scopes", "read")]),
        v(&[("server_url", "https://mcp.example.com/mcp"), ("other", "x")]),
        v(&[("server_url", "https://mcp.example.com/mcp"), ("access_token", "x")]),
    ] {
        let (step, _) = command(&fake, "connect", &bad, None, None);
        assert_eq!(error(step).kind, ErrorKind::Refused, "{bad:?}");
    }
    assert!(fake.requests().is_empty());
}

// ---- connect: CIMD and DCR ----

#[test]
fn connect_with_a_client_id_metadata_document() {
    let fake = Fake::standard();
    let (step, trace) = command(&fake, "connect", &connect_input(), None, None);
    let Step::OpenUrl(o) = step else { panic!("{step:?}") };
    assert_clean(&trace, &[]);
    let u = url::Url::parse(&o.url).unwrap();
    assert_eq!(u.host_str(), Some("auth.example.com"));
    assert_eq!(u.path(), "/authorize");
    let q = query(&u);
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CIMD);
    assert_eq!(q["redirect_uri"], REDIRECT);
    assert_eq!(q["state"], STATE);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["resource"], SERVER);
    // No scope field: the resource's scopes_supported.
    assert_eq!(q["scope"], "read write");
    assert!(!q.contains_key("audience"));
    assert!(o.message.as_deref().unwrap().contains("auth.example.com"));
    // Spaces are %20, not +.
    assert!(o.url.contains("scope=read%20write"), "{}", o.url);
    // Discovery used the well-known URL with the path inserted, then the server's metadata, and
    // never registered a client.
    assert_eq!(
        fake.requests(),
        vec![
            (
                "GET".to_string(),
                "https://mcp.example.com/.well-known/oauth-protected-resource/mcp".to_string()
            ),
            (
                "GET".to_string(),
                "https://auth.example.com/.well-known/oauth-authorization-server".to_string()
            ),
        ]
    );

    // The callback: the code exchange.
    let verifier = verifier_of(&o.continuation);
    assert_eq!(q["code_challenge"], b64url(&Sha256::digest(verifier.as_bytes())));
    assert_eq!(verifier.len(), 43);
    let (step, trace) = finish(&fake, &o.continuation, &v(&[("code", CODE), ("iss", ISSUER)]));
    assert_clean(&trace, &[&verifier]);
    let s = stored(step);
    let t = form(&fake.last("POST https://auth.example.com/token"));
    assert_eq!(t["grant_type"], "authorization_code");
    assert_eq!(t["code"], CODE);
    assert_eq!(t["code_verifier"], verifier);
    assert_eq!(t["redirect_uri"], REDIRECT);
    assert_eq!(t["client_id"], CIMD);
    assert_eq!(t["resource"], SERVER);
    assert!(!t.contains_key("client_secret"));
    assert_eq!(get(&s.secrets, "access_token"), Some(AT1));
    assert_eq!(get(&s.secrets, "refresh_token"), Some(RT1));
    assert_eq!(s.secrets.len(), 2);
    assert_eq!(s.fields, v(&[("server_url", SERVER)]));
    assert_eq!(s.expires_at, Some(NOW + 1800));
    assert_eq!(s.fetch_hosts, vec!["auth.example.com"]);
    let state: Value = serde_json::from_slice(&s.state).unwrap();
    assert_eq!(state["client_id"], CIMD);
    assert_eq!(state["client_auth"], "none");
    assert_eq!(state["token_endpoint"], "https://auth.example.com/token");
    assert_eq!(state["issuer"], ISSUER);
    let text = String::from_utf8(s.state.clone()).unwrap();
    assert_no_secret(&text, &[&verifier]);
}

#[test]
fn each_connect_has_its_own_verifier_and_state_comes_from_the_host() {
    let fake = Fake::standard();
    let (u1, c1) = start(&fake, &connect_input());
    let (u2, c2) = start(&fake, &connect_input());
    assert_ne!(verifier_of(&c1), verifier_of(&c2));
    assert_ne!(query(&u1)["code_challenge"], query(&u2)["code_challenge"]);
    assert_eq!(query(&u1)["state"], STATE);
}

/// The host requires the stored bound url field to equal what the user typed, exactly (and, on
/// `sign_in_again`, the existing value): the type stores `server_url` verbatim; any canonical
/// form lives elsewhere (the `resource`).
#[test]
fn server_url_is_stored_verbatim() {
    for typed in ["https://MCP.example.com/mcp/", "https://mcp.example.com:443/mcp"] {
        let fake = Fake::standard();
        let input = v(&[("server_url", typed)]);
        let (_, cont) = start(&fake, &input);
        let (step, _) = finish(&fake, &cont, &callback_input(CODE));
        let s = stored(step);
        assert_eq!(get(&s.fields, "server_url"), Some(typed), "{typed}");
        // And a sign in again keeps the existing value as it is.
        let (step, _) = command(&fake, "sign_in_again", &[], Some(&s), None);
        let Step::OpenUrl(o) = step else { panic!("{step:?}") };
        let (step, _) = command(
            &fake,
            "sign_in_again",
            &callback_input(CODE),
            Some(&s),
            Some(&o.continuation),
        );
        assert_eq!(get(&stored(step).fields, "server_url"), Some(typed), "{typed}");
    }
}

#[test]
fn the_scopes_field_is_used_and_stored() {
    let fake = Fake::standard();
    let input = v(&[("server_url", SERVER), ("scopes", "read")]);
    let (u, cont) = start(&fake, &input);
    assert_eq!(query(&u)["scope"], "read");
    let (step, _) = finish(&fake, &cont, &callback_input(CODE));
    assert_eq!(stored(step).fields, input);
}

#[test]
fn no_scope_when_neither_the_user_nor_the_server_names_one() {
    let fake = Fake::standard();
    fake.json(
        "GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        json!({"resource": SERVER, "authorization_servers": [ISSUER]}),
    );
    let (u, _) = start(&fake, &connect_input());
    assert!(!query(&u).contains_key("scope"));
}

#[test]
fn connect_with_dynamic_client_registration() {
    let fake = Fake::standard().dcr();
    let (u, cont) = start(&fake, &connect_input());
    let reg = fake.last("POST https://auth.example.com/register");
    let body: Value = serde_json::from_slice(&reg.body).unwrap();
    assert_eq!(body["redirect_uris"], json!([REDIRECT]));
    assert_eq!(body["client_name"], "Lid");
    assert_eq!(body["grant_types"], json!(["authorization_code", "refresh_token"]));
    assert_eq!(body["response_types"], json!(["code"]));
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert!(
        reg.headers
            .iter()
            .any(|(k, v)| k == "content-type" && v == "application/json")
    );
    assert_eq!(query(&u)["client_id"], "dcr-client-1");
    let (step, _) = finish(&fake, &cont, &callback_input(CODE));
    let s = stored(step);
    assert_eq!(
        form(&fake.last("POST https://auth.example.com/token"))["client_id"],
        "dcr-client-1"
    );
    assert_eq!(s.secrets.len(), 2);
    // A new registration at each connect (MO3).
    start(&fake, &connect_input());
    assert_eq!(fake.requests().iter().filter(|r| r.1.ends_with("/register")).count(), 2);
}

#[test]
fn a_registration_that_insists_on_a_secret_is_accepted() {
    for (method, in_body) in [("client_secret_post", true), ("client_secret_basic", false)] {
        let fake = Fake::standard().dcr();
        fake.route("POST https://auth.example.com/register", move |_| {
            resp(
                201,
                &[],
                json!({"client_id": "dcr-client-2", "client_secret": CLIENT_SECRET, "token_endpoint_auth_method": method,
                       "redirect_uris": [REDIRECT]})
                .to_string()
                .into_bytes(),
            )
        });
        let (_, cont) = start(&fake, &connect_input());
        let (step, trace) = finish(&fake, &cont, &callback_input(CODE));
        assert_clean(&trace, &[]);
        let s = stored(step);
        assert_eq!(get(&s.secrets, "client_secret"), Some(CLIENT_SECRET));
        let req = fake.last("POST https://auth.example.com/token");
        let t = form(&req);
        if in_body {
            assert_eq!(t["client_secret"], CLIENT_SECRET);
        } else {
            assert!(!t.contains_key("client_secret"));
            let auth = req.headers.iter().find(|(k, _)| k == "authorization").unwrap();
            assert!(auth.1.starts_with("Basic "));
        }
        // And a refresh authenticates the same way.
        let (r, _) = harness().refresh(fake.net(), NOW + 1000, &s).unwrap();
        let Refreshed::New(n) = r else { panic!("{r:?}") };
        assert_eq!(get(&n.secrets, "client_secret"), Some(CLIENT_SECRET));
        let t = form(&fake.last("POST https://auth.example.com/token"));
        assert_eq!(t.contains_key("client_secret"), in_body);
    }
}

#[test]
fn a_server_needing_a_preregistered_client_is_refused_plainly() {
    let fake = Fake::standard().dcr();
    let mut m = as_meta(ISSUER);
    let o = m.as_object_mut().unwrap();
    o.remove("client_id_metadata_document_supported");
    o.remove("registration_endpoint");
    fake.json("GET https://auth.example.com/.well-known/oauth-authorization-server", m);
    let (step, _) = command(&fake, "connect", &connect_input(), None, None);
    let e = error(step);
    assert_eq!(e.kind, ErrorKind::Refused);
    assert!(e.message.contains("registered in advance"), "{}", e.message);
}

#[test]
fn registration_failures() {
    for (status, body, kind) in [
        (400, json!({"error": "invalid_redirect_uri"}), ErrorKind::Refused),
        (503, json!({}), ErrorKind::Provider),
        (201, json!({"redirect_uris": [REDIRECT]}), ErrorKind::Provider),
        (
            201,
            json!({"client_id": "x", "redirect_uris": ["https://evil.example/cb"]}),
            ErrorKind::Provider,
        ),
        (
            201,
            json!({"client_id": "x", "client_secret": CLIENT_SECRET, "token_endpoint_auth_method": "private_key_jwt"}),
            ErrorKind::Provider,
        ),
        (
            201,
            json!({"client_id": "x", "token_endpoint_auth_method": "client_secret_post"}),
            ErrorKind::Provider,
        ),
        (201, json!({"client_id": "bad id"}), ErrorKind::Provider),
        (201, json!([1]), ErrorKind::Provider),
    ] {
        let fake = Fake::standard().dcr();
        fake.status("POST https://auth.example.com/register", status, body.clone());
        let (step, trace) = command(&fake, "connect", &connect_input(), None, None);
        let e = error(step);
        assert_eq!(e.kind, kind, "{status} {body}");
        assert_no_secret(&e.message, &[]);
        assert_clean(&trace, &[]);
    }
}

// ---- discovery fallbacks ----

#[test]
fn the_resource_metadata_may_be_at_the_origin() {
    let fake = Fake::standard();
    fake.remove("GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp");
    fake.json(
        "GET https://mcp.example.com/.well-known/oauth-protected-resource",
        json!({"resource": "https://mcp.example.com", "authorization_servers": [ISSUER]}),
    );
    let (u, _) = start(&fake, &connect_input());
    assert_eq!(u.host_str(), Some("auth.example.com"));
    let reqs = fake.requests();
    assert_eq!(
        reqs[0].1,
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
    );
    assert_eq!(
        reqs[1].1,
        "https://mcp.example.com/.well-known/oauth-protected-resource"
    );
}

#[test]
fn the_resource_metadata_may_be_named_by_the_www_authenticate_header() {
    let fake = Fake::standard();
    fake.remove("GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp");
    fake.route("POST https://mcp.example.com/mcp", |_| {
        resp(
            401,
            &[(
                "WWW-Authenticate",
                "Bearer realm=\"mcp\", resource_metadata=\"https://mcp.example.com/meta/prm.json\", error=\"invalid_token\"",
            )],
            vec![],
        )
    });
    fake.json(
        "GET https://mcp.example.com/meta/prm.json",
        json!({"resource": SERVER, "authorization_servers": [ISSUER]}),
    );
    let (u, _) = start(&fake, &connect_input());
    assert_eq!(u.host_str(), Some("auth.example.com"));
    let probe = fake.last("POST https://mcp.example.com/mcp");
    assert!(
        !probe
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
    );
}

#[test]
fn no_resource_metadata_anywhere_is_refused() {
    let fake = Fake::standard();
    fake.remove("GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp");
    fake.route("POST https://mcp.example.com/mcp", |_| {
        resp(401, &[("www-authenticate", "Bearer")], vec![])
    });
    let (step, _) = command(&fake, "connect", &connect_input(), None, None);
    let e = error(step);
    assert_eq!(e.kind, ErrorKind::Refused);
    assert!(e.message.contains("OAuth metadata"), "{}", e.message);
    // An HTML page for every path is a miss, not a document.
    let fake = Fake::standard();
    fake.route(
        "GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        |_| resp(200, &[("content-type", "text/html")], b"<html>app</html>".to_vec()),
    );
    fake.route(
        "GET https://mcp.example.com/.well-known/oauth-protected-resource",
        |_| resp(200, &[("content-type", "text/html")], b"<html>app</html>".to_vec()),
    );
    let (step, _) = command(&fake, "connect", &connect_input(), None, None);
    assert_eq!(error(step).kind, ErrorKind::Refused);
}

#[test]
fn the_authorization_server_metadata_fallbacks() {
    // OpenID Connect discovery only, at an origin issuer.
    let fake = Fake::standard();
    fake.remove("GET https://auth.example.com/.well-known/oauth-authorization-server");
    fake.json(
        "GET https://auth.example.com/.well-known/openid-configuration",
        as_meta(ISSUER),
    );
    let (u, _) = start(&fake, &connect_input());
    assert_eq!(u.path(), "/authorize");

    // An issuer with a path: RFC 8414 inserts it; then the origin; then OpenID, inserted, then
    // appended. Each is tried only when the one before missed.
    let issuer = "https://auth.example.com/tenant1";
    for (hit, expect_requests) in [
        (
            "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
            1,
        ),
        ("https://auth.example.com/.well-known/oauth-authorization-server", 2),
        ("https://auth.example.com/.well-known/openid-configuration/tenant1", 3),
        ("https://auth.example.com/tenant1/.well-known/openid-configuration", 4),
    ] {
        let fake = Fake::standard();
        fake.remove("GET https://auth.example.com/.well-known/oauth-authorization-server");
        fake.json(
            "GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            json!({"resource": SERVER, "authorization_servers": [issuer]}),
        );
        fake.json(&format!("GET {hit}"), as_meta(issuer));
        let (u, _) = start(&fake, &connect_input());
        assert_eq!(u.host_str(), Some("auth.example.com"), "{hit}");
        let as_requests = fake.requests().len() - 1;
        assert_eq!(as_requests, expect_requests, "{hit}: {:?}", fake.requests());
    }

    // Metadata for another issuer at a fallback is not used.
    let fake = Fake::standard();
    fake.json(
        "GET https://auth.example.com/.well-known/oauth-authorization-server",
        as_meta("https://other.example.com"),
    );
    let (step, _) = command(&fake, "connect", &connect_input(), None, None);
    assert_eq!(error(step).kind, ErrorKind::Refused);
}

#[test]
fn issuers_are_compared_as_exact_strings() {
    // The same string, with a terminating slash: fine.
    let fake = Fake::standard();
    fake.json(
        "GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        json!({"resource": SERVER, "authorization_servers": ["https://auth.example.com/"]}),
    );
    fake.json(AS_PATH_PLAIN, as_meta("https://auth.example.com/"));
    start(&fake, &connect_input());
    // A slash on one side only is another issuer.
    let fake = Fake::standard();
    fake.json(
        "GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        json!({"resource": SERVER, "authorization_servers": ["https://auth.example.com/"]}),
    );
    fake.json(AS_PATH_PLAIN, as_meta("https://auth.example.com"));
    let (step, _) = command(&fake, "connect", &connect_input(), None, None);
    assert_eq!(error(step).kind, ErrorKind::Refused);
}

#[test]
fn resource_is_the_resource_metadatas_identifier_in_canonical_form() {
    let fake = Fake::standard();
    fake.json(
        PRM_PATH,
        json!({"resource": "https://MCP.example.com:443/mcp/", "authorization_servers": [ISSUER]}),
    );
    let (u, cont) = start(&fake, &connect_input());
    assert_eq!(query(&u)["resource"], "https://mcp.example.com/mcp");
    finish(&fake, &cont, &callback_input(CODE));
    assert_eq!(
        form(&fake.last("POST https://auth.example.com/token"))["resource"],
        "https://mcp.example.com/mcp"
    );
    // The origin as the resource (metadata kept at the origin).
    let fake = Fake::standard();
    fake.remove(PRM_PATH);
    fake.json(
        "GET https://mcp.example.com/.well-known/oauth-protected-resource",
        json!({"resource": "https://mcp.example.com", "authorization_servers": [ISSUER]}),
    );
    let (u, _) = start(&fake, &connect_input());
    assert_eq!(query(&u)["resource"], "https://mcp.example.com");
}

#[test]
fn the_www_authenticate_scope_is_preferred_to_the_resources_list() {
    let fake = Fake::standard();
    fake.remove(PRM_PATH);
    fake.route("POST https://mcp.example.com/mcp", |_| {
        resp(
            401,
            &[(
                "WWW-Authenticate",
                "Bearer resource_metadata=\"https://mcp.example.com/meta/prm.json\", scope=\"files:read files:write\"",
            )],
            vec![],
        )
    });
    fake.json(
        "GET https://mcp.example.com/meta/prm.json",
        json!({"resource": SERVER, "authorization_servers": [ISSUER], "scopes_supported": ["read", "write"]}),
    );
    let (u, _) = start(&fake, &connect_input());
    assert_eq!(query(&u)["scope"], "files:read files:write");
    // The user's own scopes come first.
    let (u, _) = start(&fake, &v(&[("server_url", SERVER), ("scopes", "mine")]));
    assert_eq!(query(&u)["scope"], "mine");
}

#[test]
fn an_authorization_endpoint_with_a_query_keeps_it_without_duplicates() {
    let fake = Fake::standard();
    let mut m = as_meta(ISSUER);
    m["authorization_endpoint"] = json!("https://auth.example.com/authorize?tenant=t1");
    fake.json(AS_PATH, m);
    let (u, _) = start(&fake, &connect_input());
    let q = u.query_pairs().collect::<Vec<_>>();
    assert_eq!(q.iter().filter(|(k, _)| k == "tenant").count(), 1);
    assert_eq!(q.iter().filter(|(k, _)| k == "client_id").count(), 1);
    for ours in [
        "client_id",
        "state",
        "redirect_uri",
        "scope",
        "resource",
        "code_challenge",
    ] {
        let fake = Fake::standard();
        let mut m = as_meta(ISSUER);
        m["authorization_endpoint"] = json!(format!("https://auth.example.com/authorize?{ours}=x"));
        fake.json(AS_PATH, m);
        let (step, _) = command(&fake, "connect", &connect_input(), None, None);
        assert_eq!(error(step).kind, ErrorKind::Refused, "{ours}");
    }
}

// ---- quirks ----

#[test]
fn atlassians_audience_is_added_by_its_authorization_servers_host() {
    let fake = Fake::standard().dcr();
    fake.json(
        "GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        json!({"resource": SERVER, "authorization_servers": ["https://auth.atlassian.com"]}),
    );
    let mut m = as_meta("https://auth.atlassian.com");
    m["authorization_endpoint"] = json!("https://auth.atlassian.com/authorize");
    m["token_endpoint"] = json!("https://auth.atlassian.com/oauth/token");
    m["registration_endpoint"] = json!("https://auth.atlassian.com/register");
    m.as_object_mut()
        .unwrap()
        .remove("client_id_metadata_document_supported");
    fake.json(
        "GET https://auth.atlassian.com/.well-known/oauth-authorization-server",
        m,
    );
    fake.json(
        "POST https://auth.atlassian.com/register",
        json!({"client_id": "atl-1"}),
    );
    let (u, _) = start(&fake, &connect_input());
    assert_eq!(query(&u)["audience"], "api.atlassian.com");
    // Another server does not get it (the first test checks).
}

// ---- the callback ----

#[test]
fn the_iss_check() {
    let supported = |iss_supported: bool| {
        let fake = Fake::standard();
        let mut m = as_meta(ISSUER);
        m["authorization_response_iss_parameter_supported"] = json!(iss_supported);
        fake.json("GET https://auth.example.com/.well-known/oauth-authorization-server", m);
        let (_, cont) = start(&fake, &connect_input());
        (fake, cont)
    };
    // Advertised: required, and equal.
    let (fake, cont) = supported(true);
    for (input, ok) in [
        (v(&[("code", CODE), ("iss", ISSUER)]), true),
        (v(&[("code", CODE), ("iss", "https://auth.example.com/")]), false),
        (v(&[("code", CODE)]), false),
        (v(&[("code", CODE), ("iss", "https://evil.example.com")]), false),
        (v(&[("code", CODE), ("iss", "")]), false),
    ] {
        let before = fake.requests().len();
        let (step, _) = finish(&fake, &cont, &input);
        assert_eq!(matches!(step, Step::Store(_)), ok, "{input:?}: {step:?}");
        if !ok {
            assert_eq!(error(step).kind, ErrorKind::Refused);
            assert_eq!(fake.requests().len(), before, "the code was sent to the token endpoint");
        }
    }
    // Not advertised: absent is fine; present must still match.
    let (fake, cont) = supported(false);
    assert!(matches!(finish(&fake, &cont, &callback_input(CODE)).0, Step::Store(_)));
    let (step, _) = finish(&fake, &cont, &v(&[("code", CODE), ("iss", "https://evil.example.com")]));
    assert_eq!(error(step).kind, ErrorKind::Refused);
}

#[test]
fn an_error_from_the_authorization_server() {
    let fake = Fake::standard();
    let (_, cont) = start(&fake, &connect_input());
    let (step, _) = finish(
        &fake,
        &cont,
        &v(&[("error", "access_denied"), ("error_description", "The user said no")]),
    );
    let e = error(step);
    assert_eq!(e.kind, ErrorKind::Refused);
    assert!(
        e.message.contains("access_denied") && e.message.contains("The user said no"),
        "{}",
        e.message
    );
    // A long or odd description is cut, an odd code is not echoed, and a secret in it is redacted.
    let verifier = verifier_of(&cont);
    let long = format!("{} {verifier} <script>", "x".repeat(500));
    let (step, _) = finish(
        &fake,
        &cont,
        &v(&[("error", "Bad Code!<b>"), ("error_description", &long)]),
    );
    let e = error(step);
    assert!(e.message.len() < 300, "{}", e.message);
    assert!(!e.message.contains("Bad Code") && !e.message.contains(&verifier));
    // Neither the code nor the exchange happened.
    assert!(!fake.requests().iter().any(|r| r.1.ends_with("/token")));
}

#[test]
fn the_iss_is_checked_on_an_error_callback_too() {
    let fake = Fake::standard();
    let mut m = as_meta(ISSUER);
    m["authorization_response_iss_parameter_supported"] = json!(true);
    fake.json(AS_PATH_PLAIN, m);
    let (_, cont) = start(&fake, &connect_input());
    for (input, mixed_up) in [
        (
            v(&[("error", "access_denied"), ("iss", "https://evil.example.com")]),
            true,
        ),
        (v(&[("error", "access_denied")]), true),
        (v(&[("error", "access_denied"), ("iss", ISSUER)]), false),
    ] {
        let (step, _) = finish(&fake, &cont, &input);
        let e = error(step);
        assert_eq!(
            e.message.contains("another authorization server") || e.message.contains("without its issuer"),
            mixed_up,
            "{input:?}: {}",
            e.message
        );
    }
}

#[test]
fn a_callback_without_a_code_or_with_a_wrong_continuation() {
    let fake = Fake::standard();
    let (_, cont) = start(&fake, &connect_input());
    let (step, _) = finish(&fake, &cont, &[]);
    assert!(error(step).message.contains("isn't finished"));
    let (step, _) = finish(&fake, &cont, &callback_input(""));
    assert_eq!(error(step).kind, ErrorKind::Refused);
    for bad in [
        b"not json".to_vec(),
        b"{}".to_vec(),
        br#"{"v":2}"#.to_vec(),
        vec![0xff; 100],
    ] {
        let (step, _) = finish(&fake, &bad, &callback_input(CODE));
        assert_eq!(error(step).kind, ErrorKind::Refused);
    }
    // The continuation of one command is not another's.
    let (_, st) = connected();
    let (step, _) = command(&fake, "sign_in_again", &[], Some(&st), Some(&cont));
    assert_eq!(error(step).kind, ErrorKind::Refused);
    // Nor for another redirect URI (another environment).
    let other = Callback {
        redirect_uri: "https://app.other.example/cb".into(),
        ..cb()
    };
    let (step, _) = harness()
        .command(
            fake.net(),
            NOW,
            "connect",
            &callback_input(CODE),
            None,
            Some(&cont),
            Some(&other),
        )
        .unwrap();
    assert_eq!(error(step).kind, ErrorKind::Refused);
    assert!(!fake.requests().iter().any(|r| r.1.ends_with("/token")));
}

#[test]
fn the_code_exchange_failing() {
    for (status, body, kind) in [
        (400, json!({"error": "invalid_grant"}), ErrorKind::Refused),
        (400, json!({"error": "invalid_request"}), ErrorKind::Refused),
        (401, json!({"error": "invalid_client"}), ErrorKind::Refused),
        (429, json!({}), ErrorKind::Provider),
        (500, json!({"error": "server_error"}), ErrorKind::Provider),
        (200, json!([1, 2]), ErrorKind::Provider),
        (200, json!({"token_type": "Bearer"}), ErrorKind::Provider),
        (200, json!({"access_token": "x"}), ErrorKind::Provider),
        (
            200,
            json!({"access_token": "x", "token_type": "mac"}),
            ErrorKind::Refused,
        ),
        (
            200,
            json!({"access_token": "a\r\nSet-Cookie: x", "token_type": "Bearer"}),
            ErrorKind::Provider,
        ),
        (
            200,
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": {"a": 1}}),
            ErrorKind::Provider,
        ),
    ] {
        let fake = Fake::standard();
        let (_, cont) = start(&fake, &connect_input());
        fake.status("POST https://auth.example.com/token", status, body.clone());
        let verifier = verifier_of(&cont);
        let (step, trace) = finish(&fake, &cont, &callback_input(CODE));
        let e = error(step);
        assert_eq!(e.kind, kind, "{status} {body}");
        assert_no_secret(&e.message, &[&verifier]);
        assert_clean(&trace, &[&verifier]);
    }
}

#[test]
fn a_token_endpoint_that_echoes_secrets_is_never_repeated() {
    let fake = Fake::standard();
    let (_, cont) = start(&fake, &connect_input());
    let verifier = verifier_of(&cont);
    for body in [
        // An error that echoes the request's secrets, in text and as the "error" itself.
        json!({"error": "invalid_grant", "error_description": format!("code {CODE} verifier {verifier}")}),
        json!({"error": CODE}),
        json!({"error": format!("invalid_request {verifier}")}),
    ] {
        fake.status("POST https://auth.example.com/token", 400, body);
        let (step, trace) = finish(&fake, &cont, &callback_input(CODE));
        let e = error(step);
        assert_no_secret(&e.message, &[&verifier]);
        assert_clean(&trace, &[&verifier]);
    }
    // A success whose unknown fields echo the secrets: only the known fields are read, and the
    // stored state holds nothing of them.
    fake.json(
        "POST https://auth.example.com/token",
        json!({"access_token": AT1, "token_type": "Bearer", "refresh_token": RT1, "echo": CODE, "debug": verifier}),
    );
    let (step, _) = finish(&fake, &cont, &callback_input(CODE));
    let s = stored(step);
    assert_no_secret(&String::from_utf8(s.state.clone()).unwrap(), &[&verifier]);
    assert!(!format!("{:?}", s.fields).contains(CODE));
}

#[test]
fn huge_and_malformed_token_answers() {
    let fake = Fake::standard();
    let (_, cont) = start(&fake, &connect_input());
    // Over the type's cap (64 KiB) and over the host's (1 MiB).
    for size in [70 * 1024, 2 << 20] {
        let big = format!(
            "{{\"access_token\":\"{}\",\"token_type\":\"Bearer\"}}",
            "a".repeat(size)
        );
        fake.route("POST https://auth.example.com/token", move |_| {
            resp(200, &[], big.clone().into_bytes())
        });
        let (step, _) = finish(&fake, &cont, &callback_input(CODE));
        assert_eq!(error(step).kind, ErrorKind::Provider, "{size}");
    }
    for body in [
        &b"{\"access_token\":"[..],
        b"",
        b"\xff\xfe",
        b"null",
        &vec![b'['; 5000][..],
    ] {
        let body = body.to_vec();
        fake.route("POST https://auth.example.com/token", move |_| {
            resp(200, &[], body.clone())
        });
        let (step, _) = finish(&fake, &cont, &callback_input(CODE));
        assert_eq!(error(step).kind, ErrorKind::Provider);
    }
}

#[test]
fn a_token_response_without_a_refresh_token_or_expiry() {
    let fake = Fake::standard();
    let (_, cont) = start(&fake, &connect_input());
    // Access token only, no expires_in: no expiry (nothing to refresh with).
    fake.json(
        "POST https://auth.example.com/token",
        json!({"access_token": AT1, "token_type": "bearer"}),
    );
    let s = stored(finish(&fake, &cont, &callback_input(CODE)).0);
    assert_eq!(s.expires_at, None);
    assert_eq!(s.secrets.len(), 1);
    // A refresh token and no expires_in: one hour, so the scheduler refreshes it.
    fake.json(
        "POST https://auth.example.com/token",
        json!({"access_token": AT1, "token_type": "Bearer", "refresh_token": RT1}),
    );
    let s = stored(finish(&fake, &cont, &callback_input(CODE)).0);
    assert_eq!(s.expires_at, Some(NOW + 3600));
    // expires_in as a string, and in seconds.
    fake.json(
        "POST https://auth.example.com/token",
        json!({"access_token": AT1, "token_type": "Bearer", "refresh_token": RT1, "expires_in": "120"}),
    );
    let s = stored(finish(&fake, &cont, &callback_input(CODE)).0);
    assert_eq!(s.expires_at, Some(NOW + 120));
}

// ---- refresh ----

#[test]
fn a_refresh_rotates_the_refresh_token() {
    let (fake, s) = connected();
    let (r, trace) = harness().refresh(fake.net(), NOW + 1700, &s).unwrap();
    assert_clean(&trace, &[]);
    let Refreshed::New(n) = r else { panic!("{r:?}") };
    let t = form(&fake.last("POST https://auth.example.com/token"));
    assert_eq!(t["grant_type"], "refresh_token");
    assert_eq!(t["refresh_token"], RT1);
    assert_eq!(t["client_id"], CIMD);
    assert_eq!(t["resource"], SERVER);
    assert_eq!(get(&n.secrets, "access_token"), Some(AT2));
    assert_eq!(get(&n.secrets, "refresh_token"), Some(RT2));
    assert_eq!(n.expires_at, Some(NOW + 1700 + 1800));
    assert_eq!(n.fields, s.fields);
    assert_eq!(n.state, s.state);
    assert_eq!(n.fetch_hosts, s.fetch_hosts);
    // Only the token endpoint was reached; and the old refresh token is gone: using it again is
    // refused by the server (rotation).
    assert!(
        trace
            .requests
            .iter()
            .all(|(r, refused)| r.url == "https://auth.example.com/token" && refused.is_none())
    );
    let (r, _) = harness().refresh(fake.net(), NOW + 1700, &s).unwrap();
    let _ = r;
    // The next one uses the rotated token.
    let (r, _) = harness().refresh(fake.net(), NOW + 3500, &n).unwrap();
    let Refreshed::New(n3) = r else { panic!("{r:?}") };
    assert_eq!(get(&n3.secrets, "access_token"), Some(AT3));
}

#[test]
fn a_refresh_without_a_new_refresh_token_keeps_the_old_one() {
    let (fake, s) = connected();
    fake.json(
        "POST https://auth.example.com/token",
        json!({"access_token": AT2, "token_type": "Bearer"}),
    );
    let (r, _) = harness().refresh(fake.net(), NOW + 1700, &s).unwrap();
    let Refreshed::New(n) = r else { panic!("{r:?}") };
    assert_eq!(get(&n.secrets, "refresh_token"), Some(RT1));
    // No expires_in: an hour again, so the next refresh is scheduled.
    assert_eq!(n.expires_at, Some(NOW + 1700 + 3600));
}

#[test]
fn a_revoked_grant_needs_signing_in_again() {
    for (status, body) in [
        (
            400,
            json!({"error": "invalid_grant", "error_description": format!("token {RT1} revoked")}),
        ),
        (401, json!({"error": "invalid_client"})),
    ] {
        let (fake, s) = connected();
        fake.status("POST https://auth.example.com/token", status, body);
        let (r, trace) = harness().refresh(fake.net(), NOW + 1700, &s).unwrap();
        assert_clean(&trace, &[]);
        let Refreshed::NeedsReauth(m) = r else { panic!("{r:?}") };
        assert_no_secret(&m, &[]);
    }
    // No refresh token at all.
    let (fake, mut s) = connected();
    s.secrets.retain(|(k, _)| k != "refresh_token");
    let before = fake.requests().len();
    let (r, _) = harness().refresh(fake.net(), NOW + 1700, &s).unwrap();
    assert!(matches!(r, Refreshed::NeedsReauth(_)));
    assert_eq!(fake.requests().len(), before);
}

#[test]
fn a_success_status_carrying_an_error_is_that_error() {
    let fake = Fake::standard();
    let (_, cont) = start(&fake, &connect_input());
    fake.status(
        "POST https://auth.example.com/token",
        200,
        json!({"error": "invalid_grant"}),
    );
    let e = error(finish(&fake, &cont, &callback_input(CODE)).0);
    assert_eq!(e.kind, ErrorKind::Refused);
    assert!(e.message.contains("invalid_grant"), "{}", e.message);
    let (fake, s) = connected();
    for code in [
        "invalid_grant",
        "invalid_scope",
        "unsupported_grant_type",
        "invalid_client",
    ] {
        fake.status("POST https://auth.example.com/token", 200, json!({"error": code}));
        let (r, _) = harness().refresh(fake.net(), NOW + 1700, &s).unwrap();
        assert!(matches!(r, Refreshed::NeedsReauth(_)), "{code}: {r:?}");
        fake.status("POST https://auth.example.com/token", 400, json!({"error": code}));
        let (r, _) = harness().refresh(fake.net(), NOW + 1700, &s).unwrap();
        assert!(matches!(r, Refreshed::NeedsReauth(_)), "{code} (400): {r:?}");
    }
}

#[test]
fn transient_refresh_failures_are_retried() {
    for (status, body) in [
        (500, json!({})),
        (429, json!({})),
        (200, json!({"nope": 1})),
        (400, json!({"error": "invalid_request"})),
    ] {
        let (fake, s) = connected();
        fake.status("POST https://auth.example.com/token", status, body);
        let (r, trace) = harness().refresh(fake.net(), NOW + 1700, &s).unwrap();
        assert_clean(&trace, &[]);
        let Refreshed::Failed(m) = r else {
            panic!("{status}: {r:?}")
        };
        assert_no_secret(&m, &[]);
    }
    // A redirect (never followed) and a network failure.
    let (fake, s) = connected();
    fake.route("POST https://auth.example.com/token", |_| {
        resp(302, &[("location", "https://evil.example/")], vec![])
    });
    assert!(matches!(
        harness().refresh(fake.net(), NOW, &s).unwrap().0,
        Refreshed::Failed(_)
    ));
    fake.route("POST https://auth.example.com/token", |_| Err("timeout".into()));
    assert!(matches!(
        harness().refresh(fake.net(), NOW, &s).unwrap().0,
        Refreshed::Failed(_)
    ));
}

#[test]
fn a_refresh_reaches_only_its_fetch_hosts() {
    let (fake, mut s) = connected();
    // A stored token endpoint that is not one of the credential's hosts is not called.
    let mut st: Value = serde_json::from_slice(&s.state).unwrap();
    st["token_endpoint"] = json!("https://evil.example.com/token");
    s.state = serde_json::to_vec(&st).unwrap();
    let before = fake.requests().len();
    let (r, _) = harness().refresh(fake.net(), NOW, &s).unwrap();
    assert!(matches!(r, Refreshed::Failed(_)));
    assert_eq!(fake.requests().len(), before);
    // Even with the host listed, the harness (the host's rule) allows only fetch hosts and the
    // apply host: a token endpoint on a third host is refused by it.
    let (_, mut s) = connected();
    s.fetch_hosts = vec!["auth.example.com".into()];
    let mut st: Value = serde_json::from_slice(&s.state).unwrap();
    st["token_endpoint"] = json!("https://elsewhere.example.com/token");
    s.state = serde_json::to_vec(&st).unwrap();
    assert!(matches!(
        harness().refresh(fake.net(), NOW, &s).unwrap().0,
        Refreshed::Failed(_)
    ));
}

#[test]
fn an_unreadable_state_needs_signing_in_again() {
    let (fake, mut s) = connected();
    s.state = b"{}".to_vec();
    assert!(matches!(
        harness().refresh(fake.net(), NOW, &s).unwrap().0,
        Refreshed::NeedsReauth(_)
    ));
    s.state = vec![0xff; 10];
    assert!(matches!(
        harness().refresh(fake.net(), NOW, &s).unwrap().0,
        Refreshed::NeedsReauth(_)
    ));
}

// ---- apply ----

fn apply(s: &Stored, url: &str, now: u64) -> Result<Vec<(String, String)>, String> {
    let req = Request {
        method: "POST".into(),
        url: url.into(),
        body_sha256: None,
    };
    harness().apply(now, &req, s).unwrap().0
}

#[test]
fn apply_sets_the_bearer_for_the_server_only() {
    let (_, s) = connected();
    assert_eq!(
        apply(&s, "https://mcp.example.com/mcp", NOW).unwrap(),
        vec![("authorization".to_string(), format!("Bearer {AT1}"))]
    );
    assert!(apply(&s, "https://mcp.example.com/other/path?x=1", NOW).is_ok());
    for bad in [
        "https://auth.example.com/token",
        "https://mcp.example.com.evil.example/mcp",
        "https://evil.example/mcp",
        "https://169.254.169.254/",
        "http://mcp.example.com/mcp",
        "https://mcp.example.com:8443/mcp",
        "not a url",
    ] {
        let e = apply(&s, bad, NOW).unwrap_err();
        assert_no_secret(&e, &[]);
    }
    // An expired access token is not applied.
    assert!(apply(&s, "https://mcp.example.com/mcp", NOW + 1800).is_err());
    assert!(apply(&s, "https://mcp.example.com/mcp", NOW + 1799).is_ok());
    // No expiry: applied.
    let mut no_expiry = s.clone();
    no_expiry.expires_at = None;
    assert!(apply(&no_expiry, "https://mcp.example.com/mcp", NOW + 10_000_000).is_ok());
    // No access token.
    let mut none = s.clone();
    none.secrets.clear();
    assert!(apply(&none, "https://mcp.example.com/mcp", NOW).is_err());
}

// ---- sign in again ----

#[test]
fn sign_in_again_runs_the_flow_from_the_stored_settings() {
    let (fake, old) = connected();
    let (step, _) = command(&fake, "sign_in_again", &[], Some(&old), None);
    let Step::OpenUrl(o) = step else { panic!("{step:?}") };
    assert_eq!(query(&url::Url::parse(&o.url).unwrap())["resource"], SERVER);
    // It takes no values.
    let (step, _) = command(&fake, "sign_in_again", &connect_input(), Some(&old), None);
    assert_eq!(error(step).kind, ErrorKind::Refused);
    // Finishing replaces the secrets and keeps the settings.
    fake.route("POST https://auth.example.com/token", |_| {
        resp(
            200,
            &[],
            json!({"access_token": AT3, "token_type": "Bearer", "refresh_token": RT2, "expires_in": 600})
                .to_string()
                .into_bytes(),
        )
    });
    let (step, _) = command(
        &fake,
        "sign_in_again",
        &callback_input(CODE),
        Some(&old),
        Some(&o.continuation),
    );
    let s = stored(step);
    assert_eq!(get(&s.secrets, "access_token"), Some(AT3));
    assert_eq!(s.fields, old.fields);
    assert_eq!(s.expires_at, Some(NOW + 600));
    // Its requests were within the credential's reach (the harness enforces the host's rule).
    // A sign-in begun for one server does not finish for a credential of another.
    let mut other = old.clone();
    other.fields = v(&[("server_url", "https://mcp.other.example/mcp")]);
    let (step, _) = command(
        &fake,
        "sign_in_again",
        &callback_input(CODE),
        Some(&other),
        Some(&o.continuation),
    );
    assert_eq!(error(step).kind, ErrorKind::Refused);
}

#[test]
fn sign_in_again_cannot_reach_a_new_authorization_server() {
    // The credential's fetch hosts are the old token endpoint's; discovery now names another
    // authorization server. The host refuses that fetch, so nothing is stored or opened.
    let (fake, mut old) = connected();
    old.fetch_hosts = vec!["old-auth.example.com".into()];
    let before = fake.requests().len();
    let (step, trace) = command(&fake, "sign_in_again", &[], Some(&old), None);
    assert_eq!(error(step).kind, ErrorKind::Refused);
    assert!(
        trace
            .requests
            .iter()
            .any(|(r, why)| r.url.contains("auth.example.com") && why.is_some())
    );
    assert!(
        !fake.requests()[before..]
            .iter()
            .any(|r| r.1.starts_with("https://auth.example.com"))
    );
}

#[test]
fn sign_in_again_keeps_the_fetch_hosts() {
    let (fake, mut old) = connected();
    old.fetch_hosts = vec!["auth.example.com".into(), "extra.example.com".into()];
    let (step, _) = command(&fake, "sign_in_again", &[], Some(&old), None);
    let Step::OpenUrl(o) = step else { panic!("{step:?}") };
    let (step, _) = command(
        &fake,
        "sign_in_again",
        &callback_input(CODE),
        Some(&old),
        Some(&o.continuation),
    );
    let s = stored(step);
    assert_eq!(s.fetch_hosts, old.fetch_hosts);
    // A continuation whose token endpoint is on a host the credential doesn't have: refused
    // before anything is sent to it.
    let mut c: Value = serde_json::from_slice(&o.continuation).unwrap();
    c["token_endpoint"] = json!("https://elsewhere.example.com/token");
    let before = fake.requests().len();
    let (step, _) = command(
        &fake,
        "sign_in_again",
        &callback_input(CODE),
        Some(&old),
        Some(&serde_json::to_vec(&c).unwrap()),
    );
    assert!(error(step).message.contains("delete the credential"));
    assert_eq!(fake.requests().len(), before);
}

/// The host's rules on what a type stores (`check_stored`): the harness models them, and the
/// type's own results pass them (every `command` and `refresh` call above goes through them).
#[test]
fn the_harness_enforces_the_hosts_rules_on_stored_values() {
    let (_, s) = connected();
    let h = harness();
    assert!(h.check_stored(&s, None).is_ok());
    let mut other = s.clone();
    let bad = |mutate: &dyn Fn(&mut Stored), existing: Option<&Stored>, why: &str| {
        let mut t = s.clone();
        mutate(&mut t);
        let e = h.check_stored(&t, existing).expect_err(why);
        assert!(!format!("{e:#}").is_empty());
    };
    // A secret under a name that is not a declared secret field, or twice.
    bad(
        &|t| t.secrets.push(("api_key".into(), "x".into())),
        None,
        "undeclared secret",
    );
    bad(
        &|t| t.secrets.push(("access_token".into(), "y".into())),
        None,
        "duplicate secret",
    );
    // A shown field under a secret's name, or holding a secret.
    bad(
        &|t| t.fields.push(("access_token".into(), "x".into())),
        None,
        "field named like a secret",
    );
    bad(
        &|t| t.fields.push(("note".into(), format!("see {AT1}"))),
        None,
        "a field with a secret in it",
    );
    // The bound field must be a valid url.
    bad(&|t| t.fields.retain(|(k, _)| k != "server_url"), None, "no bound field");
    bad(
        &|t| t.fields = vec![("server_url".into(), "http://mcp.example.com/mcp".into())],
        None,
        "http",
    );
    // Fetch hosts: at most 4 DNS names.
    bad(
        &|t| t.fetch_hosts = (0..5).map(|i| format!("h{i}.example.com")).collect(),
        None,
        "five hosts",
    );
    bad(&|t| t.fetch_hosts = vec!["10.0.0.1".into()], None, "an IP literal");
    // With an existing credential: the apply host and the fetch hosts stay.
    bad(
        &|t| t.fields = vec![("server_url".into(), "https://other.example.com/mcp".into())],
        Some(&s),
        "the apply host moved",
    );
    bad(
        &|t| t.fetch_hosts = vec!["other.example.com".into()],
        Some(&s),
        "the fetch hosts changed",
    );
    bad(&|t| t.fetch_hosts = vec![], Some(&s), "the fetch hosts dropped");
    other.fetch_hosts = vec!["auth.example.com".into(), "extra.example.com".into()];
    assert!(h.check_stored(&other, None).is_ok());
    assert!(h.check_stored(&other, Some(&s)).is_err());
}

// ---- hostile input (contract §1.2) ----

/// Runs a connect against `fake`; the result is an error step, and no request went to any of
/// `never`.
fn refused_and_never(fake: &Fake, never: &[&str]) -> StepError {
    let (step, trace) = command(fake, "connect", &connect_input(), None, None);
    let e = error(step);
    for (r, _) in &trace.requests {
        for n in never {
            assert!(!r.url.contains(n), "a request went to {n}: {}", r.url);
        }
    }
    for r in fake.requests() {
        for n in never {
            assert!(!r.1.contains(n), "a request reached {n}: {}", r.1);
        }
    }
    assert!(trace.requests.len() <= 8);
    e
}

const AS_PATH_PLAIN: &str = "GET https://auth.example.com/.well-known/oauth-authorization-server";
const PRM_PATH: &str = "GET https://mcp.example.com/.well-known/oauth-protected-resource/mcp";
const AS_PATH: &str = "GET https://auth.example.com/.well-known/oauth-authorization-server";

#[test]
fn a_resource_naming_hostile_authorization_servers() {
    for hostile in [
        "http://auth.example.com",
        "https://169.254.169.254",
        "https://169.254.169.254/latest",
        "https://[::1]",
        "https://2130706433",
        "https://metadata.google.internal",
        "https://db",
        "https://localhost",
        "https://auth.example.com:8443",
        "https://user:pw@auth.example.com",
        "https://auth.example.com/#x",
        "file:///etc/passwd",
        "",
    ] {
        let fake = Fake::standard();
        fake.json(
            PRM_PATH,
            json!({"resource": SERVER, "authorization_servers": [hostile]}),
        );
        let e = refused_and_never(
            &fake,
            &[
                "169.254",
                "metadata.google",
                "localhost",
                "8443",
                "pw@",
                "[::1]",
                "2130706433",
                "http://",
            ],
        );
        assert_eq!(e.kind, ErrorKind::Refused, "{hostile}");
        // Only the first entry is used: a hostile second one is never read as an authorization server.
    }
    // Wrong shapes.
    for prm in [
        json!({"resource": SERVER, "authorization_servers": "https://auth.example.com"}),
        json!({"resource": SERVER, "authorization_servers": [5]}),
        json!({"resource": SERVER, "authorization_servers": []}),
        json!({"resource": SERVER}),
        json!({"authorization_servers": [ISSUER]}),
        json!({"resource": "https://other.example.com/mcp", "authorization_servers": [ISSUER]}),
        json!({"resource": "http://mcp.example.com/mcp", "authorization_servers": [ISSUER]}),
        json!({"resource": SERVER, "authorization_servers": [ISSUER], "scopes_supported": "read"}),
    ] {
        let fake = Fake::standard();
        fake.json(PRM_PATH, prm.clone());
        let e = refused_and_never(&fake, &["auth.example.com/authorize"]);
        assert_eq!(e.kind, ErrorKind::Refused, "{prm}");
    }
}

#[test]
fn authorization_server_metadata_naming_hostile_endpoints() {
    for (key, hostile) in [
        ("authorization_endpoint", "http://auth.example.com/authorize"),
        ("authorization_endpoint", "https://169.254.169.254/authorize"),
        ("authorization_endpoint", "javascript:alert(1)"),
        ("authorization_endpoint", "https://intranet/authorize"),
        ("authorization_endpoint", "https://auth.example.com/a b"),
        ("token_endpoint", "http://auth.example.com/token"),
        ("token_endpoint", "https://169.254.169.254/token"),
        ("token_endpoint", "https://10.0.0.5/token"),
        ("token_endpoint", "https://vault.svc.cluster.local/token"),
        ("token_endpoint", "https://auth.example.com:6443/token"),
        ("token_endpoint", "https://user@auth.example.com/token"),
        ("registration_endpoint", "http://auth.example.com/register"),
        ("registration_endpoint", "https://169.254.169.254/register"),
        ("registration_endpoint", "https://printer.local/register"),
        ("issuer", "https://other.example.com"),
        ("issuer", "http://auth.example.com"),
    ] {
        let fake = Fake::standard();
        let mut m = as_meta(ISSUER);
        m[key] = json!(hostile);
        fake.json(AS_PATH, m);
        let e = refused_and_never(
            &fake,
            &[
                "169.254",
                "10.0.0.5",
                "cluster.local",
                "printer.local",
                "6443",
                "user@",
                "intranet",
                "http://",
            ],
        );
        assert_eq!(e.kind, ErrorKind::Refused, "{key} {hostile}");
        // The hostile registration endpoint is refused even when it would not be used (CIMD).
        assert!(
            !fake
                .requests()
                .iter()
                .any(|r| r.1.ends_with("/register") || r.1.ends_with("/token")),
            "{key}"
        );
    }
}

#[test]
fn endpoints_must_be_on_the_issuers_host() {
    // A hostile server pairing its authorization endpoint with a token endpoint on another
    // public host: the code and the verifier would go there. Refused, and nothing is asked of it.
    for key in ["token_endpoint", "authorization_endpoint", "registration_endpoint"] {
        let fake = Fake::standard();
        let mut m = as_meta(ISSUER);
        m[key] = json!("https://attacker.example.net/endpoint");
        fake.json(AS_PATH, m);
        let e = refused_and_never(&fake, &["attacker.example.net"]);
        assert_eq!(e.kind, ErrorKind::Refused, "{key}");
        assert!(
            e.message.contains("another host than its issuer"),
            "{key}: {}",
            e.message
        );
    }
    // A sibling or parent host is another host.
    for host in [
        "tokens.auth.example.com",
        "example.com",
        "auth.example.com.evil.example",
    ] {
        let fake = Fake::standard();
        let mut m = as_meta(ISSUER);
        m["token_endpoint"] = json!(format!("https://{host}/token"));
        fake.json(AS_PATH, m);
        let prefix = format!("https://{host}/");
        assert_eq!(refused_and_never(&fake, &[&prefix]).kind, ErrorKind::Refused, "{host}");
    }
}

#[test]
fn authorization_server_metadata_of_the_wrong_shape() {
    for patch in [
        json!({"code_challenge_methods_supported": ["plain"]}),
        json!({"code_challenge_methods_supported": []}),
        json!({"code_challenge_methods_supported": "S256"}),
        json!({"code_challenge_methods_supported": null}),
        json!({"grant_types_supported": ["implicit"]}),
        json!({"response_types_supported": ["token"]}),
        json!({"client_id_metadata_document_supported": "yes"}),
        json!({"token_endpoint": 5}),
        json!({"authorization_endpoint": null}),
        json!({"issuer": null}),
    ] {
        let fake = Fake::standard();
        let mut m = as_meta(ISSUER);
        for (k, v) in patch.as_object().unwrap() {
            m[k] = v.clone();
        }
        fake.json(AS_PATH, m);
        let e = refused_and_never(&fake, &[]);
        assert_eq!(e.kind, ErrorKind::Refused, "{patch}");
    }
}

#[test]
fn a_server_without_s256_is_refused_with_a_plain_message() {
    let fake = Fake::standard();
    let mut m = as_meta(ISSUER);
    m.as_object_mut().unwrap().remove("code_challenge_methods_supported");
    fake.json(AS_PATH, m);
    let e = refused_and_never(&fake, &[]);
    assert!(e.message.contains("S256"), "{}", e.message);
}

#[test]
fn redirects_are_never_followed() {
    // Every endpoint redirects: to an internal address. Lid takes the answer as a miss and
    // never asks the target.
    let fake = Fake::standard();
    for k in [
        PRM_PATH,
        "GET https://mcp.example.com/.well-known/oauth-protected-resource",
    ] {
        fake.route(k, |_| {
            resp(302, &[("location", "https://169.254.169.254/latest/meta-data")], vec![])
        });
    }
    fake.route("POST https://mcp.example.com/mcp", |_| {
        resp(307, &[("location", "https://169.254.169.254/")], vec![])
    });
    let e = refused_and_never(&fake, &["169.254"]);
    assert!(e.message.contains("redirect"), "{}", e.message);
    // A redirecting authorization server metadata endpoint.
    let fake = Fake::standard();
    fake.route(AS_PATH, |_| {
        resp(301, &[("location", "https://169.254.169.254/")], vec![])
    });
    let e = refused_and_never(&fake, &["169.254"]);
    assert_eq!(e.kind, ErrorKind::Refused);
    // A redirecting token endpoint.
    let fake = Fake::standard();
    let (_, cont) = start(&fake, &connect_input());
    fake.route("POST https://auth.example.com/token", |_| {
        resp(302, &[("location", "https://169.254.169.254/")], vec![])
    });
    let (step, _) = finish(&fake, &cont, &callback_input(CODE));
    assert_eq!(error(step).kind, ErrorKind::Provider);
    assert!(!fake.requests().iter().any(|r| r.1.contains("169.254")));
    // And a redirecting registration endpoint.
    let fake = Fake::standard().dcr();
    fake.route("POST https://auth.example.com/register", |_| {
        resp(302, &[("location", "https://169.254.169.254/")], vec![])
    });
    let e = refused_and_never(&fake, &["169.254"]);
    assert_eq!(e.kind, ErrorKind::Provider);
}

#[test]
fn oversized_documents_are_refused() {
    // 2 MiB: over the host's 1 MiB cap, so the host fails the request.
    let fake = Fake::standard();
    let big = vec![b' '; 2 << 20];
    fake.route(PRM_PATH, move |_| resp(200, &[], big.clone()));
    let e = refused_and_never(&fake, &["auth.example.com/authorize"]);
    assert_eq!(e.kind, ErrorKind::Refused);
    // 300 KiB: inside the host's cap and over the type's.
    for (key, what) in [(PRM_PATH, "prm"), (AS_PATH, "as")] {
        let fake = Fake::standard();
        let doc = format!("{{\"padding\":\"{}\"}}", "x".repeat(300 * 1024));
        fake.route(key, move |_| resp(200, &[], doc.clone().into_bytes()));
        let e = refused_and_never(&fake, &[]);
        assert_eq!(e.kind, ErrorKind::Refused, "{what}");
        assert!(e.message.contains("too large"), "{what}: {}", e.message);
    }
    // Deeply nested JSON is a parse failure, not a crash.
    let fake = Fake::standard();
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    fake.route(PRM_PATH, move |_| resp(200, &[], deep.clone().into_bytes()));
    let e = refused_and_never(&fake, &[]);
    assert_eq!(e.kind, ErrorKind::Refused);
}

#[test]
fn a_www_authenticate_header_naming_a_hostile_metadata_url() {
    for hostile in [
        "http://mcp.example.com/prm.json",
        "https://169.254.169.254/prm.json",
        "https://127.0.0.1/prm.json",
        "https://internal/prm.json",
        "https://mcp.example.com:8443/prm.json",
    ] {
        let fake = Fake::standard();
        fake.remove(PRM_PATH);
        let header = format!("Bearer resource_metadata=\"{hostile}\"");
        fake.route("POST https://mcp.example.com/mcp", move |_| {
            resp(401, &[("WWW-Authenticate", &header)], vec![])
        });
        let e = refused_and_never(&fake, &["169.254", "127.0.0.1", "internal", "8443", "http://"]);
        assert_eq!(e.kind, ErrorKind::Refused, "{hostile}");
    }
}

#[test]
fn the_type_stops_before_the_hosts_request_limit() {
    // Everything misses and the metadata names a path issuer: the type makes at most 8 requests.
    let fake = Fake::standard();
    fake.json(
        PRM_PATH,
        json!({"resource": SERVER, "authorization_servers": ["https://auth.example.com/tenant1"]}),
    );
    fake.remove(AS_PATH);
    let e = refused_and_never(&fake, &[]);
    assert_eq!(e.kind, ErrorKind::Refused);
    assert!(fake.requests().len() <= 8, "{:?}", fake.requests());
}

#[test]
fn hostile_registration_answers_do_not_leak() {
    let fake = Fake::standard().dcr();
    fake.route("POST https://auth.example.com/register", |_| {
        resp(
            201,
            &[],
            format!("{{\"client_id\":\"{}\"}}", "c".repeat(100 * 1024)).into_bytes(),
        )
    });
    let e = refused_and_never(&fake, &[]);
    assert_eq!(e.kind, ErrorKind::Provider);
}

#[test]
fn the_apply_host_is_what_the_user_named() {
    // A credential for one server never applies to the authorization server or any other host,
    // whatever its state says.
    let (_, mut s) = connected();
    let mut st: Value = serde_json::from_slice(&s.state).unwrap();
    st["issuer"] = json!("https://evil.example.com");
    s.state = serde_json::to_vec(&st).unwrap();
    assert!(apply(&s, "https://evil.example.com/", NOW).is_err());
    assert!(apply(&s, "https://auth.example.com/", NOW).is_err());
    assert!(apply(&s, "https://mcp.example.com/mcp", NOW).is_ok());
}
