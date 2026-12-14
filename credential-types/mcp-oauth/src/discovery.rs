//! Discovery (the MCP authorization specification): the server's protected-resource metadata
//! (RFC 9728), its authorization server's metadata (RFC 8414, with the OpenID Connect discovery
//! document as a fallback) and the OAuth client (a client ID metadata document, or dynamic client
//! registration, RFC 7591).
//!
//! Every document is hostile (contract §1.2): size-capped, parsed strictly, and every URL in it
//! must pass [`urls::https_url`] before it is used or shown. A document that is not JSON is a
//! miss (the next fallback is tried); a document that is JSON and names something it must not is
//! a refusal.

use serde_json::{Map, Value};
use url::Url;

use crate::net::{Answer, Fail, Fetcher, Host, HttpReq, MAX_ANSWER, MAX_DOC};
use crate::quirks;
use crate::state::ClientAuth;
use crate::urls;

/// What discovery learned about the authorization server.
#[derive(Debug, Clone)]
pub struct AuthServer {
    pub issuer: String,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub registration_endpoint: Option<Url>,
    pub cimd: bool,
    pub iss_supported: bool,
}

#[derive(Debug, Clone)]
pub struct Discovered {
    pub server: AuthServer,
    /// The protected resource's own identifier (its metadata's `resource`, canonical): what the
    /// `resource` parameter carries (RFC 8707).
    pub resource: String,
    /// The `scope` of the `WWW-Authenticate` header, when discovery went through one.
    pub scope_hint: Option<String>,
    /// `scopes_supported` of the resource's metadata.
    pub scopes_supported: Vec<String>,
}

/// The OAuth client Lid uses at this authorization server.
#[derive(Debug, Clone)]
pub struct Client {
    pub id: String,
    pub secret: Option<String>,
    pub auth: ClientAuth,
}

enum Doc {
    Found(Map<String, Value>),
    Miss(String),
}

fn get_doc<H: Host>(f: &mut Fetcher<'_, H>, url: &str, what: &str) -> Result<Doc, Fail> {
    let req = HttpReq {
        method: "GET".into(),
        url: url.into(),
        headers: vec![("accept".into(), "application/json".into())],
        body: vec![],
    };
    match f.send(req)? {
        Answer::Failed(r) => Ok(Doc::Miss(format!("{what}: the request failed ({r})"))),
        Answer::Redirect(s) => Ok(Doc::Miss(format!(
            "{what}: answered with a redirect ({s}), which Lid does not follow"
        ))),
        Answer::Got(r) if r.status != 200 => Ok(Doc::Miss(format!("{what}: status {}", r.status))),
        Answer::Got(r) if r.body.len() > MAX_DOC => Err(Fail::Refused(format!("{what}: the document is too large"))),
        Answer::Got(r) => match serde_json::from_slice::<Value>(&r.body) {
            Ok(Value::Object(o)) => Ok(Doc::Found(o)),
            _ => Ok(Doc::Miss(format!("{what}: not a JSON object"))),
        },
    }
}

fn opt_str<'a>(o: &'a Map<String, Value>, key: &str, what: &str) -> Result<Option<&'a str>, Fail> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= urls::MAX_URL => Ok(Some(s)),
        Some(_) => Err(Fail::Refused(format!(
            "{what}: `{key}` is not a string, or is too long"
        ))),
    }
}

fn opt_bool(o: &Map<String, Value>, key: &str, what: &str) -> Result<bool, Fail> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(Fail::Refused(format!("{what}: `{key}` is not true or false"))),
    }
}

fn opt_strings(o: &Map<String, Value>, key: &str, what: &str) -> Result<Option<Vec<String>>, Fail> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) if a.len() <= 256 => a
            .iter()
            .map(|v| match v {
                Value::String(s) if s.len() <= urls::MAX_URL => Ok(s.clone()),
                _ => Err(Fail::Refused(format!(
                    "{what}: `{key}` holds something that is not a string"
                ))),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(Fail::Refused(format!("{what}: `{key}` is not a list of strings"))),
    }
}

/// A URL a document names: it must be one the type may use.
fn doc_url(s: &str, key: &str, what: &str) -> Result<Url, Fail> {
    urls::https_url(s).map_err(|e| Fail::Refused(format!("{what}: `{key}` {e}")))
}

/// `resource_metadata="<url>"` in a `WWW-Authenticate` header (RFC 9728 §5.1). Only the
/// quoted form is read.
pub fn resource_metadata_param(header: &str) -> Option<&str> {
    quoted_param(header, "resource_metadata")
}

/// `<name>="<value>"` in a `WWW-Authenticate` header (the quoted form only; no escapes).
pub fn quoted_param<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = header;
    while let Some(i) = rest.find(name) {
        let before_ok = i == 0 || !rest.as_bytes()[i - 1].is_ascii_alphanumeric() && rest.as_bytes()[i - 1] != b'_';
        let after = rest[i + name.len()..].trim_start();
        if before_ok && let Some(v) = after.strip_prefix('=') {
            let v = v.trim_start();
            if let Some(q) = v.strip_prefix('"') {
                return q.split_once('"').map(|(u, _)| u);
            }
        }
        rest = &rest[i + name.len()..];
    }
    None
}

struct Prm {
    resource: String,
    scope_hint: Option<String>,
    authorization_server: String,
    scopes_supported: Vec<String>,
}

/// The server's protected-resource metadata: at the well-known URL with the path inserted, then at
/// the origin, then at the `resource_metadata` of an unauthenticated request's `WWW-Authenticate`.
fn find_prm<H: Host>(f: &mut Fetcher<'_, H>, server: &Url) -> Result<Prm, Fail> {
    const WHAT: &str = "the server's protected-resource metadata";
    let mut urls_to_try = vec![urls::well_known_inserted(server, "oauth-protected-resource")];
    let at_origin = urls::well_known_origin(server, "oauth-protected-resource");
    if !urls_to_try.contains(&at_origin) {
        urls_to_try.push(at_origin);
    }
    let mut last = String::new();
    let mut doc = None;
    let mut scope_hint = None;
    for u in &urls_to_try {
        match get_doc(f, u, WHAT)? {
            Doc::Found(o) => {
                doc = Some(o);
                break;
            }
            Doc::Miss(why) => last = why,
        }
    }
    if doc.is_none() {
        // An unauthenticated request: a protected server answers 401 and says where its metadata is.
        let probe = HttpReq {
            method: "POST".into(),
            url: server.as_str().into(),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("accept".into(), "application/json, text/event-stream".into()),
            ],
            body: br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"Lid","version":"1"}}}"#.to_vec(),
        };
        match f.send(probe)? {
            Answer::Got(r) if r.status == 401 => {
                scope_hint = r
                    .header("www-authenticate")
                    .and_then(|h| quoted_param(h, "scope"))
                    .filter(|s| crate::fields::is_scopes(s))
                    .map(str::to_string);
                if let Some(link) = r.header("www-authenticate").and_then(resource_metadata_param) {
                    let url = doc_url(link, "resource_metadata", "the server's WWW-Authenticate header")?;
                    match get_doc(f, url.as_str(), WHAT)? {
                        Doc::Found(o) => doc = Some(o),
                        Doc::Miss(why) => last = why,
                    }
                } else {
                    last = "the server asks for sign-in but doesn't say where its OAuth metadata is".into();
                }
            }
            Answer::Got(r) => {
                last = format!(
                    "the server answered an unauthenticated request with status {}",
                    r.status
                )
            }
            Answer::Redirect(s) => last = format!("the server redirected an unauthenticated request ({s})"),
            Answer::Failed(r) => last = format!("the request to the server failed ({r})"),
        }
    }
    let Some(doc) = doc else {
        return Err(Fail::Refused(format!(
            "this server doesn't publish OAuth metadata Lid can read (RFC 9728): {last}"
        )));
    };

    // The metadata must describe this server (RFC 9728 §3.3): its `resource` is the server's URL
    // (or its origin, for metadata kept at the origin).
    let resource =
        opt_str(&doc, "resource", WHAT)?.ok_or_else(|| Fail::Refused(format!("{WHAT}: `resource` is missing")))?;
    let resource = doc_url(resource, "resource", WHAT)?;
    let same =
        urls::canonical(&resource) == urls::canonical(server) || urls::canonical(&resource) == urls::origin(server);
    if !same {
        return Err(Fail::Refused(format!(
            "{WHAT} describes another resource ({}), not this server",
            urls::host_of(&resource)
        )));
    }
    let servers = opt_strings(&doc, "authorization_servers", WHAT)?.unwrap_or_default();
    let first = servers
        .first()
        .ok_or_else(|| Fail::Refused(format!("{WHAT} names no authorization server")))?;
    doc_url(first, "authorization_servers", WHAT)?;
    let scopes_supported = opt_strings(&doc, "scopes_supported", WHAT)?.unwrap_or_default();
    Ok(Prm {
        resource: urls::canonical(&resource),
        scope_hint,
        // The identifier as the document wrote it: the issuer must be this string.
        authorization_server: first.clone(),
        scopes_supported,
    })
}

/// The authorization server's metadata: RFC 8414 with the path inserted, then at the origin,
/// then the OpenID Connect discovery document (path inserted, then appended).
fn find_as<H: Host>(f: &mut Fetcher<'_, H>, issuer: &str) -> Result<AuthServer, Fail> {
    const WHAT: &str = "the authorization server's metadata";
    let iss_url =
        urls::https_url(issuer).map_err(|e| Fail::Refused(format!("the authorization server's address {e}")))?;
    let mut candidates = vec![urls::well_known_inserted(&iss_url, "oauth-authorization-server")];
    for c in [
        urls::well_known_origin(&iss_url, "oauth-authorization-server"),
        urls::well_known_inserted(&iss_url, "openid-configuration"),
        format!(
            "{}{}/.well-known/openid-configuration",
            urls::origin(&iss_url),
            urls::path_part(&iss_url)
        ),
    ] {
        if !candidates.contains(&c) {
            candidates.push(c);
        }
    }
    let mut last = String::new();
    for c in &candidates {
        match get_doc(f, c, WHAT)? {
            Doc::Miss(why) => last = why,
            Doc::Found(doc) => match parse_as(&doc, issuer, &iss_url, quirks::ENDPOINT_HOSTS)? {
                Ok(s) => return Ok(s),
                Err(why) => last = why,
            },
        }
    }
    Err(Fail::Refused(format!(
        "the authorization server ({}) doesn't publish metadata Lid can use (RFC 8414): {last}",
        urls::host_of(&iss_url)
    )))
}

/// Reads an authorization server's metadata. `Err(Fail)` is a refusal (hostile or unusable);
/// `Ok(Err(why))` is a document for another issuer, which a fallback may replace.
pub fn parse_as(
    doc: &Map<String, Value>,
    issuer: &str,
    iss_url: &Url,
    endpoint_hosts: &[(&str, &[&str])],
) -> Result<Result<AuthServer, String>, Fail> {
    const WHAT: &str = "the authorization server's metadata";
    let doc_issuer =
        opt_str(doc, "issuer", WHAT)?.ok_or_else(|| Fail::Refused(format!("{WHAT}: `issuer` is missing")))?;
    if !urls::same_issuer(doc_issuer, issuer) {
        return Ok(Err("its `issuer` is not the authorization server's".into()));
    }
    let url_of = |key: &str| -> Result<Option<Url>, Fail> {
        opt_str(doc, key, WHAT)?.map(|s| doc_url(s, key, WHAT)).transpose()
    };
    let authorization_endpoint = url_of("authorization_endpoint")?
        .ok_or_else(|| Fail::Refused(format!("{WHAT}: `authorization_endpoint` is missing")))?;
    let token_endpoint =
        url_of("token_endpoint")?.ok_or_else(|| Fail::Refused(format!("{WHAT}: `token_endpoint` is missing")))?;
    let registration_endpoint = url_of("registration_endpoint")?;
    // The endpoints are on the issuer's host (contract §1.2), unless a quirk says otherwise: a
    // hostile server can't pair a legitimate authorization endpoint with a token endpoint of its
    // own, which would receive the code and the PKCE verifier.
    for e in [
        Some(&authorization_endpoint),
        Some(&token_endpoint),
        registration_endpoint.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if !quirks::endpoint_host_allowed(endpoint_hosts, urls::host_of(iss_url), urls::host_of(e)) {
            return Err(Fail::Refused(
                "this authorization server's endpoints are on another host than its issuer".into(),
            ));
        }
    }
    let has = |key: &str, want: &str| -> Result<Option<bool>, Fail> {
        Ok(opt_strings(doc, key, WHAT)?.map(|l| l.iter().any(|s| s == want)))
    };
    // PKCE with S256 only (contract §1.4): a server that doesn't list it is refused.
    if has("code_challenge_methods_supported", "S256")? != Some(true) {
        return Err(Fail::Refused(
            "this authorization server doesn't list PKCE with S256, which Lid requires".into(),
        ));
    }
    if has("grant_types_supported", "authorization_code")? == Some(false) {
        return Err(Fail::Refused(
            "this authorization server doesn't support the authorization code grant".into(),
        ));
    }
    if has("response_types_supported", "code")? == Some(false) {
        return Err(Fail::Refused(
            "this authorization server doesn't support the code response type".into(),
        ));
    }
    Ok(Ok(AuthServer {
        issuer: doc_issuer.to_string(),
        authorization_endpoint,
        token_endpoint,
        registration_endpoint,
        cimd: opt_bool(doc, "client_id_metadata_document_supported", WHAT)?,
        iss_supported: opt_bool(doc, "authorization_response_iss_parameter_supported", WHAT)?,
    }))
}

/// Everything discovery needs, in at most 8 requests.
pub fn discover<H: Host>(f: &mut Fetcher<'_, H>, server_url: &str) -> Result<Discovered, Fail> {
    let server = urls::https_url(server_url).map_err(|e| Fail::Refused(format!("the MCP server URL {e}")))?;
    let prm = find_prm(f, &server)?;
    let server = find_as(f, &prm.authorization_server)?;
    Ok(Discovered {
        resource: prm.resource,
        scope_hint: prm.scope_hint,
        server,
        scopes_supported: prm.scopes_supported,
    })
}

/// The client: Lid's client ID metadata document where the server supports it, else a new
/// registration (MO3: one per connect).
pub fn choose_client<H: Host>(
    f: &mut Fetcher<'_, H>,
    server: &AuthServer,
    redirect_uri: &str,
    client_metadata_url: &str,
) -> Result<Client, Fail> {
    if server.cimd {
        urls::https_url(client_metadata_url)
            .map_err(|_| Fail::Refused("Lid has no client metadata document address for this environment".into()))?;
        return Ok(Client {
            id: client_metadata_url.to_string(),
            secret: None,
            auth: ClientAuth::None,
        });
    }
    let Some(endpoint) = &server.registration_endpoint else {
        return Err(Fail::Refused(
            "this server needs a client registered in advance, which Lid doesn't support yet".into(),
        ));
    };
    register(f, endpoint, redirect_uri)
}

const REGISTRATION: &str = "the client registration";

fn register<H: Host>(f: &mut Fetcher<'_, H>, endpoint: &Url, redirect_uri: &str) -> Result<Client, Fail> {
    let body = serde_json::json!({
        "redirect_uris": [redirect_uri],
        "client_name": "Lid",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    let req = HttpReq {
        method: "POST".into(),
        url: endpoint.as_str().into(),
        headers: vec![
            ("content-type".into(), "application/json".into()),
            ("accept".into(), "application/json".into()),
        ],
        body: body.to_string().into_bytes(),
    };
    let r = match f.send(req)? {
        Answer::Got(r) => r,
        Answer::Redirect(s) => {
            return Err(Fail::Provider(format!(
                "{REGISTRATION}: the server redirected ({s}), which Lid does not follow"
            )));
        }
        Answer::Failed(r) => return Err(Fail::Provider(format!("{REGISTRATION}: the request failed ({r})"))),
    };
    if crate::net::transient(r.status) {
        return Err(Fail::Provider(format!(
            "{REGISTRATION}: the server answered with status {}",
            r.status
        )));
    }
    if r.status != 200 && r.status != 201 {
        return Err(Fail::Refused(format!(
            "this authorization server refused to register Lid as a client (status {})",
            r.status
        )));
    }
    if r.body.len() > MAX_ANSWER {
        return Err(Fail::Provider(format!("{REGISTRATION}: the answer is too large")));
    }
    let Ok(Value::Object(o)) = serde_json::from_slice::<Value>(&r.body) else {
        return Err(Fail::Provider(format!("{REGISTRATION}: the answer is not readable")));
    };
    let bad = |what: &str| Fail::Provider(format!("{REGISTRATION}: {what}"));
    let id = match o.get("client_id") {
        Some(Value::String(s)) if (1..=512).contains(&s.len()) && s.bytes().all(|b| (0x21..=0x7e).contains(&b)) => {
            s.clone()
        }
        _ => return Err(bad("`client_id` is missing or not usable")),
    };
    let secret = match o.get("client_secret") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if (1..=2048).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7e).contains(&b)) => {
            Some(s.clone())
        }
        Some(_) => return Err(bad("`client_secret` is not usable")),
    };
    // The registration must keep the redirect URI Lid asked for.
    match o.get("redirect_uris") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) if a.iter().any(|v| v.as_str() == Some(redirect_uri)) => {}
        Some(_) => return Err(bad("the registered redirect URIs don't include Lid's")),
    }
    let auth = match (o.get("token_endpoint_auth_method").and_then(Value::as_str), &secret) {
        (None, None) | (Some("none"), _) => ClientAuth::None,
        (None, Some(_)) | (Some("client_secret_basic"), Some(_)) => ClientAuth::Basic,
        (Some("client_secret_post"), Some(_)) => ClientAuth::Post,
        _ => return Err(bad("the client authentication method isn't one Lid supports")),
    };
    // A secret that comes with no use for it is dropped, not kept.
    let secret = if auth == ClientAuth::None { None } else { secret };
    Ok(Client { id, secret, auth })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resource_metadata_parameter() {
        for (h, want) in [
            (
                r#"Bearer resource_metadata="https://a.example/p""#,
                Some("https://a.example/p"),
            ),
            (
                r#"Bearer realm="x", resource_metadata = "https://a.example/p", error="y""#,
                Some("https://a.example/p"),
            ),
            (r#"Bearer x_resource_metadata="https://evil.example/""#, None),
            (r#"Bearer resource_metadata=https://a.example/p"#, None),
            (r#"Bearer resource_metadata="unterminated"#, None),
            ("Bearer", None),
            ("", None),
        ] {
            assert_eq!(resource_metadata_param(h), want, "{h}");
        }
    }
}
