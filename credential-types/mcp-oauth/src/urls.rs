//! Every URL the type reads from a document, or is given, is checked here before it is used
//! (contract §1.2): https on 443, a DNS name (never an IP literal, never an internal name), no
//! user info, no fragment, at most 2 KiB. The host checks again (`SafeResolver`, no redirects).

use url::{Host, Url};

pub const MAX_URL: usize = 2048;

/// A name the host refuses too (lid-credentials `policy::is_forbidden_name`): no dot, or under
/// an internal suffix.
pub fn forbidden_name(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    let suffix = |s: &str| n == s || n.ends_with(&format!(".{s}"));
    !n.contains('.')
        || suffix("localhost")
        || suffix("local")
        || suffix("internal")
        || suffix("svc")
        || suffix("cluster.local")
        || suffix("arpa")
        || suffix("lan")
        || suffix("home")
        || suffix("corp")
        || suffix("intranet")
        || n == "instance-data"
        || n == "instance-data.ec2"
}

fn label_ok(l: &str) -> bool {
    (1..=63).contains(&l.len())
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A host name the host's patterns could match: lower-case labels, no trailing dot, not an IP
/// literal in any spelling (the last label is not a number), not an internal name.
pub fn dns_name_ok(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').all(label_ok)
        && !h
            .rsplit('.')
            .next()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
        && !forbidden_name(h)
}

/// Parses `s` as an address the type may fetch or send the user to. The error is a fixed phrase.
pub fn https_url(s: &str) -> Result<Url, &'static str> {
    if s.is_empty() || s.len() > MAX_URL {
        return Err("empty or longer than 2 KiB");
    }
    if s.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'\\' || b >= 0x80) {
        return Err("has a space, control, backslash or non-ASCII character");
    }
    let u = Url::parse(s).map_err(|_| "is not a URL")?;
    if u.scheme() != "https" {
        return Err("is not https");
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("has user info");
    }
    if u.fragment().is_some() {
        return Err("has a fragment");
    }
    if u.port().is_some() {
        return Err("is not on port 443");
    }
    match u.host() {
        Some(Host::Domain(d)) if dns_name_ok(d) => Ok(u),
        Some(Host::Domain(_)) => Err("names an internal or malformed host"),
        _ => Err("is not a DNS name"),
    }
}

/// The host of a URL [`https_url`] accepted.
pub fn host_of(u: &Url) -> &str {
    u.host_str().unwrap_or("")
}

/// `https://host`, for a URL [`https_url`] accepted.
pub fn origin(u: &Url) -> String {
    format!("https://{}", host_of(u))
}

/// The path with its terminating slashes removed (`""` for the root): what RFC 8414 and
/// RFC 9728 insert after `/.well-known/<suffix>`.
pub fn path_part(u: &Url) -> &str {
    u.path().trim_end_matches('/')
}

/// `https://host/.well-known/<suffix><path>` (the path inserted after the well-known part).
pub fn well_known_inserted(u: &Url, suffix: &str) -> String {
    format!("{}/.well-known/{suffix}{}", origin(u), path_part(u))
}

/// `https://host/.well-known/<suffix>`.
pub fn well_known_origin(u: &Url, suffix: &str) -> String {
    format!("{}/.well-known/{suffix}", origin(u))
}

/// The same address for comparing: lower-case host, path without terminating slashes, query.
pub fn canonical(u: &Url) -> String {
    format!(
        "{}{}{}",
        origin(u),
        path_part(u),
        u.query().map(|q| format!("?{q}")).unwrap_or_default()
    )
}

/// Two issuer identifiers are equal when they are the same string (RFC 8414 §3.3, RFC 9207: a
/// simple string comparison; no terminating-slash leniency).
pub fn same_issuer(a: &str, b: &str) -> bool {
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_public_https_address() {
        for ok in [
            "https://mcp.linear.app/mcp",
            "https://MCP.Linear.app:443/mcp?x=1",
            "https://auth.example.com",
            "https://xn--bcher-kva.example/path",
            "https://a.b.c.example.co.uk/.well-known/x",
        ] {
            assert!(https_url(ok).is_ok(), "{ok}");
        }
        assert_eq!(
            host_of(&https_url("https://MCP.Linear.app:443/mcp").unwrap()),
            "mcp.linear.app"
        );
    }

    #[test]
    fn refuses_everything_else() {
        let long = format!("https://example.com/{}", "a".repeat(2100));
        for bad in [
            "http://example.com/",
            "https://169.254.169.254/latest",
            "https://169.254.169.254.nip.io.1/",
            "https://2852039166/",
            "https://0x7f.1/",
            "https://127.1/",
            "https://[::1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://localhost/",
            "https://db/",
            "https://metadata.google.internal/",
            "https://foo.svc.cluster.local/",
            "https://printer.local/",
            "https://user@example.com/",
            "https://user:pw@example.com/",
            "https://example.com:8443/",
            "https://example.com:80/",
            "https://example.com/#frag",
            "https://example.com./",
            "https://exa_mple.com/",
            "https://exam ple.com/",
            "https://example.com/a b",
            "https://example.com\\@evil.example/",
            "https://example.com/\u{e9}",
            "https://-a.example.com/",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "//example.com/",
            "/relative",
            "",
            &long,
        ] {
            assert!(https_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn well_known_urls() {
        let u = https_url("https://mcp.example.com/a/mcp/").unwrap();
        assert_eq!(
            well_known_inserted(&u, "oauth-protected-resource"),
            "https://mcp.example.com/.well-known/oauth-protected-resource/a/mcp"
        );
        let root = https_url("https://mcp.example.com/").unwrap();
        assert_eq!(
            well_known_inserted(&root, "oauth-authorization-server"),
            "https://mcp.example.com/.well-known/oauth-authorization-server"
        );
        assert!(same_issuer("https://a.example/", "https://a.example/"));
        assert!(!same_issuer("https://a.example/", "https://a.example"));
        assert!(!same_issuer("https://a.example/x", "https://a.example"));
    }
}
