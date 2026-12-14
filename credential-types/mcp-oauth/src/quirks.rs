//! Provider quirks, as data: extra parameters on the authorization URL, keyed by the host of the
//! authorization server (its issuer or its authorization endpoint). Add a row here; no code.

/// (host, extra authorization-request parameters).
pub const QUIRKS: &[(&str, &[(&str, &str)])] = &[
    // Atlassian's authorization server wants the audience of the token it issues.
    ("auth.atlassian.com", &[("audience", "api.atlassian.com")]),
];

/// (issuer host, the other hosts its endpoints may be on). A server's authorization, token and
/// registration endpoints must be on its issuer's host (contract §1.2, so a hostile server can't
/// pair a legitimate authorization endpoint with a token endpoint of its own); a real provider
/// that splits them is a row here. Empty: none is known.
pub const ENDPOINT_HOSTS: &[(&str, &[&str])] = &[];

/// Whether an endpoint on `endpoint_host` is allowed for an issuer on `issuer_host`, by `table`.
pub fn endpoint_host_allowed(table: &[(&str, &[&str])], issuer_host: &str, endpoint_host: &str) -> bool {
    endpoint_host == issuer_host
        || table
            .iter()
            .any(|(i, hosts)| *i == issuer_host && hosts.contains(&endpoint_host))
}

/// The extra parameters for an authorization server, by any of its hosts.
pub fn extra_params(hosts: &[&str]) -> Vec<(&'static str, &'static str)> {
    let mut out: Vec<(&'static str, &'static str)> = Vec::new();
    for (host, params) in QUIRKS {
        if hosts.iter().any(|h| h == host) {
            for p in *params {
                if !out.iter().any(|(k, _)| *k == p.0) {
                    out.push(*p);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls_ok(h: &str) -> bool {
        crate::urls::dns_name_ok(h)
    }

    #[test]
    fn atlassian_gets_its_audience() {
        assert_eq!(
            extra_params(&["x.example", "auth.atlassian.com"]),
            vec![("audience", "api.atlassian.com")]
        );
        assert!(extra_params(&["auth.example.com"]).is_empty());
    }

    #[test]
    fn endpoints_are_on_the_issuers_host_unless_allowlisted() {
        let table: &[(&str, &[&str])] = &[("auth.split.example", &["tokens.split.example"])];
        assert!(endpoint_host_allowed(table, "auth.example.com", "auth.example.com"));
        assert!(!endpoint_host_allowed(table, "auth.example.com", "tokens.example.com"));
        assert!(endpoint_host_allowed(
            table,
            "auth.split.example",
            "tokens.split.example"
        ));
        assert!(!endpoint_host_allowed(
            table,
            "auth.split.example",
            "other.split.example"
        ));
        assert!(!endpoint_host_allowed(table, "evil.example", "tokens.split.example"));
        assert!(ENDPOINT_HOSTS.is_empty() || ENDPOINT_HOSTS.iter().all(|(i, _)| urls_ok(i)));
    }
}
