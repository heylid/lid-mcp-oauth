//! Provider quirks, as data: extra parameters on the authorization URL, keyed by the host of the
//! authorization server (its issuer or its authorization endpoint). Add a row here; no code.

/// (host, extra authorization-request parameters).
pub const QUIRKS: &[(&str, &[(&str, &str)])] = &[
    // Atlassian's authorization server wants the audience of the token it issues.
    ("auth.atlassian.com", &[("audience", "api.atlassian.com")]),
];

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

    #[test]
    fn atlassian_gets_its_audience() {
        assert_eq!(
            extra_params(&["x.example", "auth.atlassian.com"]),
            vec![("audience", "api.atlassian.com")]
        );
        assert!(extra_params(&["auth.example.com"]).is_empty());
    }
}
