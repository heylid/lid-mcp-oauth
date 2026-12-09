//! The type's fields: their metadata and the same checks, written by hand, inside the type
//! (contract §1.6). `harness/tests` checks that each hand-written check agrees with its pattern.

use crate::bindings::lid::credential_type::types::{Field, FieldKind};
use crate::urls;

pub const SERVER_URL: &str = "server_url";
pub const SCOPES: &str = "scopes";
/// The secrets the type stores (the host requires each stored secret to be a declared field of
/// kind `secret`). They are never shown in a form: `shown-when` names a value that never occurs.
pub const SECRET_FIELDS: &[(&str, &str, u32)] = &[
    ("access_token", "Access token", 16 * 1024),
    ("refresh_token", "Refresh token", 16 * 1024),
    ("client_secret", "Client secret", 2048),
];
pub const MAX_SCOPES: usize = 512;

/// A scope token is `%x21 / %x23-5B / %x5D-7E` (RFC 6749 §3.3); the field is tokens separated by
/// single spaces.
pub const SCOPES_PATTERN: &str = r"^[\x21\x23-\x5B\x5D-\x7E]+( [\x21\x23-\x5B\x5D-\x7E]+)*$";

pub fn is_scopes(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SCOPES
        && s.split(' ')
            .all(|t| !t.is_empty() && t.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E)))
}

/// What a `connect` form asks the user: the server and the scopes.
pub fn form_fields() -> Vec<Field> {
    let mut f = metadata_fields();
    f.truncate(2);
    f
}

pub fn metadata_fields() -> Vec<Field> {
    let mut fields = vec![
        Field {
            name: SERVER_URL.into(),
            label: "MCP server URL".into(),
            kind: FieldKind::Url,
            required: true,
            max_length: urls::MAX_URL as u32,
            pattern: None,
            options: vec![],
            shown_when: None,
        },
        Field {
            name: SCOPES.into(),
            label: "Scopes (optional, separated by spaces)".into(),
            kind: FieldKind::String,
            required: false,
            max_length: MAX_SCOPES as u32,
            pattern: Some(SCOPES_PATTERN.into()),
            options: vec![],
            shown_when: None,
        },
    ];
    for (name, label, max) in SECRET_FIELDS {
        fields.push(Field {
            name: (*name).into(),
            label: (*label).into(),
            kind: FieldKind::Secret,
            required: false,
            max_length: *max,
            pattern: None,
            options: vec![],
            // Never shown: no value of `server_url` is the empty list's.
            shown_when: Some((SERVER_URL.into(), vec![])),
        });
    }
    fields
}

/// What the user gave: the server's URL (checked as §1.2 checks every URL) and the scopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub server_url: String,
    pub scopes: Option<String>,
}

impl Config {
    pub fn from_values(values: &[(String, String)]) -> Result<Config, String> {
        let mut server_url = None;
        let mut scopes = None;
        for (k, v) in values {
            let slot = match k.as_str() {
                SERVER_URL => &mut server_url,
                SCOPES => &mut scopes,
                _ => return Err("unknown field".into()),
            };
            if slot.is_some() {
                return Err("a field is given twice".into());
            }
            *slot = Some(v.as_str());
        }
        let server_url = server_url.ok_or("the MCP server URL is required")?;
        urls::https_url(server_url).map_err(|e| format!("the MCP server URL {e}"))?;
        let scopes = match scopes {
            None | Some("") => None,
            Some(s) if is_scopes(s) => Some(s.to_string()),
            Some(_) => {
                return Err("the scopes must be names separated by single spaces (at most 512 characters)".into());
            }
        };
        Ok(Config {
            server_url: server_url.to_string(),
            scopes,
        })
    }

    pub fn to_values(&self) -> Vec<(String, String)> {
        let mut v = vec![(SERVER_URL.to_string(), self.server_url.clone())];
        if let Some(s) = &self.scopes {
            v.push((SCOPES.to_string(), s.clone()));
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn the_config() {
        let c = Config::from_values(&v(&[
            ("server_url", "https://mcp.example.com/mcp"),
            ("scopes", "read write"),
        ]))
        .unwrap();
        assert_eq!(c.scopes.as_deref(), Some("read write"));
        assert_eq!(c.to_values().len(), 2);
        let c = Config::from_values(&v(&[("server_url", "https://mcp.example.com/mcp"), ("scopes", "")])).unwrap();
        assert_eq!(c.scopes, None);
        for bad in [
            v(&[]),
            v(&[("scopes", "read")]),
            v(&[("server_url", "http://mcp.example.com/mcp")]),
            v(&[("server_url", "https://10.0.0.1/mcp")]),
            v(&[("server_url", "https://mcp.example.com/mcp"), ("scopes", "a  b")]),
            v(&[("server_url", "https://mcp.example.com/mcp"), ("scopes", " a")]),
            v(&[("server_url", "https://mcp.example.com/mcp"), ("scopes", "a\"b")]),
            v(&[
                ("server_url", "https://mcp.example.com/mcp"),
                ("scopes", &"a ".repeat(300)),
            ]),
            v(&[("server_url", "https://mcp.example.com/mcp"), ("x", "y")]),
            v(&[
                ("server_url", "https://mcp.example.com/mcp"),
                ("server_url", "https://mcp.example.com/mcp"),
            ]),
        ] {
            assert!(Config::from_values(&bad).is_err(), "{bad:?}");
        }
    }
}
