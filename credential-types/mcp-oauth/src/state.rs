//! The type's `state` (sealed with the secrets, at most 64 KiB) and the continuation (sealed by
//! the host with the sign-in's `state`, at most 16 KiB). Both are contracts: a later version
//! must read what an earlier one stored.

use serde::{Deserialize, Serialize};

pub const MAX_STATE: usize = 64 * 1024;
pub const MAX_CONTINUATION: usize = 16 * 1024;

/// How the client authenticates at the token endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    /// A public client: `client_id` in the body only (CIMD, and DCR with `none`).
    None,
    /// A registered secret, in the body (`client_secret_post`).
    Post,
    /// A registered secret, in an `Authorization: Basic` header (`client_secret_basic`).
    Basic,
}

/// What a credential keeps besides its secrets (`access_token`, `refresh_token`, and a DCR
/// `client_secret`, which are secrets of the stored credential).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub v: u8,
    pub client_id: String,
    pub client_auth: ClientAuth,
    pub token_endpoint: String,
    pub issuer: String,
    /// The `resource` of token requests (RFC 8707): the resource metadata's identifier. Absent in
    /// a state written before it was stored: the credential's `server_url` then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl State {
    pub fn decode(bytes: &[u8]) -> Result<State, &'static str> {
        if bytes.len() > MAX_STATE {
            return Err("the credential's state is too large");
        }
        let s: State = serde_json::from_slice(bytes).map_err(|_| "the credential's state is unreadable")?;
        if s.v != 1 {
            return Err("the credential's state has an unknown version");
        }
        Ok(s)
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let b = serde_json::to_vec(self).map_err(|_| "the credential's state can't be written")?;
        if b.len() > MAX_STATE {
            return Err("the credential's state is too large");
        }
        Ok(b)
    }
}

/// What an `open-url` step carries until the sign-in comes back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Continuation {
    pub v: u8,
    pub command: String,
    pub server_url: String,
    /// The `resource` parameter (RFC 8707): the resource metadata's identifier.
    pub resource: String,
    /// The scopes field as the user gave it (stored with the credential).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<String>,
    pub redirect_uri: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub client_auth: ClientAuth,
    pub token_endpoint: String,
    pub issuer: String,
    /// The authorization server says it adds `iss` to the callback (RFC 9207): then it must be
    /// there.
    pub iss_supported: bool,
    pub verifier: String,
}

impl Continuation {
    pub fn decode(bytes: &[u8]) -> Result<Continuation, &'static str> {
        if bytes.len() > MAX_CONTINUATION {
            return Err("the sign-in is unreadable");
        }
        let c: Continuation = serde_json::from_slice(bytes).map_err(|_| "the sign-in is unreadable")?;
        if c.v != 1 {
            return Err("the sign-in is unreadable");
        }
        Ok(c)
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let b = serde_json::to_vec(self).map_err(|_| "the sign-in can't be written")?;
        if b.len() > MAX_CONTINUATION {
            return Err("the sign-in is too large");
        }
        Ok(b)
    }
}
