//! The token endpoint: the authorization code exchange and the refresh-token grant. Answers are
//! hostile: size-capped, parsed strictly, never echoed (an error shows only a known error code).

use serde_json::Value;

use crate::net::{Answer, Fail, Fetcher, Host, HttpReq, MAX_ANSWER, transient};
use crate::state::ClientAuth;
use crate::util::{base64, form_encode, uri_encode};

/// An access token that is not refreshed before this (or has no `expires_in`) is treated as
/// valid for an hour when there is a refresh token: the scheduler refreshes only a credential
/// with an expiry (contract §4).
pub const DEFAULT_LIFETIME: u64 = 3600;
/// The longest lifetime the type believes (10 years).
const MAX_LIFETIME: u64 = 10 * 365 * 86_400;
const MAX_TOKEN: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Seconds since the epoch, or none (a token with no expiry and no refresh token).
    pub expires_at: Option<u64>,
}

/// Why a token request failed.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    /// The server refused the grant (`invalid_grant`, `invalid_client`, `unauthorized_client`,
    /// `invalid_scope`, `unsupported_grant_type`: only a new sign-in fixes them): the credential needs signing in again.
    Grant(String),
    /// The server refused in another way (a known error code).
    Refused(String),
    /// Unreachable, throttled, failing or unreadable: try again later.
    Transient(String),
}

impl TokenError {
    pub fn into_fail(self) -> Fail {
        match self {
            TokenError::Grant(m) | TokenError::Refused(m) => Fail::Refused(m),
            TokenError::Transient(m) => Fail::Provider(m),
        }
    }
}

pub struct Auth<'a> {
    pub client_id: &'a str,
    pub secret: Option<&'a str>,
    pub method: ClientAuth,
}

/// POSTs a form to the token endpoint.
pub fn request<'a, H: Host>(
    f: &mut Fetcher<'_, H>,
    endpoint: &str,
    auth: &Auth<'a>,
    mut pairs: Vec<(&str, &'a str)>,
    now: u64,
) -> Result<Tokens, TokenError> {
    let mut headers = vec![
        (
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("accept".to_string(), "application/json".to_string()),
    ];
    pairs.push(("client_id", auth.client_id));
    match (auth.method, auth.secret) {
        (ClientAuth::Post, Some(s)) => pairs.push(("client_secret", s)),
        (ClientAuth::Basic, Some(s)) => {
            let cred = format!("{}:{}", uri_encode(auth.client_id.as_bytes()), uri_encode(s.as_bytes()));
            headers.push(("authorization".into(), format!("Basic {}", base64(cred.as_bytes()))));
        }
        (ClientAuth::None, _) => {}
        _ => {
            return Err(TokenError::Refused(
                "the client has no secret to authenticate with".into(),
            ));
        }
    }
    let req = HttpReq {
        method: "POST".into(),
        url: endpoint.into(),
        headers,
        body: form_encode(&pairs).into_bytes(),
    };
    let r = match f.send(req).map_err(|e| TokenError::Transient(e.message()))? {
        Answer::Got(r) => r,
        Answer::Redirect(s) => {
            return Err(TokenError::Transient(format!(
                "the token endpoint redirected ({s}), which Lid does not follow"
            )));
        }
        Answer::Failed(r) => return Err(TokenError::Transient(format!("the token request failed ({r})"))),
    };
    if r.body.len() > MAX_ANSWER {
        return Err(TokenError::Transient("the token endpoint's answer is too large".into()));
    }
    let json = serde_json::from_slice::<Value>(&r.body).ok();
    // An answer that carries an `error` is that error, whatever its status (some servers answer
    // 200).
    // Only a non-empty string `error` counts: some servers send `null` or "" on success.
    let error_text = json
        .as_ref()
        .and_then(|j| j.get("error"))
        .and_then(Value::as_str)
        .filter(|e| !e.is_empty());
    let error_code =
        error_text.filter(|c| (1..=40).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    if r.status != 200 || error_text.is_some() {
        if r.status != 200 && transient(r.status) {
            return Err(TokenError::Transient(format!(
                "the token endpoint answered with status {}",
                r.status
            )));
        }
        // Only a known error code is shown: the description is the server's text, which may echo
        // what Lid sent.
        let code = error_code.unwrap_or("unknown");
        let msg = format!("the token endpoint refused the request ({code})");
        return Err(match code {
            "invalid_grant" | "invalid_client" | "unauthorized_client" | "invalid_scope" | "unsupported_grant_type" => {
                TokenError::Grant(msg)
            }
            _ => TokenError::Refused(msg),
        });
    }
    parse_tokens(json.as_ref(), now)
}

fn token_ok(s: &str, min: u8) -> bool {
    !s.is_empty() && s.len() <= MAX_TOKEN && s.bytes().all(|b| (min..=0x7e).contains(&b))
}

fn parse_tokens(json: Option<&Value>, now: u64) -> Result<Tokens, TokenError> {
    let unreadable = || TokenError::Transient("the token endpoint's answer is not what OAuth defines".into());
    let Some(Value::Object(o)) = json else {
        return Err(unreadable());
    };
    let access_token = match o.get("access_token") {
        Some(Value::String(s)) if token_ok(s, 0x21) => s.clone(),
        _ => return Err(unreadable()),
    };
    match o.get("token_type").and_then(Value::as_str) {
        Some(t) if t.eq_ignore_ascii_case("bearer") => {}
        Some(_) => {
            return Err(TokenError::Refused(
                "the token endpoint issued a token that is not a bearer token".into(),
            ));
        }
        None => return Err(unreadable()),
    }
    let refresh_token = match o.get("refresh_token") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if token_ok(s, 0x20) => Some(s.clone()),
        _ => return Err(unreadable()),
    };
    let expires_in = match o.get("expires_in") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_f64().filter(|f| *f >= 1.0 && f.is_finite()).map(|f| f as u64)),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        Some(_) => return Err(unreadable()),
    }
    .filter(|n| *n > 0);
    let expires_at = match (expires_in, &refresh_token) {
        (Some(n), _) => Some(now.saturating_add(n.min(MAX_LIFETIME))),
        (None, Some(_)) => Some(now + DEFAULT_LIFETIME),
        (None, None) => None,
    };
    Ok(Tokens {
        access_token,
        refresh_token,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Host, HttpResp};
    use crate::redact::Redactor;
    use serde_json::json;

    struct Canned(u16, String);
    impl Host for Canned {
        fn http(&mut self, _: HttpReq) -> Result<HttpResp, String> {
            Ok(HttpResp {
                status: self.0,
                headers: vec![],
                body: self.1.clone().into_bytes(),
            })
        }
        fn now(&self) -> u64 {
            1000
        }
        fn log(&mut self, _: &str) {}
        fn random_bytes(&mut self, n: u32) -> Vec<u8> {
            vec![0; n as usize]
        }
    }

    fn answer(status: u16, body: Value) -> Result<Tokens, TokenError> {
        let mut h = Canned(status, body.to_string());
        let red = Redactor::default();
        let mut f = Fetcher::new(&mut h, &red);
        let auth = Auth {
            client_id: "c",
            secret: None,
            method: ClientAuth::None,
        };
        request(&mut f, "https://auth.example.com/token", &auth, vec![], 1000)
    }

    #[test]
    fn a_2xx_answer_with_a_null_or_empty_error_is_a_success() {
        for e in [json!(null), json!("")] {
            let t = answer(200, json!({"access_token": "a", "token_type": "Bearer", "error": e})).unwrap();
            assert_eq!(t.access_token, "a");
        }
        // A non-empty string error is an error, at any status; an odd one shows as "unknown".
        for (status, e, grant) in [
            (200, "invalid_grant", true),
            (200, "Weird Code!", false),
            (400, "invalid_request", false),
        ] {
            let r = answer(status, json!({"access_token": "a", "token_type": "Bearer", "error": e}));
            match r {
                Err(TokenError::Grant(_)) => assert!(grant, "{e}"),
                Err(TokenError::Refused(m)) => {
                    assert!(!grant, "{e}");
                    assert!(!m.contains("Weird"), "{m}");
                }
                other => panic!("{e}: {other:?}"),
            }
        }
    }

    #[test]
    fn expiry_rules() {
        let t = |j: Value| parse_tokens(Some(&j), 1000);
        let base = json!({"access_token": "a", "token_type": "Bearer"});
        assert_eq!(t(base.clone()).unwrap().expires_at, None);
        let with = |extra: Value| {
            let mut b = base.clone();
            for (k, v) in extra.as_object().unwrap() {
                b[k] = v.clone();
            }
            b
        };
        assert_eq!(
            t(with(json!({"refresh_token": "r"}))).unwrap().expires_at,
            Some(1000 + 3600)
        );
        assert_eq!(
            t(with(json!({"refresh_token": "r", "expires_in": 60})))
                .unwrap()
                .expires_at,
            Some(1060)
        );
        assert_eq!(t(with(json!({"expires_in": "60"}))).unwrap().expires_at, Some(1060));
        assert_eq!(t(with(json!({"expires_in": 60.5}))).unwrap().expires_at, Some(1060));
        assert_eq!(
            t(with(json!({"expires_in": 0, "refresh_token": "r"})))
                .unwrap()
                .expires_at,
            Some(4600)
        );
        assert_eq!(
            t(with(json!({"expires_in": u64::MAX}))).unwrap().expires_at,
            Some(1000 + MAX_LIFETIME)
        );
        for bad in [
            json!({"access_token": "a"}),
            json!({"access_token": "a", "token_type": "mac"}),
            json!({"access_token": "", "token_type": "bearer"}),
            json!({"access_token": "a b", "token_type": "bearer"}),
            json!({"access_token": "a\r\nx: y", "token_type": "bearer"}),
            json!({"access_token": 5, "token_type": "bearer"}),
            json!({"access_token": "a", "token_type": "bearer", "refresh_token": "r\n"}),
            json!({"access_token": "a", "token_type": "bearer", "expires_in": [1]}),
            json!([1]),
        ] {
            assert!(t(bad.clone()).is_err(), "{bad}");
        }
        assert!(parse_tokens(None, 0).is_err());
    }
}
