//! What the type needs from the host, as a trait (the component uses the WIT imports; unit tests
//! use a fake), the request budget and the checks on every answer.

use crate::redact::Redactor;

pub struct HttpReq {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct HttpResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub trait Host {
    fn http(&mut self, req: HttpReq) -> Result<HttpResp, String>;
    fn now(&self) -> u64;
    fn log(&mut self, line: &str);
    /// `n` bytes from the host's CSPRNG (`n` at most 64).
    fn random_bytes(&mut self, n: u32) -> Vec<u8>;
}

/// Why a step failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Fail {
    /// What the user gave, or a server refusing it (or a server the type won't talk to):
    /// `type_error`, not retryable.
    Refused(String),
    /// A server unreachable, throttling, failing, or answering what the type can't read:
    /// `provider_error`, retryable.
    Provider(String),
}

impl Fail {
    pub fn message(self) -> String {
        match self {
            Fail::Refused(m) | Fail::Provider(m) => m,
        }
    }
}

/// The host allows 8 `http-request`s per call (contract §1.2); the type counts its own so it
/// stops with a clear message first.
pub const MAX_REQUESTS: usize = 8;
/// The largest metadata document the type reads (the host's cap is 1 MiB; real documents are a
/// few KiB).
pub const MAX_DOC: usize = 256 * 1024;
/// The largest token or registration answer the type reads.
pub const MAX_ANSWER: usize = 64 * 1024;

/// One call's budget of requests, and the one place that sends them.
pub struct Fetcher<'a, H: Host> {
    pub host: &'a mut H,
    pub red: &'a Redactor,
    pub used: usize,
}

/// What a request gave back.
pub enum Answer {
    /// The server answered (any status but a redirect).
    Got(HttpResp),
    /// A redirect (never followed): its status.
    Redirect(u16),
    /// The host refused the request, or it failed: a short reason, redacted.
    Failed(String),
}

impl<'a, H: Host> Fetcher<'a, H> {
    pub fn new(host: &'a mut H, red: &'a Redactor) -> Self {
        Fetcher { host, red, used: 0 }
    }

    pub fn send(&mut self, req: HttpReq) -> Result<Answer, Fail> {
        if self.used >= MAX_REQUESTS {
            return Err(Fail::Refused(
                "the server's metadata needs more requests than Lid makes in one step".into(),
            ));
        }
        self.used += 1;
        let (method, url) = (req.method.clone(), req.url.clone());
        match self.host.http(req) {
            Err(reason) => {
                let reason = self.red.clean(&reason, 100);
                self.host.log(&format!("{method} {}: failed ({reason})", log_url(&url)));
                Ok(Answer::Failed(reason))
            }
            Ok(r) if (300..400).contains(&r.status) => {
                self.host
                    .log(&format!("{method} {}: redirect {} refused", log_url(&url), r.status));
                Ok(Answer::Redirect(r.status))
            }
            Ok(r) => {
                self.host
                    .log(&format!("{method} {}: status {}", log_url(&url), r.status));
                Ok(Answer::Got(r))
            }
        }
    }
}

/// A URL for the log: scheme, host and path, never the query (it may hold a code).
fn log_url(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or("").chars().take(200).collect()
}

/// Retrying may help: throttled or a server error.
pub fn transient(status: u16) -> bool {
    status == 429 || status >= 500
}
