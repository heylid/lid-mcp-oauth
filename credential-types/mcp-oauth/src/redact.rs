//! Messages that leave the type: an upstream's text is cut to a known field, at most 200
//! characters, printable only, with every secret the type knows replaced by `[redacted]`, also in
//! its base64 (padded or not, standard or URL-safe) and URL-encoded (`%XX` or `%xx`) forms
//! (contract §1.7; the host redacts again).

use crate::util::{base64, uri_encode};

pub const UPSTREAM_MAX: usize = 200;

#[derive(Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    pub fn add(&mut self, secret: &str) {
        if secret.len() < 4 {
            return;
        }
        let b64 = base64(secret.as_bytes());
        let b64url = b64.replace('+', "-").replace('/', "_");
        let url = uri_encode(secret.as_bytes());
        for form in [
            secret.to_string(),
            b64.trim_end_matches('=').to_string(),
            b64url.trim_end_matches('=').to_string(),
            b64,
            b64url,
            lower_escapes(&url),
            url,
        ] {
            if !self.secrets.contains(&form) {
                self.secrets.push(form);
            }
        }
        // Longest first, so a secret containing another is replaced whole.
        self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    }

    /// Redacts, then keeps printable characters (whitespace collapsed), at most `max` of them.
    pub fn clean(&self, text: &str, max: usize) -> String {
        let mut t = text.to_string();
        for s in &self.secrets {
            t = t.replace(s.as_str(), "[redacted]");
        }
        let t = t
            .split(|c: char| c.is_whitespace() || c.is_control())
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let mut out: String = t.chars().take(max).collect();
        if t.chars().count() > max {
            out.push('…');
        }
        out
    }
}

/// `%2F` → `%2f`: the same escape, as some encoders write it.
fn lower_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut after = 0;
    for c in s.chars() {
        if after > 0 {
            out.push(c.to_ascii_lowercase());
            after -= 1;
        } else {
            if c == '%' {
                after = 2;
            }
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_every_form() {
        let mut r = Redactor::default();
        r.add("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
        r.add("abc");
        let msg = "key wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY b64 d0phbHJYVXRuRkVNSS9LN01ERU5HK2JQeFJmaUNZRVhBTVBMRUtFWQ== url wJalrXUtnFEMI%2FK7MDENG%2BbPxRfiCYEXAMPLEKEY abc\u{7}\n\tend";
        assert_eq!(
            r.clean(msg, 500),
            "key [redacted] b64 [redacted] url [redacted] abc end"
        );
        // Every other form: unpadded, URL-safe, lower-case escapes.
        let secret = "k>?~x/secre";
        let mut r2 = Redactor::default();
        r2.add(secret);
        let b64 = base64(secret.as_bytes());
        assert!(b64.contains('/'), "{b64}");
        assert!(b64.ends_with('='), "{b64}");
        let url = uri_encode(secret.as_bytes());
        for form in [
            b64.clone(),
            b64.trim_end_matches('=').to_string(),
            b64.replace('+', "-").replace('/', "_"),
            b64.replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_string(),
            lower_escapes(&url),
            url,
        ] {
            assert_eq!(r2.clean(&format!("x {form} y"), 500), "x [redacted] y", "{form}");
        }
        assert_eq!(
            r.clean(&"x".repeat(300), UPSTREAM_MAX).chars().count(),
            UPSTREAM_MAX + 1
        );
    }
}
