//! Small pure helpers: hashing, base64, URL and form encoding.

use sha2::{Digest, Sha256};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, padded.
pub fn base64(input: &[u8]) -> String {
    let mut s = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(STD[(n >> 18) as usize & 63] as char);
        s.push(STD[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            STD[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 { STD[n as usize & 63] as char } else { '=' });
    }
    s
}

/// URL-safe base64 without padding (RFC 4648 §5; RFC 7636's `BASE64URL`).
pub fn base64url(input: &[u8]) -> String {
    base64(input).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

/// Percent-encodes every byte but `A-Za-z0-9-._~` (RFC 3986's unreserved), upper-case hex.
pub fn uri_encode(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            s.push(b as char);
        } else {
            s.push('%');
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 15) as usize] as char);
        }
    }
    s
}

/// An `application/x-www-form-urlencoded` body (also an URL query): spaces are `%20`.
pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", uri_encode(k.as_bytes()), uri_encode(v.as_bytes())))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding() {
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64url(&[0xfb, 0xff, 0xfe]), "-__-");
        assert_eq!(uri_encode(b"a b/c~%"), "a%20b%2Fc~%25");
        assert_eq!(
            form_encode(&[("scope", "read write"), ("a", "b&c")]),
            "scope=read%20write&a=b%26c"
        );
    }

    /// RFC 7636 appendix B.
    #[test]
    fn the_pkce_example() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            base64url(&sha256(verifier.as_bytes())),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
