//! Splitting and decoding compact JWS/JWE serialisations.

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{Map, Value};
use std::fmt;

/// Error while decoding a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Not three (JWS) or five (JWE) dot-separated parts.
    Parts(usize),
    /// A part is not valid base64url.
    Base64(&'static str),
    /// The header is not a JSON object.
    Header(String),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Parts(n) => write!(
                f,
                "expected 3 dot-separated parts (JWS) or 5 (JWE), found {n}"
            ),
            DecodeError::Base64(part) => write!(f, "the {part} is not valid base64url"),
            DecodeError::Header(e) => write!(f, "the header is not a JSON object: {e}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Payload of a decoded token.
#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    /// A JSON object: the usual JWT claims set.
    Claims(Map<String, Value>),
    /// Valid JSON that is not an object, or not JSON at all.
    Other(Vec<u8>),
    /// JWE: the payload is encrypted.
    Encrypted,
}

/// A token split into its parts. Nothing here is verified.
#[derive(Debug, Clone)]
pub struct Token {
    /// Protected header.
    pub header: Map<String, Value>,
    pub payload: Payload,
    /// Raw signature bytes (empty for unsigned tokens, absent for JWE).
    pub signature: Vec<u8>,
    /// `BASE64URL(header) || '.' || BASE64URL(payload)`, the JWS signing input.
    pub signing_input: String,
    /// Parts that used padding or the standard alphabet instead of
    /// unpadded base64url (accepted, but not canonical).
    pub non_canonical: Vec<&'static str>,
    /// True for a 5-part JWE.
    pub encrypted: bool,
}

impl Token {
    /// The `alg` header parameter, if it is a string.
    pub fn alg(&self) -> Option<&str> {
        self.header.get("alg").and_then(Value::as_str)
    }

    /// The `kid` header parameter, if it is a string.
    pub fn kid(&self) -> Option<&str> {
        self.header.get("kid").and_then(Value::as_str)
    }

    /// The claims object, when the payload is one.
    pub fn claims(&self) -> Option<&Map<String, Value>> {
        match &self.payload {
            Payload::Claims(c) => Some(c),
            _ => None,
        }
    }
}

fn b64(part: &str, name: &'static str, nc: &mut Vec<&'static str>) -> Result<Vec<u8>, DecodeError> {
    if let Ok(v) = URL_SAFE_NO_PAD.decode(part) {
        return Ok(v);
    }
    // Be lenient with padding and the standard alphabet, but remember it.
    let normalised: String = part
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    match URL_SAFE_NO_PAD
        .decode(&normalised)
        .or_else(|_| URL_SAFE.decode(part))
    {
        Ok(v) => {
            nc.push(name);
            Ok(v)
        }
        Err(_) => Err(DecodeError::Base64(name)),
    }
}

/// Remove whitespace, quotes and a leading `Bearer ` / `Authorization:` prefix.
pub fn clean_input(raw: &str) -> String {
    let mut s = raw.trim();
    for prefix in ["authorization:", "bearer "] {
        if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
            s = s[prefix.len()..].trim_start();
        }
    }
    s.trim_matches(|c| c == '"' || c == '\'')
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Decode a compact JWS (3 parts) or JWE (5 parts). The signature is not checked.
pub fn decode(input: &str) -> Result<Token, DecodeError> {
    let s = clean_input(input);
    let parts: Vec<&str> = s.split('.').collect();
    let mut nc = Vec::new();
    match parts.len() {
        3 | 5 => {}
        n => return Err(DecodeError::Parts(n)),
    }
    let header_bytes = b64(parts[0], "header", &mut nc)?;
    let header: Map<String, Value> = match serde_json::from_slice::<Value>(&header_bytes) {
        Ok(Value::Object(m)) => m,
        Ok(_) => return Err(DecodeError::Header("not an object".into())),
        Err(e) => return Err(DecodeError::Header(e.to_string())),
    };
    if parts.len() == 5 {
        return Ok(Token {
            header,
            payload: Payload::Encrypted,
            signature: Vec::new(),
            signing_input: String::new(),
            non_canonical: nc,
            encrypted: true,
        });
    }
    let payload_bytes = b64(parts[1], "payload", &mut nc)?;
    let signature = b64(parts[2], "signature", &mut nc)?;
    let payload = match serde_json::from_slice::<Value>(&payload_bytes) {
        Ok(Value::Object(m)) => Payload::Claims(m),
        _ => Payload::Other(payload_bytes),
    };
    Ok(Token {
        header,
        payload,
        signature,
        signing_input: format!("{}.{}", parts[0], parts[1]),
        non_canonical: nc,
        encrypted: false,
    })
}

/// Encode bytes as unpadded base64url.
pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_jws() {
        let t = decode("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln").unwrap();
        assert_eq!(t.alg(), Some("HS256"));
        assert_eq!(t.claims().unwrap()["sub"], "1");
        assert_eq!(t.signature, b"sig");
        assert!(t.non_canonical.is_empty());
    }

    #[test]
    fn strips_prefixes_and_whitespace() {
        let t = decode("Authorization: Bearer  eyJhbGciOiJub25lIn0.\n e30.\n").unwrap();
        assert_eq!(t.alg(), Some("none"));
        assert!(t.signature.is_empty());
    }

    #[test]
    fn lenient_padding() {
        let t = decode("eyJhbGciOiJub25lIn0=.e30=.").unwrap();
        assert_eq!(t.non_canonical, vec!["header", "payload"]);
    }

    #[test]
    fn errors() {
        assert_eq!(decode("a.b").unwrap_err(), DecodeError::Parts(2));
        assert_eq!(
            decode("@@@.e30.").unwrap_err(),
            DecodeError::Base64("header")
        );
        assert!(matches!(decode("WzFd.e30."), Err(DecodeError::Header(_))));
        assert!(decode("e30.e30.e30.e30").is_err());
    }

    #[test]
    fn jwe_and_non_json_payload() {
        let t = decode("eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.a.b.c.d").unwrap();
        assert!(t.encrypted);
        assert_eq!(t.payload, Payload::Encrypted);
        let t = decode("eyJhbGciOiJub25lIn0.aGVsbG8.").unwrap();
        assert_eq!(t.payload, Payload::Other(b"hello".to_vec()));
    }
}
