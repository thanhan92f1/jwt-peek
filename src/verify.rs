//! Optional signature verification with keys the user supplies locally.
//!
//! The key type decides which algorithms are acceptable, so a token cannot
//! switch an RSA public key into an HMAC secret ("algorithm confusion").

use crate::token::Token;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPublicKey};
use serde_json::Value;
use sha2::{Sha256, Sha384, Sha512};
use std::fmt;

/// A public key or shared secret.
#[derive(Clone)]
pub enum Key {
    Hmac(Vec<u8>),
    Rsa(Box<RsaPublicKey>),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print secret material.
        f.write_str(self.describe().as_str())
    }
}

impl Key {
    /// Short description, e.g. `RSA 2048-bit`.
    pub fn describe(&self) -> String {
        match self {
            Key::Hmac(s) => format!("shared secret ({} bytes)", s.len()),
            Key::Rsa(k) => format!("RSA {}-bit", k.size() * 8),
            Key::P256(_) => "EC P-256".into(),
            Key::P384(_) => "EC P-384".into(),
            Key::Ed25519(_) => "Ed25519".into(),
        }
    }

    fn accepts(&self, alg: &str) -> bool {
        matches!(
            (self, alg),
            (Key::Hmac(_), "HS256" | "HS384" | "HS512")
                | (
                    Key::Rsa(_),
                    "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512"
                )
                | (Key::P256(_), "ES256")
                | (Key::P384(_), "ES384")
                | (Key::Ed25519(_), "EdDSA" | "Ed25519")
        )
    }
}

/// A key with the metadata used to select it.
#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub kid: Option<String>,
    /// `alg` restriction from a JWK.
    pub alg: Option<String>,
    pub key: Key,
}

/// Why verification failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    NoAlg,
    Unsigned,
    Encrypted,
    Unsupported(String),
    /// No supplied key fits the token's `alg` (and `kid`).
    NoMatchingKey(String),
    BadSignature,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::NoAlg => f.write_str("token has no alg"),
            VerifyError::Unsigned => f.write_str("token is unsigned (alg none)"),
            VerifyError::Encrypted => f.write_str("JWE tokens cannot be verified with jwt-peek"),
            VerifyError::Unsupported(a) => write!(f, "algorithm {a} is not supported"),
            VerifyError::NoMatchingKey(why) => write!(f, "no supplied key matches: {why}"),
            VerifyError::BadSignature => f.write_str("signature is INVALID"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub alg: String,
    pub kid: Option<String>,
    pub key: String,
    /// Remarks such as a short HMAC secret or a small RSA key.
    pub notes: Vec<String>,
}

/// Parse public keys from PEM (SPKI or PKCS#1), a JWK or a JWK Set.
pub fn parse_keys(data: &[u8]) -> Result<Vec<KeyEntry>, String> {
    let text = std::str::from_utf8(data)
        .map_err(|_| "key file is not UTF-8 (DER is not supported; convert to PEM)".to_string())?;
    let trimmed = text.trim_start();
    if trimmed.starts_with("-----BEGIN") {
        return parse_pem(text).map(|k| {
            vec![KeyEntry {
                kid: None,
                alg: None,
                key: k,
            }]
        });
    }
    let v: Value =
        serde_json::from_str(text).map_err(|e| format!("key file is neither PEM nor JSON: {e}"))?;
    let list: Vec<&Value> = match v.get("keys") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(_) => return Err("\"keys\" is not an array".into()),
        None => vec![&v],
    };
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for (i, jwk) in list.iter().enumerate() {
        match parse_jwk(jwk) {
            Ok(e) => out.push(e),
            Err(e) => errors.push(format!("key {i}: {e}")),
        }
    }
    if out.is_empty() {
        return Err(if errors.is_empty() {
            "no keys found".into()
        } else {
            errors.join("; ")
        });
    }
    Ok(out)
}

fn parse_pem(text: &str) -> Result<Key, String> {
    if text.contains("BEGIN RSA PUBLIC KEY") {
        return RsaPublicKey::from_pkcs1_pem(text.trim())
            .map(|k| Key::Rsa(Box::new(k)))
            .map_err(|e| format!("invalid PKCS#1 RSA public key: {e}"));
    }
    if text.contains("PRIVATE KEY") {
        return Err("this is a private key; pass the public key instead".into());
    }
    if text.contains("BEGIN CERTIFICATE") {
        return Err("certificates are not supported; extract the key with: openssl x509 -pubkey -noout -in cert.pem".into());
    }
    if let Ok(k) = RsaPublicKey::from_public_key_pem(text.trim()) {
        return Ok(Key::Rsa(Box::new(k)));
    }
    if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_pem(text.trim()) {
        return Ok(Key::P256(k));
    }
    if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_pem(text.trim()) {
        return Ok(Key::P384(k));
    }
    if let Ok(k) = ed25519_dalek::VerifyingKey::from_public_key_pem(text.trim()) {
        return Ok(Key::Ed25519(k));
    }
    Err("unsupported PEM public key (supported: RSA, EC P-256, EC P-384, Ed25519)".into())
}

fn field(jwk: &Value, name: &str) -> Result<Vec<u8>, String> {
    let s = jwk
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing \"{name}\""))?;
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| format!("\"{name}\" is not base64url"))
}

/// Parse one JWK (RFC 7517/7518/8037).
pub fn parse_jwk(jwk: &Value) -> Result<KeyEntry, String> {
    let kty = jwk
        .get("kty")
        .and_then(Value::as_str)
        .ok_or("missing \"kty\"")?;
    let key = match kty {
        "RSA" => {
            let n = BigUint::from_bytes_be(&field(jwk, "n")?);
            let e = BigUint::from_bytes_be(&field(jwk, "e")?);
            Key::Rsa(Box::new(
                RsaPublicKey::new(n, e).map_err(|e| e.to_string())?,
            ))
        }
        "EC" => {
            let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or("");
            let (x, y) = (field(jwk, "x")?, field(jwk, "y")?);
            let mut sec1 = vec![4u8];
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            match crv {
                "P-256" => Key::P256(
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                        .map_err(|_| "invalid P-256 point")?,
                ),
                "P-384" => Key::P384(
                    p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                        .map_err(|_| "invalid P-384 point")?,
                ),
                other => return Err(format!("unsupported EC curve {other:?}")),
            }
        }
        "OKP" => {
            let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or("");
            if crv != "Ed25519" {
                return Err(format!("unsupported OKP curve {crv:?}"));
            }
            let x: [u8; 32] = field(jwk, "x")?
                .try_into()
                .map_err(|_| "Ed25519 key must be 32 bytes")?;
            Key::Ed25519(
                ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| "invalid Ed25519 key")?,
            )
        }
        "oct" => Key::Hmac(field(jwk, "k")?),
        other => return Err(format!("unsupported kty {other:?}")),
    };
    Ok(KeyEntry {
        kid: jwk.get("kid").and_then(Value::as_str).map(str::to_owned),
        alg: jwk.get("alg").and_then(Value::as_str).map(str::to_owned),
        key,
    })
}

/// Verify the token's signature with one of `keys`.
pub fn verify(t: &Token, keys: &[KeyEntry]) -> Result<Verified, VerifyError> {
    if t.encrypted {
        return Err(VerifyError::Encrypted);
    }
    let alg = t.alg().ok_or(VerifyError::NoAlg)?;
    if alg.eq_ignore_ascii_case("none") {
        return Err(VerifyError::Unsigned);
    }
    if !matches!(
        alg,
        "HS256"
            | "HS384"
            | "HS512"
            | "RS256"
            | "RS384"
            | "RS512"
            | "PS256"
            | "PS384"
            | "PS512"
            | "ES256"
            | "ES384"
            | "EdDSA"
            | "Ed25519"
    ) {
        return Err(VerifyError::Unsupported(alg.to_owned()));
    }
    let kid = t.kid();
    let fitting: Vec<&KeyEntry> = keys
        .iter()
        .filter(|k| k.key.accepts(alg))
        .filter(|k| k.alg.as_deref().is_none_or(|a| a == alg))
        .collect();
    if fitting.is_empty() {
        let have: Vec<String> = keys.iter().map(|k| k.key.describe()).collect();
        return Err(VerifyError::NoMatchingKey(format!(
            "token alg {alg}, keys: {}",
            have.join(", ")
        )));
    }
    let by_kid: Vec<&KeyEntry> = match kid {
        Some(k) if fitting.iter().any(|e| e.kid.as_deref() == Some(k)) => fitting
            .into_iter()
            .filter(|e| e.kid.as_deref() == Some(k))
            .collect(),
        Some(k) if fitting.iter().all(|e| e.kid.is_some()) => {
            return Err(VerifyError::NoMatchingKey(format!("no key with kid {k:?}")));
        }
        _ => fitting,
    };
    let msg = t.signing_input.as_bytes();
    for entry in by_kid {
        if check(&entry.key, alg, msg, &t.signature) {
            let mut notes = Vec::new();
            match &entry.key {
                Key::Hmac(s) => {
                    let min = match alg {
                        "HS384" => 48,
                        "HS512" => 64,
                        _ => 32,
                    };
                    if s.len() < min {
                        notes.push(format!(
                            "the secret is {} bytes; {alg} needs at least {min} (RFC 7518 3.2)",
                            s.len()
                        ));
                    }
                }
                Key::Rsa(k) if k.size() * 8 < 2048 => {
                    notes.push(format!(
                        "RSA key is {} bits; use at least 2048",
                        k.size() * 8
                    ));
                }
                _ => {}
            }
            return Ok(Verified {
                alg: alg.to_owned(),
                kid: entry.kid.clone(),
                key: entry.key.describe(),
                notes,
            });
        }
    }
    Err(VerifyError::BadSignature)
}

fn hmac_ok<M: Mac + hmac::digest::KeyInit>(secret: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match <M as hmac::digest::KeyInit>::new_from_slice(secret) {
        Ok(mut m) => {
            m.update(msg);
            m.verify_slice(sig).is_ok()
        }
        Err(_) => false,
    }
}

fn check(key: &Key, alg: &str, msg: &[u8], sig: &[u8]) -> bool {
    match (key, alg) {
        (Key::Hmac(s), "HS256") => hmac_ok::<Hmac<Sha256>>(s, msg, sig),
        (Key::Hmac(s), "HS384") => hmac_ok::<Hmac<Sha384>>(s, msg, sig),
        (Key::Hmac(s), "HS512") => hmac_ok::<Hmac<Sha512>>(s, msg, sig),
        (Key::Rsa(k), _) => {
            let Ok(s) = rsa::pkcs1v15::Signature::try_from(sig) else {
                return false;
            };
            let k = (**k).clone();
            match alg {
                "RS256" => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(k)
                    .verify(msg, &s)
                    .is_ok(),
                "RS384" => rsa::pkcs1v15::VerifyingKey::<Sha384>::new(k)
                    .verify(msg, &s)
                    .is_ok(),
                "RS512" => rsa::pkcs1v15::VerifyingKey::<Sha512>::new(k)
                    .verify(msg, &s)
                    .is_ok(),
                _ => {
                    let Ok(s) = rsa::pss::Signature::try_from(sig) else {
                        return false;
                    };
                    match alg {
                        "PS256" => rsa::pss::VerifyingKey::<Sha256>::new(k)
                            .verify(msg, &s)
                            .is_ok(),
                        "PS384" => rsa::pss::VerifyingKey::<Sha384>::new(k)
                            .verify(msg, &s)
                            .is_ok(),
                        "PS512" => rsa::pss::VerifyingKey::<Sha512>::new(k)
                            .verify(msg, &s)
                            .is_ok(),
                        _ => false,
                    }
                }
            }
        }
        (Key::P256(k), "ES256") => {
            p256::ecdsa::Signature::from_slice(sig).is_ok_and(|s| k.verify(msg, &s).is_ok())
        }
        (Key::P384(k), "ES384") => {
            p384::ecdsa::Signature::from_slice(sig).is_ok_and(|s| k.verify(msg, &s).is_ok())
        }
        (Key::Ed25519(k), _) => ed25519_dalek::Signature::from_slice(sig)
            .is_ok_and(|s| k.verify_strict(msg, &s).is_ok()),
        _ => false,
    }
}
