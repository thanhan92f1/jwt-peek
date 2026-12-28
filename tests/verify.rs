mod common;

use common::*;
use jwt_peek::{decode, parse_keys, verify, Key, KeyEntry, VerifyError};
use rand::rngs::OsRng;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::traits::PublicKeyParts;
use serde_json::json;

fn hmac_entry(secret: &[u8]) -> Vec<KeyEntry> {
    vec![KeyEntry {
        kid: None,
        alg: None,
        key: Key::Hmac(secret.to_vec()),
    }]
}

#[test]
fn hmac_roundtrip_and_short_secret_note() {
    let secret = [7u8; 32];
    let t = decode(&sign(
        "HS256",
        &json!({"alg": "HS256"}),
        &json!({"sub": "a"}),
        &secret,
    ))
    .unwrap();
    let v = verify(&t, &hmac_entry(&secret)).unwrap();
    assert_eq!(v.alg, "HS256");
    assert!(v.notes.is_empty());
    assert_eq!(
        verify(&t, &hmac_entry(b"wrong")).unwrap_err(),
        VerifyError::BadSignature
    );

    let t = decode(&sign(
        "HS256",
        &json!({"alg": "HS256"}),
        &json!({}),
        b"short",
    ))
    .unwrap();
    let v = verify(&t, &hmac_entry(b"short")).unwrap();
    assert_eq!(v.notes.len(), 1);
}

#[test]
fn rsa_pem_and_jwks_with_kid() {
    let public = rsa_key().to_public_key();
    let pem = public.to_public_key_pem(LineEnding::LF).unwrap();
    let keys = parse_keys(pem.as_bytes()).unwrap();
    let t = decode(&sign(
        "RS256",
        &json!({"alg": "RS256", "kid": "k2"}),
        &json!({"sub": "a"}),
        b"",
    ))
    .unwrap();
    assert_eq!(verify(&t, &keys).unwrap().key, "RSA 2048-bit");

    let pss = decode(&sign(
        "PS384",
        &json!({"alg": "PS384"}),
        &json!({"sub": "a"}),
        b"",
    ))
    .unwrap();
    assert!(verify(&pss, &keys).is_ok());

    let jwks = json!({"keys": [
        {"kty": "RSA", "kid": "k1", "n": b64(&[0xc5; 256]), "e": "AQAB"},
        {"kty": "RSA", "kid": "k2", "alg": "RS256", "n": b64(&public.n().to_bytes_be()), "e": b64(&public.e().to_bytes_be())},
        {"kty": "unknown"}
    ]});
    let keys = parse_keys(jwks.to_string().as_bytes()).unwrap();
    assert_eq!(keys.len(), 2);
    let v = verify(&t, &keys).unwrap();
    assert_eq!(v.kid.as_deref(), Some("k2"));

    let other = decode(&sign(
        "RS256",
        &json!({"alg": "RS256", "kid": "k9"}),
        &json!({}),
        b"",
    ))
    .unwrap();
    assert!(matches!(
        verify(&other, &keys),
        Err(VerifyError::NoMatchingKey(_))
    ));
    // An alg restriction on the JWK is honoured.
    assert!(matches!(
        verify(&pss, &keys[1..]),
        Err(VerifyError::NoMatchingKey(_))
    ));

    // Tampering breaks the signature.
    let mut parts: Vec<String> = sign(
        "RS256",
        &json!({"alg": "RS256"}),
        &json!({"admin": false}),
        b"",
    )
    .split('.')
    .map(String::from)
    .collect();
    parts[1] = b64(json!({"admin": true}).to_string().as_bytes());
    let bad = decode(&parts.join(".")).unwrap();
    assert_eq!(
        verify(&bad, &parse_keys(pem.as_bytes()).unwrap()).unwrap_err(),
        VerifyError::BadSignature
    );
}

#[test]
fn algorithm_confusion_is_refused() {
    // An attacker signs with HS256 using the public key PEM as the secret.
    let pem = rsa_key()
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let forged = decode(&sign(
        "HS256",
        &json!({"alg": "HS256"}),
        &json!({"admin": true}),
        pem.as_bytes(),
    ))
    .unwrap();
    let keys = parse_keys(pem.as_bytes()).unwrap();
    assert!(matches!(
        verify(&forged, &keys),
        Err(VerifyError::NoMatchingKey(_))
    ));
}

#[test]
fn ecdsa_and_eddsa() {
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::EncodePublicKey as _;
    let sk = p256::ecdsa::SigningKey::random(&mut OsRng);
    let si = signing_input(&json!({"alg": "ES256"}), &json!({"sub": "e"}));
    let sig: p256::ecdsa::Signature = sk.sign(si.as_bytes());
    let t = decode(&format!("{si}.{}", b64(&sig.to_bytes()))).unwrap();
    let pem = sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    assert!(verify(&t, &parse_keys(pem.as_bytes()).unwrap()).is_ok());
    let point = sk.verifying_key().to_encoded_point(false);
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap())});
    assert!(verify(&t, &parse_keys(jwk.to_string().as_bytes()).unwrap()).is_ok());

    let sk = p384::ecdsa::SigningKey::random(&mut OsRng);
    let si = signing_input(&json!({"alg": "ES384"}), &json!({"sub": "e"}));
    let sig: p384::ecdsa::Signature = sk.sign(si.as_bytes());
    let t = decode(&format!("{si}.{}", b64(&sig.to_bytes()))).unwrap();
    let pem = p384::pkcs8::EncodePublicKey::to_public_key_pem(sk.verifying_key(), LineEnding::LF)
        .unwrap();
    let keys = parse_keys(pem.as_bytes()).unwrap();
    assert_eq!(verify(&t, &keys).unwrap().key, "EC P-384");

    let sk = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let si = signing_input(&json!({"alg": "EdDSA"}), &json!({"sub": "e"}));
    let sig = ed25519_dalek::Signer::sign(&sk, si.as_bytes());
    let t = decode(&format!("{si}.{}", b64(&sig.to_bytes()))).unwrap();
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": b64(sk.verifying_key().as_bytes())});
    assert!(verify(&t, &parse_keys(jwk.to_string().as_bytes()).unwrap()).is_ok());
    let pem = ed25519_dalek::pkcs8::EncodePublicKey::to_public_key_pem(
        &sk.verifying_key(),
        LineEnding::LF,
    )
    .unwrap();
    assert!(verify(&t, &parse_keys(pem.as_bytes()).unwrap()).is_ok());
}

#[test]
fn refusals_and_key_errors() {
    let none = decode("eyJhbGciOiJub25lIn0.e30.").unwrap();
    assert_eq!(
        verify(&none, &hmac_entry(b"x")).unwrap_err(),
        VerifyError::Unsigned
    );
    let es512 = decode("eyJhbGciOiJFUzUxMiJ9.e30.c2ln").unwrap();
    assert!(matches!(
        verify(&es512, &hmac_entry(b"x")),
        Err(VerifyError::Unsupported(_))
    ));
    let jwe = decode("eyJhbGciOiJkaXIifQ.a.b.c.d").unwrap();
    assert_eq!(
        verify(&jwe, &hmac_entry(b"x")).unwrap_err(),
        VerifyError::Encrypted
    );

    assert!(
        parse_keys(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
            .unwrap_err()
            .contains("private key")
    );
    assert!(
        parse_keys(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
            .unwrap_err()
            .contains("openssl")
    );
    assert!(parse_keys(b"not json").is_err());
    assert!(parse_keys(br#"{"keys": 1}"#).is_err());
    assert!(parse_keys(br#"{"keys": []}"#).is_err());
    assert!(parse_keys(br#"{"kty": "EC", "crv": "P-521", "x": "AA", "y": "AA"}"#).is_err());
    assert!(parse_keys(br#"{"kty": "OKP", "crv": "X25519", "x": "AA"}"#).is_err());
    let oct = parse_keys(br#"{"kty": "oct", "k": "c2VjcmV0"}"#).unwrap();
    assert_eq!(format!("{:?}", oct[0].key), "shared secret (6 bytes)");
}
