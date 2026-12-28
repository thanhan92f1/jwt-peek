// Shared helpers: every key here is generated at test time.
#![allow(dead_code)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rsa::signature::{RandomizedSigner, SignatureEncoding, Signer};
use serde_json::Value;
use sha2::{Sha256, Sha384};
use std::sync::OnceLock;

pub fn b64(d: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(d)
}

pub fn signing_input(header: &Value, claims: &Value) -> String {
    format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    )
}

pub fn rsa_key() -> &'static rsa::RsaPrivateKey {
    static K: OnceLock<rsa::RsaPrivateKey> = OnceLock::new();
    K.get_or_init(|| rsa::RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa keygen"))
}

pub fn sign(alg: &str, header: &Value, claims: &Value, secret: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    let si = signing_input(header, claims);
    let msg = si.as_bytes();
    let sig: Vec<u8> = match alg {
        "HS256" => {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap();
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        "RS256" => rsa::pkcs1v15::SigningKey::<Sha256>::new(rsa_key().clone())
            .sign(msg)
            .to_vec(),
        "PS384" => rsa::pss::BlindedSigningKey::<Sha384>::new(rsa_key().clone())
            .sign_with_rng(&mut OsRng, msg)
            .to_vec(),
        _ => panic!("unsupported alg in helper"),
    };
    format!("{si}.{}", b64(&sig))
}
