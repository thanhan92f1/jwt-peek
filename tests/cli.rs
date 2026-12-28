mod common;

use common::*;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_jwt-peek"))
}

fn run_stdin(args: &[&str], input: &str) -> Output {
    let mut child = bin()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn tmp(name: &str, data: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("jwt-peek-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    p
}

const NOW: &str = "1800000000";
// {"alg":"none"} . {} . (no signature)
const UNSIGNED: &str = concat!("eyJhbGciOiJub25lIn0", ".e30.");

#[test]
fn decodes_from_stdin_with_times() {
    let token = sign(
        "HS256",
        &json!({"alg": "HS256", "typ": "JWT"}),
        &json!({"sub": "alice", "iat": 1_799_996_400, "exp": 1_800_003_600}),
        b"x",
    );
    let out = run_stdin(&["--now", NOW], &format!("Bearer {token}\n"));
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("\"sub\": \"alice\""), "{s}");
    assert!(
        s.contains("exp       2027-01-15T09:00:00Z  (in 1h 0m)"),
        "{s}"
    );
    assert!(s.contains("NOT verified"));
    assert!(s.contains("JP002"));
}

#[test]
fn verifies_with_secret_file_and_env() {
    let secret = b"0123456789abcdef0123456789abcdef";
    let token = sign(
        "HS256",
        &json!({"alg": "HS256"}),
        &json!({"exp": 1_800_000_100, "iss": "a", "aud": "b"}),
        secret,
    );
    let mut with_nl = secret.to_vec();
    with_nl.push(b'\n');
    let f = tmp("secret", &with_nl);
    let out = bin()
        .args(["--now", NOW, "--secret-file", f.to_str().unwrap(), &token])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Signature: valid (HS256"));

    let out = bin()
        .env("JWT_TEST_SECRET", "nope")
        .args(["--now", NOW, "--secret-env", "JWT_TEST_SECRET", &token])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("INVALID"));
    // The secret never appears in output.
    assert!(!String::from_utf8_lossy(&out.stdout).contains("nope"));
}

#[test]
fn verifies_rsa_and_prints_json() {
    let pem = rsa_key()
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let key = tmp("rsa.pem", pem.as_bytes());
    let token = sign(
        "RS256",
        &json!({"alg": "RS256", "kid": "../../etc/passwd"}),
        &json!({"iat": 0, "exp": 1, "password": "x"}),
        b"",
    );
    let out = bin()
        .args([
            "--json",
            "--now",
            NOW,
            "--key",
            key.to_str().unwrap(),
            "--fail-on",
            "warning",
            &token,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["verification"]["status"], "valid");
    let codes: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    for c in ["JP004", "JP007", "JP014"] {
        assert!(codes.contains(&c), "{codes:?}");
    }
    assert_eq!(v["times"][1]["utc"], "1970-01-01T00:00:01Z");
}

#[test]
fn errors_exit_2() {
    let out = bin().arg("not-a-token").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = bin().args(["--fail-on", "loud", "a.b.c"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = bin()
        .args(["--key", "/nonexistent/key.pem", UNSIGNED])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = bin().arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("jwt-peek "));
}

#[test]
fn jwe_and_no_lint() {
    // Header {"alg":"dir","enc":"A256GCM"}, then empty key, iv, ciphertext, tag.
    let jwe = [
        "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0",
        "",
        "aXY",
        "Y3Q",
        "dGFn",
    ]
    .join(".");
    let out = bin().args(["--no-lint", &jwe]).output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("encrypted (JWE)") && !s.contains("Findings"));
}
