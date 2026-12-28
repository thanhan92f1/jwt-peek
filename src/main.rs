use clap::Parser;
use jwt_peek::time::{parse_duration, relative, rfc3339};
use jwt_peek::{decode, lint, parse_keys, verify, Key, KeyEntry, LintOptions, Payload, Severity};
use serde_json::{json, Value};
use std::io::{IsTerminal, Read};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

/// Decode and inspect a JWT/JWS offline without trusting it.
///
/// The token is read from the argument, or from stdin when it is "-" or
/// missing (preferred: keeps tokens out of shell history). Nothing is sent
/// over the network.
#[derive(Parser, Debug)]
#[command(name = "jwt-peek", version, about, long_about = None)]
struct Cli {
    /// Token, or "-" for stdin. A "Bearer " prefix is accepted.
    token: Option<String>,

    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,

    /// Verify with a public key: PEM (SPKI or PKCS#1) or a JWK / JWK Set file.
    #[arg(long, value_name = "FILE")]
    key: Option<std::path::PathBuf>,

    /// Verify an HS256/384/512 token with the secret in this file (raw bytes;
    /// one trailing newline is removed).
    #[arg(long, value_name = "FILE", conflicts_with = "secret_env")]
    secret_file: Option<std::path::PathBuf>,

    /// Verify an HS256/384/512 token with the secret in this environment variable.
    #[arg(long, value_name = "VAR")]
    secret_env: Option<String>,

    /// Treat the secret as base64url and decode it first.
    #[arg(long)]
    secret_base64: bool,

    /// Evaluate times against this Unix timestamp instead of the clock.
    #[arg(long, value_name = "UNIX")]
    now: Option<i64>,

    /// Warn when exp - iat is longer than this (e.g. 15m, 24h, 7d).
    #[arg(long, default_value = "24h", value_name = "DURATION")]
    max_lifetime: String,

    /// Exit 1 when a lint finding at or above this level exists: info, warning, error, never.
    #[arg(long, default_value = "never", value_name = "LEVEL")]
    fail_on: String,

    /// Do not lint; only decode (and verify).
    #[arg(long)]
    no_lint: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("jwt-peek: {e}");
            ExitCode::from(2)
        }
    }
}

fn read_secret(cli: &Cli) -> Result<Option<Vec<u8>>, String> {
    let raw = if let Some(p) = &cli.secret_file {
        let mut b = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if b.ends_with(b"\n") {
            b.pop();
            if b.ends_with(b"\r") {
                b.pop();
            }
        }
        b
    } else if let Some(var) = &cli.secret_env {
        std::env::var(var)
            .map_err(|_| format!("environment variable {var} is not set"))?
            .into_bytes()
    } else {
        return Ok(None);
    };
    if cli.secret_base64 {
        use base64::Engine;
        let s = String::from_utf8(raw).map_err(|_| "secret is not base64url text".to_string())?;
        let t = s
            .trim()
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        return base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(t)
            .map(Some)
            .map_err(|_| "secret is not valid base64url".into());
    }
    Ok(Some(raw))
}

fn run(cli: Cli) -> Result<u8, String> {
    let input = match cli.token.as_deref() {
        Some("-") | None => {
            if cli.token.is_none() && std::io::stdin().is_terminal() {
                return Err("no token given; pass it as an argument or pipe it to stdin".into());
            }
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| e.to_string())?;
            s
        }
        Some(t) => t.to_owned(),
    };
    let fail_on = match cli.fail_on.as_str() {
        "info" => Some(Severity::Info),
        "warning" => Some(Severity::Warning),
        "error" => Some(Severity::Error),
        "never" => None,
        other => return Err(format!("--fail-on: unknown level {other:?}")),
    };
    let max_lifetime =
        parse_duration(&cli.max_lifetime).ok_or("--max-lifetime: invalid duration")?;
    let now = cli.now.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let token = decode(&input).map_err(|e| e.to_string())?;

    let mut keys: Vec<KeyEntry> = Vec::new();
    if let Some(p) = &cli.key {
        let data = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        keys = parse_keys(&data).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    if let Some(secret) = read_secret(&cli)? {
        keys.push(KeyEntry {
            kid: None,
            alg: None,
            key: Key::Hmac(secret),
        });
    }
    let verification = if keys.is_empty() {
        None
    } else {
        Some(verify(&token, &keys))
    };
    let findings = if cli.no_lint {
        Vec::new()
    } else {
        lint(
            &token,
            &LintOptions {
                now,
                max_lifetime,
                ..LintOptions::default()
            },
        )
    };

    let mut code = 0u8;
    if matches!(verification, Some(Err(_))) {
        code = 1;
    }
    if let Some(level) = fail_on {
        if findings.iter().any(|f| f.severity >= level) {
            code = 1;
        }
    }

    let times: Vec<(&str, i64)> = ["iat", "nbf", "exp", "auth_time"]
        .iter()
        .filter_map(|n| {
            token
                .claims()
                .and_then(|c| c.get(*n))
                .and_then(Value::as_i64)
                .map(|v| (*n, v))
        })
        .collect();

    if cli.json {
        let payload = match &token.payload {
            Payload::Claims(c) => Value::Object(c.clone()),
            Payload::Other(b) => json!({ "non_json_payload": String::from_utf8_lossy(b) }),
            Payload::Encrypted => Value::Null,
        };
        let verification = match &verification {
            None => json!({ "status": "not_verified" }),
            Some(Ok(v)) => {
                json!({ "status": "valid", "alg": v.alg, "kid": v.kid, "key": v.key, "notes": v.notes })
            }
            Some(Err(e)) => json!({ "status": "invalid", "error": e.to_string() }),
        };
        let out = json!({
            "header": Value::Object(token.header.clone()),
            "payload": payload,
            "encrypted": token.encrypted,
            "signature_bytes": token.signature.len(),
            "times": times.iter().map(|(n, v)| json!({ "claim": n, "value": v, "utc": rfc3339(*v), "relative": relative(*v, now) })).collect::<Vec<_>>(),
            "verification": verification,
            "findings": findings,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        return Ok(code);
    }

    println!("Header:");
    println!(
        "{}",
        indent(
            &serde_json::to_string_pretty(&Value::Object(token.header.clone())).unwrap_or_default()
        )
    );
    match &token.payload {
        Payload::Claims(c) => {
            println!("Claims:");
            println!(
                "{}",
                indent(
                    &serde_json::to_string_pretty(&Value::Object(c.clone())).unwrap_or_default()
                )
            );
        }
        Payload::Other(b) => {
            println!("Payload (not a JSON object, {} bytes):", b.len());
            println!(
                "  {}",
                String::from_utf8_lossy(b)
                    .chars()
                    .take(400)
                    .collect::<String>()
            );
        }
        Payload::Encrypted => println!("Payload: encrypted (JWE)"),
    }
    if !times.is_empty() {
        println!("Times:");
        for (n, v) in &times {
            println!("  {n:<9} {}  ({})", rfc3339(*v), relative(*v, now));
        }
    }
    if !token.encrypted {
        match &verification {
            None => println!(
                "Signature: {} bytes, NOT verified (use --key or --secret-file)",
                token.signature.len()
            ),
            Some(Ok(v)) => {
                let kid = v
                    .kid
                    .as_deref()
                    .map(|k| format!(", kid {k:?}"))
                    .unwrap_or_default();
                println!("Signature: valid ({}, {}{kid})", v.alg, v.key);
                for n in &v.notes {
                    println!("  note: {n}");
                }
            }
            Some(Err(e)) => println!("Signature: {e}"),
        }
    }
    if !findings.is_empty() {
        println!("Findings:");
        for f in &findings {
            println!("  {:<7} {}  {}", f.severity.to_string(), f.code, f.message);
        }
    }
    Ok(code)
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}
