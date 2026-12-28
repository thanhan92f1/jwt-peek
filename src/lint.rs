//! Security and hygiene checks on a decoded (unverified) token.

use crate::time::human_duration;
use crate::token::{Payload, Token};
use serde::Serialize;
use serde_json::Value;

/// Finding severity, ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

/// One lint result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
}

/// Lint options.
#[derive(Debug, Clone)]
pub struct LintOptions {
    /// Current time, seconds since the epoch.
    pub now: i64,
    /// Longest acceptable `exp - iat` (or `exp - nbf`), in seconds.
    pub max_lifetime: i64,
    /// Tolerated clock skew for `nbf` / `iat` in the future, in seconds.
    pub leeway: i64,
}

impl Default for LintOptions {
    fn default() -> Self {
        LintOptions {
            now: 0,
            max_lifetime: 24 * 3600,
            leeway: 60,
        }
    }
}

/// Algorithms registered for JWS in RFC 7518 and RFC 8037.
pub const KNOWN_ALGS: &[&str] = &[
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256",
    "PS384", "PS512", "EdDSA", "Ed25519", "Ed448", "ES256K", "none",
];

const SENSITIVE: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "ssn",
    "credit_card",
    "card_number",
    "cvv",
    "pin",
    "private_key",
    "api_key",
    "apikey",
];

fn numeric_date(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        _ => None,
    }
}

/// Run every check.
pub fn lint(t: &Token, opts: &LintOptions) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |code, severity, message: String| {
        out.push(Finding {
            code,
            severity,
            message,
        })
    };

    for part in &t.non_canonical {
        add(
            "JP015",
            Severity::Warning,
            format!("the {part} is not unpadded base64url as RFC 7515 requires; strict libraries reject it"),
        );
    }

    match t.header.get("alg") {
        None => add("JP001", Severity::Error, "header has no \"alg\"".into()),
        Some(Value::String(a)) if a.eq_ignore_ascii_case("none") => {
            let extra = if t.signature.is_empty() { "" } else { " but carries a signature" };
            add(
                "JP001",
                Severity::Error,
                format!("alg is \"{a}\": the token is unsigned{extra}; never accept it"),
            );
        }
        Some(Value::String(a)) if a.starts_with("HS") && !t.encrypted => add(
            "JP002",
            Severity::Info,
            format!("{a} uses a shared secret; its strength cannot be judged from the token. Use at least {} random bytes", hs_min(a)),
        ),
        Some(Value::String(a)) if !t.encrypted && !KNOWN_ALGS.contains(&a.as_str()) => add(
            "JP011",
            Severity::Warning,
            format!("alg \"{a}\" is not a registered JWS algorithm"),
        ),
        Some(Value::String(_)) => {}
        Some(_) => add("JP001", Severity::Error, "\"alg\" is not a string".into()),
    }
    if !t.encrypted
        && t.signature.is_empty()
        && t.alg().is_some_and(|a| !a.eq_ignore_ascii_case("none"))
    {
        add(
            "JP016",
            Severity::Error,
            "the signature part is empty".into(),
        );
    }

    if let Some(kid) = t.header.get("kid") {
        match kid.as_str() {
            None => add("JP007", Severity::Warning, "\"kid\" is not a string".into()),
            Some(k) => {
                let reasons = kid_oddities(k);
                if !reasons.is_empty() {
                    add(
                        "JP007",
                        Severity::Warning,
                        format!(
                            "kid {} {}; a verifier must only use it to look up keys it already trusts, never to build paths, URLs or queries",
                            shorten(k),
                            reasons.join(", ")
                        ),
                    );
                }
            }
        }
    }
    for h in ["jku", "x5u"] {
        if let Some(v) = t.header.get(h) {
            add(
                "JP008",
                Severity::Warning,
                format!("header \"{h}\" points to a key location ({}); verifiers must ignore it unless it is on an allow-list", shorten(v.as_str().unwrap_or("?"))),
            );
        }
    }
    for h in ["jwk", "x5c"] {
        if t.header.contains_key(h) {
            add(
                "JP009",
                Severity::Warning,
                format!("header \"{h}\" embeds a key; a signature made with it proves nothing unless the key is trusted out of band"),
            );
        }
    }
    if let Some(crit) = t.header.get("crit") {
        add(
            "JP010",
            Severity::Info,
            format!("\"crit\" lists extensions a verifier must understand: {crit}"),
        );
    }

    let claims = match &t.payload {
        Payload::Claims(c) => c,
        Payload::Encrypted => {
            add(
                "JP017",
                Severity::Info,
                "JWE: the payload is encrypted and cannot be inspected without the key".into(),
            );
            return out;
        }
        Payload::Other(_) => {
            add(
                "JP012",
                Severity::Warning,
                "payload is not a JSON object (not a JWT claims set)".into(),
            );
            return out;
        }
    };

    let mut times = [None, None, None];
    for (i, name) in ["exp", "nbf", "iat"].iter().enumerate() {
        if let Some(v) = claims.get(*name) {
            match numeric_date(v) {
                Some(ts) => times[i] = Some(ts),
                None => add(
                    "JP012",
                    Severity::Error,
                    format!("\"{name}\" must be a NumericDate (seconds since 1970), found {v}"),
                ),
            }
        }
    }
    let [exp, nbf, iat] = times;
    if let Some(e) = exp {
        if e > 100_000_000_000 {
            add(
                "JP012",
                Severity::Warning,
                "\"exp\" looks like milliseconds, not seconds".into(),
            );
        }
    }
    match exp {
        None if !claims.contains_key("exp") => add(
            "JP003",
            Severity::Warning,
            "no \"exp\" claim: the token never expires".into(),
        ),
        Some(e) if e <= opts.now => add(
            "JP004",
            Severity::Warning,
            format!("expired {} ago", human_duration(opts.now - e)),
        ),
        _ => {}
    }
    if let Some(n) = nbf {
        if n > opts.now + opts.leeway {
            add(
                "JP005",
                Severity::Warning,
                format!("not valid yet (nbf in {})", human_duration(n - opts.now)),
            );
        }
    }
    if let Some(i) = iat {
        if i > opts.now + opts.leeway {
            add(
                "JP005",
                Severity::Warning,
                format!(
                    "issued in the future (iat in {}); clock skew?",
                    human_duration(i - opts.now)
                ),
            );
        }
    }
    if let (Some(e), Some(start)) = (exp, iat.or(nbf)) {
        let life = e - start;
        if life < 0 {
            add(
                "JP006",
                Severity::Error,
                "\"exp\" is before \"iat\"/\"nbf\"".into(),
            );
        } else if life > opts.max_lifetime {
            add(
                "JP006",
                Severity::Warning,
                format!(
                    "lifetime is {} (more than {})",
                    human_duration(life),
                    human_duration(opts.max_lifetime)
                ),
            );
        }
    }
    for (c, what) in [("iss", "who issued it"), ("aud", "who it is meant for")] {
        if !claims.contains_key(c) {
            add(
                "JP013",
                Severity::Info,
                format!("no \"{c}\" claim; verifiers cannot check {what}"),
            );
        }
    }
    let mut sensitive: Vec<&str> = claims
        .keys()
        .filter(|k| SENSITIVE.contains(&k.to_ascii_lowercase().as_str()))
        .map(String::as_str)
        .collect();
    sensitive.sort_unstable();
    if !sensitive.is_empty() {
        add(
            "JP014",
            Severity::Warning,
            format!("claims {} look sensitive; a JWS payload is only encoded, anyone holding the token can read it", sensitive.join(", ")),
        );
    }
    out
}

fn hs_min(alg: &str) -> u32 {
    match alg {
        "HS384" => 48,
        "HS512" => 64,
        _ => 32,
    }
}

fn shorten(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if clean.chars().count() > 40 {
        format!("{:?}", clean.chars().take(40).collect::<String>() + "…")
    } else {
        format!("{clean:?}")
    }
}

fn kid_oddities(k: &str) -> Vec<&'static str> {
    let mut r = Vec::new();
    if k.contains("..") || k.starts_with('/') || k.contains('\\') || k.contains("/etc/") {
        r.push("looks like a file path");
    }
    if k.contains("://") {
        r.push("looks like a URL");
    }
    if k.contains('\'')
        || k.contains('"')
        || k.contains(';')
        || k.contains("--")
        || k.contains('|')
        || k.contains('`')
        || k.contains("$(")
    {
        r.push("contains quote, shell or SQL metacharacters");
    }
    if k.chars().any(char::is_control) {
        r.push("contains control characters");
    }
    if k.len() > 256 {
        r.push("is unusually long");
    }
    if k.is_empty() {
        r.push("is empty");
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{b64url, decode};
    use serde_json::json;

    fn tok(header: Value, claims: Value, sig: &[u8]) -> Token {
        decode(&format!(
            "{}.{}.{}",
            b64url(header.to_string().as_bytes()),
            b64url(claims.to_string().as_bytes()),
            b64url(sig)
        ))
        .unwrap()
    }

    fn codes(t: &Token, now: i64) -> Vec<(&'static str, Severity)> {
        lint(
            t,
            &LintOptions {
                now,
                ..LintOptions::default()
            },
        )
        .into_iter()
        .map(|f| (f.code, f.severity))
        .collect()
    }

    #[test]
    fn clean_token() {
        let t = tok(
            json!({"alg": "ES256", "kid": "2026-key-1"}),
            json!({"iss": "https://id.example.com", "aud": "api", "iat": 1000, "exp": 4600}),
            b"s",
        );
        assert!(codes(&t, 2000).is_empty());
    }

    #[test]
    fn none_and_missing() {
        let t = tok(json!({"alg": "none"}), json!({"sub": "x"}), b"");
        let c = codes(&t, 0);
        assert!(c.contains(&("JP001", Severity::Error)));
        assert!(c.contains(&("JP003", Severity::Warning)));
        assert!(c.contains(&("JP013", Severity::Info)));
        let t = tok(json!({"typ": "JWT"}), json!({}), b"s");
        assert!(codes(&t, 0).contains(&("JP001", Severity::Error)));
        let t = tok(json!({"alg": 5}), json!({}), b"s");
        assert!(codes(&t, 0).contains(&("JP001", Severity::Error)));
    }

    #[test]
    fn times() {
        let t = tok(
            json!({"alg": "RS256"}),
            json!({"iss": "a", "aud": "b", "iat": 0, "nbf": 5000, "exp": 1_000_000}),
            b"s",
        );
        let c = codes(&t, 100);
        assert!(c.contains(&("JP005", Severity::Warning)));
        assert!(c.contains(&("JP006", Severity::Warning)));
        let c = codes(&t, 2_000_000);
        assert!(c.contains(&("JP004", Severity::Warning)));
        let t = tok(
            json!({"alg": "RS256"}),
            json!({"iss": "a", "aud": "b", "iat": 500, "exp": "soon"}),
            b"s",
        );
        assert!(codes(&t, 100).contains(&("JP012", Severity::Error)));
        assert!(codes(&t, 100).contains(&("JP005", Severity::Warning)));
        let t = tok(
            json!({"alg": "RS256"}),
            json!({"iss": "a", "aud": "b", "iat": 500, "exp": 400}),
            b"s",
        );
        assert!(codes(&t, 450).contains(&("JP006", Severity::Error)));
        let t = tok(
            json!({"alg": "RS256"}),
            json!({"iss": "a", "aud": "b", "exp": 1_800_000_000_000_i64}),
            b"s",
        );
        assert!(codes(&t, 0).contains(&("JP012", Severity::Warning)));
    }

    #[test]
    fn header_oddities() {
        let t = tok(
            json!({"alg": "HS256", "kid": "../../dev/null", "jku": "https://attacker.example/jwks", "jwk": {}, "crit": ["b64"]}),
            json!({"iss": "a", "aud": "b", "exp": 10, "password": "x"}),
            b"s",
        );
        let c: Vec<_> = codes(&t, 0).into_iter().map(|x| x.0).collect();
        for code in ["JP002", "JP007", "JP008", "JP009", "JP010", "JP014"] {
            assert!(c.contains(&code), "{code} missing in {c:?}");
        }
        let t = tok(
            json!({"alg": "XS999", "kid": 7}),
            json!({"iss": "a", "aud": "b", "exp": 10}),
            b"s",
        );
        let c: Vec<_> = codes(&t, 0).into_iter().map(|x| x.0).collect();
        assert!(c.contains(&"JP011") && c.contains(&"JP007"));
        assert_eq!(kid_oddities("x' OR 1=1 --").len(), 1);
        assert_eq!(kid_oddities("").len(), 1);
        assert!(kid_oddities(&"a".repeat(300)).contains(&"is unusually long"));
        assert!(kid_oddities("a\u{0}").contains(&"contains control characters"));
        assert!(kid_oddities("https://x.example/k").contains(&"looks like a URL"));
    }

    #[test]
    fn empty_signature_and_payload_kinds() {
        let t = tok(
            json!({"alg": "RS256"}),
            json!({"iss": "a", "aud": "b", "exp": 10}),
            b"",
        );
        assert!(codes(&t, 0).contains(&("JP016", Severity::Error)));
        let t = decode("eyJhbGciOiJSUzI1NiJ9.aGVsbG8.c2ln").unwrap();
        assert!(codes(&t, 0).contains(&("JP012", Severity::Warning)));
        let t = decode("eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d").unwrap();
        assert_eq!(codes(&t, 0), vec![("JP017", Severity::Info)]);
        let t = decode("eyJhbGciOiJub25lIn0=.e30.").unwrap();
        assert!(codes(&t, 0).contains(&("JP015", Severity::Warning)));
    }
}
