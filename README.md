# jwt-peek

Decode and inspect JWT/JWS tokens **offline, without trusting them**.

* pretty-prints the header and claims, with `iat`/`nbf`/`exp` as UTC dates and
  relative times ("expired 3h 10m ago");
* lints the token: `alg: none`, missing or non-numeric `exp`, expired or
  not-yet-valid tokens, very long lifetimes, `kid` values that look like paths,
  URLs or injection attempts, `jku`/`x5u`/`jwk`/`x5c` headers, sensitive-looking
  claims, non-canonical base64url, JWE tokens;
* optionally verifies the signature with a key **you** supply: an HMAC secret
  (from a file or environment variable), a PEM public key or a JWK / JWK Set
  file. Supported: HS256/384/512, RS256/384/512, PS256/384/512, ES256, ES384,
  EdDSA (Ed25519). The key type decides which algorithms are accepted, so an
  RSA public key can never be used as an HMAC secret (algorithm confusion).

jwt-peek never makes network requests: it does not fetch `jku` URLs or JWKS
endpoints, and secrets are never printed.

## Install

Download a binary for Linux (static musl), macOS or Windows from the
[releases page](https://github.com/thanhan92f1/jwt-peek/releases) and check it
against `SHA256SUMS`, or build with Rust 1.82+:

```sh
cargo install --git https://github.com/thanhan92f1/jwt-peek --tag v0.1.0
```

## Usage

Prefer stdin so tokens do not end up in your shell history:

```sh
pbpaste | jwt-peek                       # or: xclip -o | jwt-peek -
jwt-peek < token.txt
echo "Authorization: Bearer $TOKEN" | jwt-peek -
jwt-peek --key jwks.json < token.txt      # verify with a JWK Set (selected by kid)
jwt-peek --key public.pem < token.txt     # verify with an SPKI or PKCS#1 PEM key
jwt-peek --secret-file hs.key < token.txt # verify HS256/384/512
JWT_SECRET=... jwt-peek --secret-env JWT_SECRET < token.txt
jwt-peek --json --fail-on warning < token.txt
```

Example (HS256 token, verified with the right secret, evaluated at a fixed time):

```text
$ jwt-peek --now 1800000000 --secret-file hs.key < token.txt
Header:
  {
    "alg": "HS256",
    "typ": "JWT",
    "kid": "../../keys/hs"
  }
Claims:
  {
    "sub": "alice",
    "iss": "https://id.example.com",
    "iat": 1799996400,
    "exp": 1800090000
  }
Times:
  iat       2027-01-15T07:00:00Z  (1h 0m ago)
  exp       2027-01-16T09:00:00Z  (in 1d 1h)
Signature: valid (HS256, shared secret (32 bytes))
Findings:
  info    JP002  HS256 uses a shared secret; its strength cannot be judged from the token. Use at least 32 random bytes
  warning JP007  kid "../../keys/hs" looks like a file path; a verifier must only use it to look up keys it already trusts, never to build paths, URLs or queries
  warning JP006  lifetime is 1d 2h (more than 1d 0h)
  info    JP013  no "aud" claim; verifiers cannot check who it is meant for
```

| Option | Meaning |
| --- | --- |
| `--key FILE` | PEM public key (SPKI or PKCS#1) or JWK / JWK Set |
| `--secret-file FILE`, `--secret-env VAR` | HMAC secret (`--secret-base64` to decode it first) |
| `--json` | JSON output |
| `--now UNIX` | evaluate times at this timestamp |
| `--max-lifetime DUR` | lifetime warning threshold (default `24h`) |
| `--fail-on LEVEL` | exit 1 on lint findings at `info`, `warning` or `error` (default `never`) |
| `--no-lint` | decode only |

Exit status: `0` ok, `1` signature invalid or findings at `--fail-on`, `2` usage, decode or key error.

## Findings

| Code | Severity | Meaning |
| --- | --- | --- |
| JP001 | error | `alg` missing, not a string, or `none` |
| JP002 | info | HMAC algorithm: secret strength cannot be judged |
| JP003 | warning | no `exp` |
| JP004 | warning | expired |
| JP005 | warning | `nbf` or `iat` in the future |
| JP006 | warning/error | lifetime above `--max-lifetime`, or `exp` before `iat` |
| JP007 | warning | suspicious `kid` (path, URL, metacharacters, control characters) |
| JP008 | warning | `jku` / `x5u` key URL in the header |
| JP009 | warning | embedded `jwk` / `x5c` key |
| JP010 | info | `crit` header |
| JP011 | warning | unregistered `alg` |
| JP012 | error/warning | non-numeric dates, millisecond timestamps, non-JSON payload |
| JP013 | info | no `iss` / `aud` |
| JP014 | warning | sensitive-looking claim names (password, secret, ...) |
| JP015 | warning | padded or standard-alphabet base64 |
| JP016 | error | signed `alg` but empty signature |
| JP017 | info | JWE: payload encrypted |

## Library

```rust
let token = jwt_peek::decode(&input)?;
let keys = jwt_peek::parse_keys(&std::fs::read("jwks.json")?)?;
let verified = jwt_peek::verify(&token, &keys)?;
for f in jwt_peek::lint(&token, &jwt_peek::LintOptions { now, ..Default::default() }) {
    println!("{} {} {}", f.severity, f.code, f.message);
}
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
