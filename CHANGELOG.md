# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- Lenient decoder for compact JWS and JWE (Bearer/Authorization prefixes,
  whitespace, padded or standard base64 reported as non-canonical).
- 17 lint checks (JP001-JP017) on headers, times and claims.
- Signature verification with HMAC secrets, PEM public keys and JWK / JWK Sets:
  HS256/384/512, RS256/384/512, PS256/384/512, ES256, ES384, EdDSA; key type
  bound to algorithm family; `kid` selection.
- `jwt-peek` CLI with text and JSON output, `--now`, `--max-lifetime`, `--fail-on`.
- Release binaries for Linux (musl), macOS and Windows.

[Unreleased]: https://github.com/thanhan92f1/jwt-peek/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/jwt-peek/releases/tag/v0.1.0
