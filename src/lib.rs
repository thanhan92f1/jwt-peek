//! Decode and inspect JWT/JWS tokens offline, without trusting them.
//!
//! ```
//! // {"alg":"none"} . {"sub":"alice"} . (no signature)
//! let input = ["eyJhbGciOiJub25lIn0", "eyJzdWIiOiJhbGljZSJ9", ""].join(".");
//! let t = jwt_peek::decode(&input).unwrap();
//! assert_eq!(t.alg(), Some("none"));
//! let findings = jwt_peek::lint(&t, &jwt_peek::LintOptions::default());
//! assert_eq!(findings[0].code, "JP001");
//! ```

pub mod lint;
pub mod time;
pub mod token;
pub mod verify;

pub use lint::{lint, Finding, LintOptions, Severity};
pub use token::{decode, DecodeError, Payload, Token};
pub use verify::{parse_jwk, parse_keys, verify, Key, KeyEntry, Verified, VerifyError};
