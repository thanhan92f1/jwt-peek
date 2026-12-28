# Contributing

Thanks for your interest in improving jwt-peek!

* Open an issue first for larger changes.
* Every lint check has a stable `JPnnn` code, a row in the README table and a test.
* jwt-peek must stay offline: no network access, ever.
* Never commit real tokens or keys. Tests generate their keys at run time.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```
