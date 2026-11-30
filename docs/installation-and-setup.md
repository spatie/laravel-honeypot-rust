---
title: Installation
weight: 3
---

Requires Rust 1.99 or newer. The repository pins 1.99.0 in `rust-toolchain.toml`. Install Rust using [rustup](https://rustup.rs/).

This is a private package with `publish = false`. Use a local path dependency:

```toml
[dependencies]
spatie-honeypot = { path = "../laravel-honeypot-rust" }
```

For a private Git dependency, use this repository's SSH URL and pin `rev` to a tested full commit ID. Your build environment needs repository access. Keep `Cargo.lock` committed.

The runtime dependency is the actual `laravel-rust =0.1.0` crate with MiniJinja enabled. No framework substitutes or local patches are needed.

Initialize `laravel::crypt::Encrypter` using `Encrypter::from_config(&config.app)?`. Keep the current application key and configured previous keys consistent across all application instances. The encrypter supports authenticated CBC and GCM encryption and previous-key decryption. This package neither reads environment secrets itself nor writes keys to templates or error messages.

Register protection only on routes with URL-encoded POST forms. Leave the framework's session and CSRF middleware in place. Use a different `Config::scope` for each independent form purpose. See [usage](usage.md).
