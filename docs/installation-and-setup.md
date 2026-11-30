---
title: Installation
weight: 3
---

Requires Rust 1.99 or newer. The repository pins 1.99.0 in `rust-toolchain.toml`. Install Rust using [rustup](https://rustup.rs/).

This package has `publish = false` and is distributed through GitHub, not crates.io. Use a local path dependency:

```toml
[dependencies]
spatie-laravel-honeypot = { path = "../laravel-honeypot-rust" }
```

For a Git dependency, use `https://github.com/spatie/laravel-honeypot-rust` and pin `rev` to a tested full commit ID. The repository is public; no GitHub token is needed to fetch it. Keep `Cargo.lock` committed.

The runtime dependency is the actual `laravel-rust =0.1.0` crate with MiniJinja enabled. No framework substitutes or local patches are needed.

Initialize `laravel::crypt::Encrypter` using `Encrypter::from_config(&config.app)?`. Keep the current application key and configured previous keys consistent across all application instances. The encrypter supports authenticated CBC and GCM encryption and previous-key decryption. This package neither reads environment secrets itself nor writes keys to templates or error messages.

Register protection on POST routes accepting forms or JSON. Leave the framework's session and CSRF middleware in place. Use a different `Config::scope` for each independent form purpose. Setup is per-form; there is no global provider or package-tools dependency. Native application callbacks configure typed config sections, services, and views. See [usage](usage.md).

Cargo imports remain `spatie_honeypot`. Applications updating an older revision must rename the dependency key to `spatie-laravel-honeypot` and regenerate their lockfile. Middleware now defaults to the PHP blank-page responder; add `.respond_with(spatie_honeypot::RejectSpam)` to retain a 422 response.
