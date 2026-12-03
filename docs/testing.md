---
title: Testing
weight: 5
---

Create integration applications with `Application::configure().for_testing(env!("CARGO_MANIFEST_DIR"))`. It supplies isolated test defaults, including an application key and in-memory sessions and cache. Add scenario settings with `with_env` or `with_envs`, not `replace_env`, which discards those defaults. Only deliberate missing-key or environment-validation probes should replace the full environment.

1. Run these checks from the package directory:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
cargo doc --locked --no-deps --all-features
cargo package --locked --list
```

- Set both `RUSTFLAGS` and `RUSTDOCFLAGS` to `-D warnings`. In POSIX shells, use `export RUSTFLAGS='-D warnings' RUSTDOCFLAGS='-D warnings'`. In PowerShell, set `$env:RUSTFLAGS = '-D warnings'` and `$env:RUSTDOCFLAGS = '-D warnings'`.
- Clippy enables pedantic lints. Independent config switches keep booleans, and trait implementations retain the framework's async syntax.
- `cargo package --list` checks the distribution file list. `cargo package --locked` verifies a registry archive without publishing it.
- README.md and all Markdown pages in docs/ participate in rustdoc tests. Setup lines prefixed with `# ` compile and execute but are hidden in rendered rustdoc.

2. Check the minimum supported Rust version:

```sh
rustup toolchain install 1.99.0 --profile minimal
cargo +1.99.0 test --locked --all-targets --all-features
cargo +1.99.0 test --locked --doc --all-features
```

3. Check security advisories:

```sh
cargo install cargo-audit --locked
cargo audit
```

- CI runs stable checks on Linux, macOS and Windows, and the MSRV and audit checks on Linux. An audit requires access to the RustSec advisory database.

## Test coverage

- `tests/registration.rs` boots sessions, CSRF, MiniJinja, and registration routes. It extracts fields from a rendered GET form and submits URL-encoded POST bodies through the full middleware stack. No database or network listener is needed.
- The clock stops at a fractional timestamp. Boundary checks cover exactly the minimum and maximum ages and one representable tick beyond each: 100 nanoseconds on Windows, one nanosecond elsewhere.
- Registration tests cover raw-body preservation, whitespace traps, missing/extra/nested/duplicate fields, modified/expired tokens, wrong keys and scopes, previous-key decryption, validation rules, and CSRF. DOM assertions check hidden inputs, tab exclusion, fresh names, and escaping.
- `tests/framework.rs` uses the native HTTP client and event fakes. It covers blank responses, optional fields, disabled timing, non-POST methods, custom checkers/responders, JSON/multipart bodies, uploaded-file traps, and typed environment settings.
- Provider tests check injectable fields against route middleware, final application overrides, typed configuration errors, and replacement services. Middleware can be cloned without cloning the checker.
- Responder tests check all five rejection reasons for JSON and multipart bodies, custom responders continuing the pipeline, and 303 redirects without flashed spam input or errors.
- With all features enabled, tests round-trip serialized fields through an Inertia page and JSON POST, then follow rejected forms back to a fresh Inertia page without validation errors. Also run `cargo test --locked --all-targets --no-default-features` to check an application without Inertia.

Print the registration HTTP outcomes with:

```sh
cargo test --locked --test registration -- --nocapture
```

All dependencies are public. CI needs no GitHub token to fetch them.
