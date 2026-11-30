---
title: Testing
weight: 5
---

Run these checks from the package directory:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
cargo doc --locked --no-deps --all-features
cargo package --locked
```

Set `RUSTDOCFLAGS` to `-D warnings` when running the documentation commands. In POSIX shells, prefix each command with `RUSTDOCFLAGS='-D warnings'`. In PowerShell, first run `$env:RUSTDOCFLAGS = '-D warnings'`.

README.md and all Markdown pages in docs/ participate in rustdoc tests. Setup lines prefixed with `# ` compile and execute but are hidden in rendered rustdoc. Assertions check the examples' results.

Check the minimum supported Rust version:

```sh
rustup toolchain install 1.99.0 --profile minimal
cargo +1.99.0 test --locked --all-targets --all-features
cargo +1.99.0 test --locked --doc --all-features
```

Check security advisories:

```sh
cargo install cargo-audit --locked
cargo audit
```

CI runs stable checks on Linux, macOS and Windows, and the MSRV and audit checks on Linux. An audit requires access to the RustSec advisory database.

`tests/registration.rs` boots the real framework with sessions, CSRF, MiniJinja, and registration routes. It extracts fields from a rendered GET form and submits actual URL-encoded POST bodies through the full middleware stack. The clock stops at a fractional timestamp so boundary checks catch truncation. Tests check each boundary and one representable clock tick beyond it: 100 nanoseconds on Windows, one nanosecond elsewhere. They assert the clock reached the requested instant before submitting. No database or network listener is needed.

Print the observed HTTP outcomes with:

```sh
cargo test --locked --test registration -- --nocapture
```

Tests check valid registration input and the preserved raw body, filled and whitespace traps, missing/extra/nested/duplicate fields, modified/expired tokens, inclusive timing boundaries, wrong keys and form scopes, previous-key decryption, real validation-rule failures, and CSRF success/failure without the same-origin shortcut. DOM assertions check hidden inputs, tab exclusion, fresh names, and attribute escaping.

`tests/framework.rs` ports PHP middleware scenarios using `#[laravel::test(app = create)]`, the native HTTP client, and `laravel::event::fake()`. It tests blank responses, required/optional fields, disabled timing checks, all non-POST methods, application-selected checkers/responders, JSON/multipart submissions, uploaded-file traps, and typed environment sections. With all features enabled, it round-trips serialized fields through native Inertia page props and a JSON POST.

Also run `cargo test --locked --all-targets --no-default-features` to check an application without Inertia. This package has no private Git dependencies, so its CI does not need `SPATIE_GITHUB_TOKEN`.
