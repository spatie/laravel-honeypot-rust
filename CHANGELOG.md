# Changelog

All notable changes to `spatie-laravel-honeypot` will be documented in this file.

## 0.1.7 - Unreleased

- Require Package Tools >=0.1.10, <1.0 and Laravel Rust >=0.3.0, <1.0. Laravel Rust 0.1 and 0.2 are no longer supported.
- Use `Package<Config>` internally so nested package providers have distinct identities. The public `impl ServiceProvider` return type is unchanged.
- Test Laravel Rust 0.3, 0.4 and latest without older Package Tools pins or legacy CSRF test configuration.

## Unreleased

## 0.1.6 - 2026-12-16

- Support Laravel Rust 0.4, where `InputValue` is opaque. Earlier versions keep working.

## 0.1.5 - 2026-12-09

- Fix multipart spam checks on Laravel Rust 0.3 while retaining support for 0.1.0 and custom spam policies.

## 0.1.3 - 2026-12-07

- Update html-escape to 0.3 and add MiniJinja 3 registration through `register_minijinja3`, retaining Laravel's MiniJinja 2 registration and `Fields::html` return type.

## 0.1.2 - 2026-12-03

- Fix multipart spam checks on Laravel Rust 0.1.1 and newer while retaining support for 0.1.0.
- Pass the typed `Spam` reason to custom responders. Existing implementations must add a `reason: Spam` argument after `next`.
- Add `RedirectBackResponder` for quiet Inertia rejections with a 303 redirect and no flashed input or validation errors. The default remains `BlankPageResponder`.
- Update the validation examples to use `ValidatesRequest::rules` and document Inertia and custom responder setup.
- Test the middleware against Laravel Rust 0.1.0 and 0.1.5 in CI.

## 0.1.1 - 2026-12-01

- Preserve isolated framework defaults in HTTP, registration and Inertia tests and executable guides with `for_testing` and additive environment overrides. Keep deliberate missing-key probes minimal.

## 0.1.0

- Add an optional package-tools service provider for typed config and an injectable Honeypot.
- Return the native `EncryptError` from `Honeypot::fields` and retain template error sources.
- Allow cloning middleware with non-Clone custom checkers, sharing the existing checker.
- Separate request decoding from middleware orchestration and use native 415 errors for unsupported bodies.
- Remove rendering and config-validation allocations, enable pedantic Clippy, and document public error contracts.
- Organize setup and usage guides as task lists with tested Rust examples.
- Rename the Cargo package to `spatie-laravel-honeypot`, keeping the `spatie_honeypot` import.
- Add native spam events, replaceable checkers/responders, and the default blank-page responder.
- Add JSON/Inertia and native multipart support, typed environment configuration, and optional timing checks.
- Port PHP middleware scenarios to framework tests and event fakes; split code into topic modules.
- Add required honeypot fields, encrypted form-scoped timing tokens, and configurable acceptance windows.
- Add framework middleware for URL-encoded POST forms and a reusable validation rule.
- Add MiniJinja rendering and real registration/CSRF integration tests.
- Keep crates.io publication disabled.
