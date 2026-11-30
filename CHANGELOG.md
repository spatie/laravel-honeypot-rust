# Changelog

All notable changes to `spatie-laravel-honeypot` will be documented in this file.

## Unreleased

- Rename the Cargo package to `spatie-laravel-honeypot`, keeping the `spatie_honeypot` import.
- Add native spam events, replaceable checkers/responders, and the default blank-page responder.
- Add JSON/Inertia and native multipart support, typed environment configuration, and optional timing checks.
- Port PHP middleware scenarios to framework tests and event fakes; split code into topic modules.
- Add required honeypot fields, encrypted form-scoped timing tokens, and configurable acceptance windows.
- Add framework middleware for URL-encoded POST forms and a reusable validation rule.
- Add MiniJinja rendering and real registration/CSRF integration tests.
- Keep crates.io publication disabled.
