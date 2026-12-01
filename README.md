# Preventing spam submitted through forms

[![Tests](https://img.shields.io/github/actions/workflow/status/spatie/laravel-honeypot-rust/ci.yml?branch=main&style=flat-square)](https://github.com/spatie/laravel-honeypot-rust/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](https://github.com/spatie/laravel-honeypot-rust/blob/main/LICENSE.md)

Add an empty honeypot field and an authenticated, encrypted timing token to a form. Middleware rejects filled, missing, modified, too-fast, and expired submissions before the handler runs.

This package uses `laravel-rust =0.1.0` and requires Rust 1.99 or newer. It is available from GitHub, not crates.io. Cargo publication is disabled.

## Support us

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Installation

1. Use a path dependency from a neighboring application, or a Git dependency pinned to a reviewed revision:

```toml
[dependencies]
spatie-laravel-honeypot = { path = "../laravel-honeypot-rust" }
```

2. Register `spatie_honeypot::service_provider()` in `Application::configure().with_providers(...)` to load environment-backed configuration and bind an injectable `Honeypot`. Per-form setup also works without the provider. See [application setup](docs/installation-and-setup.md).

## Usage

1. Configure protection for a form and register its middleware and template helper:

```rust
# use laravel::{Application, crypt::{Cipher, Encrypter}, http::Request};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let encrypter = Encrypter::new(Encrypter::generate_key(Cipher::Aes256Cbc), Cipher::Aes256Cbc)?;
# async fn register(request: Request) -> laravel::Result<String> {
#     #[derive(serde::Deserialize)] struct Form { name: String }
#     Ok(format!("Received {}", request.parse::<Form>()?.name))
# }
use spatie_honeypot::{Config, Honeypot, ProtectAgainstSpam};

let honeypot = Honeypot::new(encrypter).configure(Config {
    scope: "register".into(),
    ..Config::default()
})?;
let protection = ProtectAgainstSpam::new(honeypot.clone());

let app = Application::configure()
    .with_routing(move |routing, _| {
        routing.web(move |route| {
            route.post("/register", register).middleware(protection);
        });
    })
    .with_views(move |views, _| {
        views.minijinja(move |environment| honeypot.register(environment));
    })
    .create();
# drop(app);
# Ok(())
# }
```

Construct `encrypter` from the application's key configuration with `Encrypter::from_config(&config.app)?`. Never generate a new application key per request. Use the same key configuration and honeypot settings for rendering and checking. The generated key on hidden doctest lines is only a disposable example fixture.

2. Render the fields inside your `MiniJinja` form:

```html
<form method="post" action="/register">
    {{ honeypot_fields() }}
    {{ csrf_field() }}
    <!-- Your registration inputs and submit button -->
</form>
```

Keep CSRF enabled. Middleware accepts URL-encoded, multipart, and JSON POST bodies, including Inertia submissions. Other POST content types receive 415. Other HTTP methods pass through unchanged.

3. Submit both protection fields with the rest of the form:

- Both protection fields are required by default. The empty field gets a fresh randomized name.
- A token is accepted from exactly one second through exactly two hours after rendering.
- Spam dispatches a native `SpamDetectedEvent` and returns a blank successful page. Use `.respond_with(RejectSpam)` for a generic 422 response, or implement `SpamResponder` yourself. Neither built-in responder flashes input.

- [Configuration and environment settings](docs/usage.md#configuration-from-the-environment)
- [Custom checkers, responders, and events](docs/usage.md#custom-checkers-responders-and-events)
- [Inertia forms](docs/usage.md#inertia-forms)

The optional package-tools service provider configures a shared default instance. Applications still own encryption, form scopes, middleware placement, and template helper registration.

Tokens are stateless and reusable within their lifetime. This is spam resistance, not authentication, replay prevention, or rate limiting. Do not cache pages containing these fields beyond the acceptance window.

## Testing

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

See [all quality checks](https://github.com/spatie/laravel-honeypot-rust/blob/main/docs/testing.md). The README and Markdown guides are tested by rustdoc, including setup on hidden `# ` lines.

## Changelog

See [CHANGELOG.md](https://github.com/spatie/laravel-honeypot-rust/blob/main/CHANGELOG.md).

## Contributing

See [CONTRIBUTING.md](https://github.com/spatie/laravel-honeypot-rust/blob/main/CONTRIBUTING.md) and the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/).

Using an AI coding agent? Load Apollo's [rust-best-practices skill](https://github.com/apollographql/skills/tree/main/skills/rust-best-practices) when writing or reviewing code in this package.

## Security Vulnerabilities

Report vulnerabilities privately using the instructions in [SECURITY.md](https://github.com/spatie/laravel-honeypot-rust/blob/main/SECURITY.md).

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [All contributors](https://github.com/spatie/laravel-honeypot-rust/graphs/contributors)

The original package was inspired by [Maksim Surguy's Honeypot package](https://github.com/msurguy/Honeypot).

## License

The MIT License (MIT). See [LICENSE.md](https://github.com/spatie/laravel-honeypot-rust/blob/main/LICENSE.md).
