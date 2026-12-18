---
title: Installation
weight: 3
---

## Install the package

1. Install Rust 1.99 or newer using [rustup](https://rustup.rs/). The repository pins 1.99.0 in `rust-toolchain.toml`.

2. Install version 0.1.7 from crates.io:

```toml
[dependencies]
spatie-laravel-honeypot = "0.1.7"
```

Keep `Cargo.lock` committed. For local development, use `path = "../laravel-honeypot-rust"` instead of the registry version.

The runtime dependencies are `laravel-rust >=0.3.0, <1.0` with MiniJinja enabled and `spatie-laravel-package-tools >=0.1.10, <1.0` from crates.io. Laravel Rust 0.1 and 0.2 are no longer supported. No framework substitutes or local patches are needed.

## Configure the application

1. Register the package-tools provider to load environment settings and bind a shared `Honeypot`:

```rust
# use laravel::crypt::{Cipher, Encrypter};
use laravel::{Application, container::Inject, http::Json};
use spatie_honeypot::{Honeypot, service_provider};

let app = Application::configure()
    .with_providers(|providers| {
        providers.add(service_provider());
    })
    .with_config(|config, _| {
#       config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Cbc));
        config.section_mut::<spatie_honeypot::Config>().scope = "contact".into();
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/contact/fields", async |honeypot: Inject<Honeypot>| {
                Ok::<_, laravel::Error>(Json(honeypot.fields()?))
            });
        });
    })
    .create();
# assert_eq!(app.config().section::<spatie_honeypot::Config>().scope, "contact");
```

2. Keep the application key and previous keys consistent across instances. The provider uses `Encrypter::from_config(&config.app)` when the singleton is first resolved. Invalid keys or honeypot settings return native resolution errors with their typed causes. To construct a separate per-form instance, use `Honeypot::new(encrypter).configure(settings)?`.

3. Attach middleware to POST routes accepting forms or JSON and register the template helper as shown in [usage](usage.md). Leave session and CSRF middleware in place. Use a different scope for each independent form purpose.

- Application config callbacks run after package defaults, so they can override any option. Application service bindings can replace the singleton.
- Registering the provider alone does not read an encryption key, render fields, or protect routes. The service is lazy; `Application::resolve` panics on resolution errors, while `laravel::resolve` returns a `Result` inside an application scope.
- The provider does not register a global template helper. Explicit `honeypot.register(environment)` keeps the helper's scope and middleware settings in sync.
- Existing per-form setup remains supported without the provider. Imports remain `spatie_honeypot`.
