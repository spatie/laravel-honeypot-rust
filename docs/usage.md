---
title: Usage
weight: 4
---

## Configure a form

1. Start with the default protection, then replace the settings as needed:

```rust
# use laravel::crypt::{Cipher, Encrypter};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let encrypter = Encrypter::new(Encrypter::generate_key(Cipher::Aes256Cbc), Cipher::Aes256Cbc)?;
use std::time::Duration;
use spatie_honeypot::{Config, Honeypot};

let honeypot = Honeypot::new(encrypter).configure(Config {
    name_field: "contact_name".into(),
    timing_field: "form_time".into(),
    scope: "register".into(),
    minimum_age: Duration::from_secs(2),
    maximum_age: Duration::from_secs(3600),
    ..Config::default()
})?;
# drop(honeypot);
# Ok(())
# }
```

2. Choose field names and a time window:

- Names must begin with an ASCII letter, contain only ASCII letters, digits, or underscores, and be at most 64 bytes long.
- The names must differ and neither may start with the other's underscore prefix. Their exact names, underscore prefixes, and bracketed forms are reserved for protection. Ordinary fields such as `name`, `newsletter`, and `my_nameish` are not reserved by the defaults.
- The maximum age must be positive and at least the minimum age. Both boundaries are inclusive, compared in nanoseconds without whole-second rounding.
- Precision is limited by the framework's platform clock; Windows `SystemTime` uses 100-nanosecond ticks. Clock rollback rejects the token until its minimum age is reached. Keep server clocks synchronized.

3. Change only the switches your form needs:

- `enabled: false` disables generation and checking.
- `randomize_name: false` uses the exact configured trap name but still authenticates it in the timing token.
- `required: false` permits a request only when both protection fields are absent; a partially supplied pair still fails. Keep `required: true` on registration routes.
- `check_timing: false` checks only the empty trap. The trap remains required unless `required` is also false. Missing, malformed, or future timing tokens are ignored in this mode. Rendered fields keep the same shape.

## Configuration from the environment

1. Register the service provider to load a typed config section from the framework's environment:

```rust
use laravel::Application;
use spatie_honeypot::{Config, service_provider};

let app = Application::configure()
#   .for_testing(env!("CARGO_MANIFEST_DIR"))
    .with_providers(|providers| {
        providers.add(service_provider());
    })
    .create();
let settings = app.config().section::<Config>().clone();
# assert_eq!(settings.scope, "honeypot");
```

2. Override defaults in `with_config` and pass the section to `Honeypot::configure` for each independent form. The provider also binds a shared injectable `Honeypot`. Without the provider, call `config.set(Config::from_env(env))` yourself. The framework validates malformed environment values at startup.

3. Set any of these environment options:

- `HONEYPOT_ENABLED` sets `enabled`, default `true`.
- `HONEYPOT_FIELDS_REQUIRED` sets `required`, default `true`. Set `false` for middleware covering forms without honeypot fields.
- `HONEYPOT_NAME` sets `name_field`, default `my_name`.
- `HONEYPOT_RANDOMIZE` sets `randomize_name`, default `true`.
- `HONEYPOT_VALID_FROM_TIMESTAMP` sets `check_timing`, default `true`.
- `HONEYPOT_VALID_FROM` sets `timing_field`, default `valid_from`.
- `HONEYPOT_SECONDS` sets `minimum_age` in seconds, default `1`.
- `HONEYPOT_MAX_SECONDS` sets `maximum_age` in seconds, default `7200`.
- `HONEYPOT_SCOPE` sets `scope`, default `honeypot`.

## Register middleware and templates

1. Attach `ProtectAgainstSpam::new(honeypot.clone())` to the POST route. Register the MiniJinja helper through `views.minijinja(move |environment| honeypot.register(environment))`. The [README](../README.md) has a complete registration example.

2. Render `{{ honeypot_fields() }}` and `{{ csrf_field() }}` inside the form. Each render generates a fresh token and randomized name. The helper returns already-escaped, safe HTML. It needs no `|safe` filter and uses no inline styles or scripts. Inputs are inside a `hidden` container with `aria-hidden="true"` and have `tabindex="-1"`.

3. For a custom template, call `honeypot.fields()?` in a request or application scope. Pass the serializable `Fields` to your template. Its fields are `enabled`, `name_field`, `timing_field`, and `token`. `Fields::html()` returns a MiniJinja safe value. Escape attributes when writing your own markup; never turn arbitrary user HTML into a safe value.

- `Honeypot::fields()` returns `Result<Fields, laravel::crypt::EncryptError>`. Use `?` in framework handlers to convert it into a native application error. Template errors retain the encryption error as their source.
- Middleware reads through `Request::load_input()`, respecting the framework's body and field-count limits. URL-encoded and JSON bodies are checked before normalization can hide duplicate protection names or whitespace. Cached input and raw bytes remain readable downstream. Query parameters cannot replace body fields.

- Multipart requests use native upload decoding and validation, including uploaded files. A file cannot replace a trap or timing token. Multipart values have already passed through the application's normal trimming/null conversion and duplicate handling. Configure input normalization separately if your application must distinguish raw whitespace in multipart fields.

## Use the validation rule

1. On Laravel Rust 0.1.1 and newer, attach `Honeypot` as an implicit `ValidationRule` in `ValidatesRequest::rules`. Register the [service provider](installation-and-setup.md) so the rule can resolve your configured protection:

```rust
use laravel::{http::Request, validation::{Rule, Rules, Validate, ValidatesRequest}};
use spatie_honeypot::Honeypot;

#[derive(serde::Deserialize, Validate)]
struct Registration {
    #[validate(required)]
    name: String,
}

impl ValidatesRequest for Registration {
    async fn authorize(_request: &Request) -> laravel::Result<bool> {
        Ok(true)
    }

    async fn rules(&self, _request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let honeypot = laravel::resolve::<Honeypot>().await?;
        Ok(rules.field("valid_from", [Rule::custom((*honeypot).clone())]))
    }
}

async fn register(request: Request) -> laravel::Result<String> {
    let form = request.validate::<Registration>().await?;

    Ok(format!("Received {}", form.name))
}
```

2. Use middleware for untrusted browser forms:

- The rule runs when the timing field is absent or blank and checks the complete input tree. Arrays, objects, numbers, booleans, and uploaded files cannot stand in for a trap or token. Null and exactly empty text are accepted in the trap.
- A rule sees values after framework normalization. It cannot recover duplicate scalar fields already discarded by a parser or distinguish whitespace that earlier middleware converted to null. Use `ProtectAgainstSpam` when those distinctions matter.
- Rule failures use the framework's normal validation response, including redirects for session forms and 422 JSON responses for API clients. Operational errors retain their own status.

## Handle rejected forms

- The default `BlankPageResponder` returns an empty 200 response without running the handler.
- Add `.respond_with(spatie_honeypot::RedirectBackResponder)` to redirect back with 303 without running the handler. Laravel chooses the previous URL using its normal redirect-back behavior, falling back to `/`. The browser follows with GET, even when spam protection runs before the Inertia middleware.
- Add `.respond_with(spatie_honeypot::RejectSpam)` for 422 with `This form could not be accepted. Reload the page and try again.` Built-in responders do not flash input or reveal the rejection reason.
- Body parsing failures may return 400 or 413; unsupported POST content types return 415 through the framework's error handler. Other HTTP methods are not protected.

- `Honeypot::check(&InputObject)` returns a typed `Spam` reason without changing input. Do not log raw requests, timing tokens, or encryption keys to diagnose spam.

- Exclude forms containing these fields from shared response caches. Tokens are stateless and can be replayed within their lifetime, so use CSRF and throttling separately. Rotating keys invalidates existing forms unless their key remains in the framework's previous-key configuration.

## Custom checkers, responders, and events

1. Implement `SpamProtection` to replace the checker and `SpamResponder` to replace the response. Pass application-owned instances to `ProtectAgainstSpam::new(checker).respond_with(responder)`. Constructors can carry application-specific options or services. Cloning middleware shares the checker; it does not require the checker to implement `Clone`.

```rust
use laravel::http::{Next, Request, Response};
use spatie_honeypot::{RedirectBackResponder, RejectSpam, Spam, SpamResponder};

struct CustomResponder;

impl SpamResponder for CustomResponder {
    async fn respond(&self, request: Request, next: Next, reason: Spam) -> laravel::Result<Response> {
        if reason == Spam::Expired {
            return RedirectBackResponder.respond(request, next, reason).await;
        }

        RejectSpam.respond(request, next, reason).await
    }
}
```

2. Register listeners with the application's `with_events` callback:

- A responder receives the request, `Next`, and the exact `Spam` reason: `Fields`, `Filled`, `Token`, `TooFast`, or `Expired`. It may return any response, delegate to a built-in responder, or deliberately continue the pipeline with `next.run(request).await`.
- When upgrading from 0.1.1, add `reason: Spam` (or `_reason: Spam` if unused) after `next` in existing `SpamResponder::respond` implementations.
- Every failed middleware check first awaits `laravel::event::dispatch(SpamDetectedEvent { ... })`. Listener errors propagate.
- The event contains `method`, `path`, and typed `reason`, not the body, query string, encryption key, or token.
- Direct `Honeypot::check` calls and the validation rule do not dispatch middleware events.

## Inertia forms

1. Enable this package's `inertia` feature alongside your application's native Inertia middleware. Pass the serializable fields as a page prop:

```rust
# #[cfg(feature = "inertia")]
# fn example(honeypot: &spatie_honeypot::Honeypot) -> laravel::Result<laravel::inertia::Page> {
use laravel::inertia::{self, props};

let page = inertia::render("Contact", props! {
    honeypot => honeypot.fields()?,
});
# Ok(page)
# }
```

2. Initialize the client form key named by `honeypot.name_field` to `""` and the key named by `honeypot.timing_field` to `honeypot.token`.
3. Submit those values with the normal JSON form data to a POST route using the same protection settings. Do not regenerate the token during submission.
4. Select `RedirectBackResponder` on the POST route:

```rust
# fn protect(honeypot: spatie_honeypot::Honeypot) {
use spatie_honeypot::{ProtectAgainstSpam, RedirectBackResponder};

let protection = ProtectAgainstSpam::new(honeypot)
    .respond_with(RedirectBackResponder);
# drop(protection);
# }
```

The redirect returns the client to an Inertia page without validation errors, so Inertia treats the submission as successful while the POST handler never runs. Render fresh honeypot fields on that page. The responder also works for multipart forms with uploads and does not need the `inertia` feature itself.

Do not use the default empty 200 or `RejectSpam`'s plain 422 for quiet Inertia success. Inertia expects a page response or redirect and otherwise shows an invalid-response dialog. Keep `BlankPageResponder` for forms that should receive an empty page, or implement `SpamResponder` to choose a different response for each reason. See Laravel's [Inertia redirects](https://laravel.com/rust/docs/0.x/inertia.md#redirects) and [validation](https://laravel.com/rust/docs/0.x/validation.md#adding-rules-from-the-request) guides.
