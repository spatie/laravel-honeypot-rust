---
title: Usage
weight: 4
---

## Configure a form

Start with the default protection, then replace the settings as needed:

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

Names must begin with an ASCII letter, contain only ASCII letters, digits, or underscores, and be at most 64 bytes long. The two names must differ and neither may start with the other's underscore prefix. Their exact names, underscore prefixes, and bracketed forms are reserved for protection. Ordinary fields such as `name`, `newsletter`, and `my_nameish` are not reserved by the defaults.

The maximum age must be positive and at least the minimum age. Both boundaries are inclusive, compared in nanoseconds without whole-second rounding. Precision is limited by the framework's platform clock; Windows `SystemTime` uses 100-nanosecond ticks. Clock rollback rejects the token until its minimum age is reached. Keep server clocks synchronized.

`enabled: false` disables generation and checking. `randomize_name: false` uses the exact configured trap name but still authenticates it in the timing token. `required: false` permits a request only when both protection fields are absent; a partially supplied pair still fails. Keep `required: true` on registration routes.

Set `check_timing: false` to check only the empty trap. The trap remains required unless `required` is also false. Missing, malformed, or future timing tokens are ignored in this mode. The rendered fields keep the same shape so the frontend does not need a second form layout.

## Configuration from the environment

Use a native typed config section. No process-global environment reads are needed:

```rust
use laravel::Application;
use spatie_honeypot::Config;

let app = Application::configure()
    .with_config(|config, env| {
        config.set(Config::from_env(env));
    })
    .create();
let settings = app.config().section::<Config>().clone();
# drop(settings);
```

Pass that section to `Honeypot::configure` when constructing each form's protection. Set a distinct scope for independent forms. The framework validates malformed environment values at startup.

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

Attach `ProtectAgainstSpam::new(honeypot.clone())` to the POST route. Register the MiniJinja helper through `views.minijinja(move |environment| honeypot.register(environment))`. The [README](../README.md) has a complete registration example.

Render `{{ honeypot_fields() }}` and `{{ csrf_field() }}` inside the form. Each render generates a fresh token and randomized name. The helper returns already-escaped, safe HTML. It needs no `|safe` filter and uses no inline styles or scripts. The inputs are inside a `hidden` container with `aria-hidden="true"` and have `tabindex="-1"`.

You can also call `honeypot.fields()?` in a request or application scope and pass the serializable `Fields` to your template. Its fields are `enabled`, `name_field`, `timing_field`, and `token`. `Fields::html()` returns a MiniJinja safe value. Escape attributes when writing your own markup; never turn arbitrary user HTML into a safe value.

Middleware reads through `Request::load_input()`, respecting the framework's body and field-count limits. URL-encoded and JSON bodies are checked before normalization can hide duplicate protection names or whitespace. Cached input and raw bytes remain readable downstream. Query parameters cannot replace body fields.

Multipart requests use native upload decoding and validation, including uploaded files. A file cannot replace a trap or timing token. Multipart values have already passed through the application's normal trimming/null conversion and duplicate handling, as in PHP. Configure input normalization separately if your application must distinguish raw whitespace in multipart fields. The package does not install an alternate upload parser.

The `hidden` attribute needs no inline style, style tag, script, or CSP nonce. There is no separate CSP switch. `honeypot_fields()` and serializable `Fields` are the native template equivalents; Blade and Livewire are not framework APIs here.

## Use the validation rule

`Honeypot` implements the real `ValidationRule` trait. Attach it to the timing field on your input type's request validation:

```rust
# use laravel::{http::Request, validation::{Rule, Validate}};
# use spatie_honeypot::Honeypot;
# #[derive(serde::Deserialize, Validate)]
# #[validate(anyone)]
# struct Registration { name: String }
async fn register(request: Request, honeypot: Honeypot) -> laravel::Result<String> {
    let form = request.validate_with::<Registration>(|rules| {
        rules.field("valid_from", [Rule::custom(honeypot)])
    }).await?;

    Ok(format!("Received {}", form.name))
}
```

The rule is implicit, so it runs when the timing field is absent or blank. It checks the complete input tree, not only that field. Arrays, objects, numbers, booleans, and uploaded files cannot stand in for a trap or token. Null and exactly empty text are accepted in the trap. Use your configured timing field name instead of `valid_from` when changing it.

A validation rule sees values after framework normalization. It cannot recover duplicate scalar fields already discarded by a parser or distinguish whitespace that earlier middleware converted to null. Use `ProtectAgainstSpam` for untrusted browser registration forms. Rule failures use the framework's normal validation response, including redirects for session forms and 422 JSON responses for API clients. Operational errors retain their own status.

## Handle rejected forms

The default `BlankPageResponder` returns an empty 200 response without running the handler. Add `.respond_with(spatie_honeypot::RejectSpam)` for 422 with `This form could not be accepted. Reload the page and try again.` Neither built-in responder flashes input or reveals the rejection reason. Body parsing failures may return 400 or 413; unsupported POST content types return 415. Other HTTP methods are not protected.

`Honeypot::check(&InputObject)` is available for integrations that already own a parsed input tree. It returns a typed `Spam` reason without changing input. Do not log raw requests, timing tokens, or encryption keys to diagnose spam.

Exclude forms containing these fields from shared response caches. Tokens are stateless and can be replayed within their lifetime, so use CSRF and throttling separately. Rotating keys invalidates existing forms unless their key remains in the framework's previous-key configuration.

## Custom checkers, responders, and events

Implement `SpamProtection` to replace the checker, and `SpamResponder` to replace the response. Pass application-owned instances to `ProtectAgainstSpam::new(checker).respond_with(responder)`. Generics select the implementation instead of class-name strings in config. Constructors can carry application-specific options or services. There are no package models or queued jobs to override.

```rust
use laravel::http::{Next, Request, Response};
use spatie_honeypot::SpamResponder;

struct CustomResponder;

impl SpamResponder for CustomResponder {
    async fn respond(&self, _request: Request, _next: Next) -> laravel::Result<Response> {
        Ok(Response::new("Please reload this form.").with_status(403))
    }
}
```

A responder receives the request and `Next`; it may deliberately continue the pipeline. Every failed middleware check first awaits native `laravel::event::dispatch(SpamDetectedEvent { ... })`. Register listeners with the application's `with_events` callback. Listener errors propagate rather than being swallowed. The event contains `method`, `path`, and typed `reason`, not the body, query string, encryption key, or token. Direct `Honeypot::check` calls and the validation rule do not dispatch middleware events.

## Inertia forms

Enable this package's `inertia` feature alongside your application's native Inertia middleware. Pass the serializable fields as a page prop:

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

In the client form, initialize the key named by `honeypot.name_field` to `""` and the key named by `honeypot.timing_field` to `honeypot.token`. Submit those values with the normal JSON form data to a POST route using the same protection settings. Use `RejectSpam` or an application responder if the frontend needs an explicit failure status. Do not regenerate the token during submission. The integration test exercises an actual Inertia page response and JSON submission, including too-fast and filled-trap rejections.
