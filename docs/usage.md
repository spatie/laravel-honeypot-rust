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

## Register middleware and templates

Attach `ProtectAgainstSpam::new(honeypot.clone())` to the POST route. Register the MiniJinja helper through `views.minijinja(move |environment| honeypot.register(environment))`. The [README](../README.md) has a complete registration example.

Render `{{ honeypot_fields() }}` and `{{ csrf_field() }}` inside the form. Each render generates a fresh token and randomized name. The helper returns already-escaped, safe HTML. It needs no `|safe` filter and uses no inline styles or scripts. The inputs are inside a `hidden` container with `aria-hidden="true"` and have `tabindex="-1"`.

You can also call `honeypot.fields()?` in a request or application scope and pass the serializable `Fields` to your template. Its fields are `enabled`, `name_field`, `timing_field`, and `token`. `Fields::html()` returns a MiniJinja safe value. Escape attributes when writing your own markup; never turn arbitrary user HTML into a safe value.

Middleware reads through `Request::load_input()`, respecting the framework's body and field-count limits. It then checks original field pairs so duplicate names and whitespace cannot disappear during normalization. The cached input and raw URL-encoded body remain readable by later middleware and the handler. Query parameters cannot replace body fields. Multipart and JSON POSTs receive 415 rather than reduced protection.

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

Middleware returns 422 with `This form could not be accepted. Reload the page and try again.` The handler does not run, and the middleware does not flash submitted values to the session. Reload to get a new token. Body parsing failures may return 400 or 413; unsupported POST content types return 415. Other HTTP methods are not protected.

`Honeypot::check(&InputObject)` is available for integrations that already own a parsed input tree. It returns a typed `Spam` reason without changing input. Do not log raw requests, timing tokens, or encryption keys to diagnose spam.

Exclude forms containing these fields from shared response caches. Tokens are stateless and can be replayed within their lifetime, so use CSRF and throttling separately. Rotating keys invalidates existing forms unless their key remains in the framework's previous-key configuration.
