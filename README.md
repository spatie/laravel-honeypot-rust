# Prevent spam submitted through forms

Add a honeypot field and an encrypted timing token to a form. Middleware rejects filled, missing, modified, too-fast and expired submissions before the handler runs.

```html
<form method="post" action="/register">
    {{ honeypot_fields() }}
    {{ csrf_field() }}
    <!-- Your registration inputs and submit button -->
</form>
```

Register the form helper and spam-protection middleware in your application. Keep CSRF protection enabled.

For Inertia forms, pass `honeypot.fields()?` as a page prop and submit the generated field names and token with the form. Choose a redirect instead of the default empty page:

```rust
# fn protect(honeypot: spatie_honeypot::Honeypot) {
use spatie_honeypot::{ProtectAgainstSpam, RedirectBackResponder};

let protection = ProtectAgainstSpam::new(honeypot)
    .respond_with(RedirectBackResponder);
# drop(protection);
# }
```

Spam receives a 303 redirect back without running the handler or flashing validation errors. Custom `SpamResponder` implementations receive the request, `Next`, and the `Spam` reason, so they can handle expired forms differently from filled traps. See [usage](docs/usage.md) for Inertia setup and custom responders.

## Support us

[<img src="https://spatie.be/github-ad-image/laravel-honeypot-rust.jpg" width="419px" />](https://spatie.be/github-ad-click/laravel-honeypot-rust)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Documentation

All documentation is available [on our documentation site](https://spatie.be/docs/laravel-honeypot-rust/v1/introduction).

You can install the package with Cargo:

```sh
cargo add spatie-laravel-honeypot
```

## Testing

Create integration applications with `Application::configure().for_testing(...)`. Add scenario settings with `with_env` or `with_envs`; `replace_env` would discard the isolated test defaults.

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Contributing

Please see [CONTRIBUTING](CONTRIBUTING.md) for details.

## Security vulnerabilities

Please review [our security policy](SECURITY.md) on how to report security vulnerabilities.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [All Contributors](https://github.com/spatie/laravel-honeypot-rust/graphs/contributors)

The original package was inspired by [Maksim Surguy's Honeypot package](https://github.com/msurguy/Honeypot).

## License

The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
