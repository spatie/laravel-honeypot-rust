use laravel::crypt::Encrypter;
use laravel::foundation::ServiceProvider;
use spatie_package_tools::Package;

use crate::{Config, Honeypot};

/// Registers environment-backed defaults and a lazily resolved [`Honeypot`] singleton.
///
/// Application configuration and service bindings override these defaults. Resolving
/// the singleton validates the final settings and application encryption key.
/// Per-form instances, middleware placement, and template helpers remain explicit.
#[must_use]
pub fn service_provider() -> impl ServiceProvider {
    Package::<Config>::new("honeypot")
        .config(|config, env| {
            config.set(Config::from_env(env));
        })
        .register(|app| {
            app.singleton(|app| async move {
                let config = app.config();
                Ok(Honeypot::new(Encrypter::from_config(&config.app)?)
                    .configure(config.section::<Config>().clone())?)
            });
        })
}
