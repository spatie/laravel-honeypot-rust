#![doc = include_str!("../README.md")]

use std::time::Duration;

use laravel::crypt::Encrypter;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::validation::{Field, InputObject, InputValue, RuleError, ValidationRule};
use serde::{Deserialize, Serialize};

/// Form protection settings. Names reserve their exact spelling and `name_` prefix.
#[derive(Debug, Clone)]
pub struct Config {
    /// Whether rendering and checking are enabled. Defaults to true.
    pub enabled: bool,
    /// Require protection fields even when both are absent. Defaults to true.
    pub required: bool,
    /// Base name for the empty text field. Defaults to `my_name`.
    pub name_field: String,
    /// Name of the encrypted timing field. Defaults to `valid_from`.
    pub timing_field: String,
    /// Add a random suffix to the empty field's name. Defaults to true.
    pub randomize_name: bool,
    /// Earliest accepted age, inclusive. Defaults to one second.
    pub minimum_age: Duration,
    /// Latest accepted age, inclusive. Defaults to two hours.
    pub maximum_age: Duration,
    /// Token purpose, separating forms that use the same encryption key.
    pub scope: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            required: true,
            name_field: "my_name".into(),
            timing_field: "valid_from".into(),
            randomize_name: true,
            minimum_age: Duration::from_secs(1),
            maximum_age: Duration::from_secs(7200),
            scope: "honeypot".into(),
        }
    }
}

/// Invalid protection settings; never contains encryption keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// Names must be distinct, non-overlapping ASCII identifiers of at most 64 bytes.
    #[error(
        "honeypot field names must be distinct, non-overlapping ASCII identifiers (1–64 bytes)"
    )]
    FieldNames,
    /// The maximum must be positive and at least the minimum.
    #[error("honeypot ages must have minimum <= maximum and maximum > 0")]
    Ages,
    /// A nonempty purpose of at most 128 bytes is required.
    #[error("honeypot scope must contain 1–128 bytes")]
    Scope,
}

/// A rejected submission. Responses deliberately do not expose its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Spam {
    /// A protection field is absent, duplicated, unexpected, or has the wrong type.
    #[error("invalid honeypot fields")]
    Fields,
    /// The empty field was filled, including whitespace or `0`.
    #[error("honeypot field was filled")]
    Filled,
    /// The timing token is malformed, modified, from another form, or uses another key.
    #[error("invalid honeypot token")]
    Token,
    /// The submission arrived before the minimum age, or the clock moved backwards.
    #[error("form submitted too quickly")]
    TooFast,
    /// The form is older than its maximum lifetime.
    #[error("form expired")]
    Expired,
}

/// Generates fields and validates submissions using the framework's authenticated encryption.
///
/// Clones share the encrypter. Debug output never includes its keys. Time comes from the
/// application's clock; call generation and validation inside an application/request scope.
#[derive(Debug, Clone)]
pub struct Honeypot {
    encrypter: Encrypter,
    config: Config,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    purpose: String,
    scope: String,
    name: String,
    timing_field: String,
    issued_at: laravel::time::Timestamp,
}

/// Generated template data. Contains no key or plaintext timestamp.
#[derive(Debug, Clone, Serialize)]
pub struct Fields {
    /// Whether to render the fields.
    pub enabled: bool,
    /// Exact name of the empty field, including any random suffix.
    pub name_field: String,
    /// Exact name of the timing field.
    pub timing_field: String,
    /// Authenticated, encrypted timing token.
    pub token: String,
}

impl Fields {
    /// Escaped HTML marked safe for MiniJinja. Hidden fields do not enter the tab order.
    #[must_use]
    pub fn html(&self) -> minijinja::Value {
        if !self.enabled {
            return minijinja::Value::from_safe_string(String::new());
        }
        let escape = |text: &str| html_escape::encode_double_quoted_attribute(text).into_owned();
        minijinja::Value::from_safe_string(format!(
            "<div hidden aria-hidden=\"true\"><input type=\"text\" name=\"{}\" value=\"\" autocomplete=\"off\" tabindex=\"-1\"><input type=\"hidden\" name=\"{}\" value=\"{}\" autocomplete=\"off\" tabindex=\"-1\"></div>",
            escape(&self.name_field),
            escape(&self.timing_field),
            escape(&self.token),
        ))
    }
}

impl Honeypot {
    /// Creates protection with required fields and a one-second to two-hour acceptance window.
    #[must_use]
    pub fn new(encrypter: Encrypter) -> Self {
        Self {
            encrypter,
            config: Config::default(),
        }
    }

    /// Replaces the settings, rejecting invalid names, ages, and scopes before serving requests.
    pub fn configure(mut self, config: Config) -> Result<Self, ConfigError> {
        let identifier = |name: &str| {
            !name.is_empty()
                && name.len() <= 64
                && name.as_bytes()[0].is_ascii_alphabetic()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        };
        if !identifier(&config.name_field)
            || !identifier(&config.timing_field)
            || config.name_field == config.timing_field
            || config
                .timing_field
                .starts_with(&format!("{}_", config.name_field))
            || config
                .name_field
                .starts_with(&format!("{}_", config.timing_field))
        {
            return Err(ConfigError::FieldNames);
        }
        if config.minimum_age > config.maximum_age || config.maximum_age.is_zero() {
            return Err(ConfigError::Ages);
        }
        if config.scope.is_empty() || config.scope.len() > 128 {
            return Err(ConfigError::Scope);
        }
        self.config = config;
        Ok(self)
    }

    /// Generates a fresh field pair. Fails if encryption cannot obtain random bytes.
    ///
    /// Uses the application's clock and must run inside an application scope.
    pub fn fields(&self) -> laravel::Result<Fields> {
        let mut fields = Fields {
            enabled: self.config.enabled,
            name_field: self.config.name_field.clone(),
            timing_field: self.config.timing_field.clone(),
            token: String::new(),
        };
        if !fields.enabled {
            return Ok(fields);
        }
        if self.config.randomize_name {
            fields.name_field.push('_');
            fields.name_field.push_str(&laravel::str::random(16));
        }
        fields.token = self.encrypter.encrypt(Token {
            purpose: "spatie-honeypot:v1".into(),
            scope: self.config.scope.clone(),
            name: fields.name_field.clone(),
            timing_field: fields.timing_field.clone(),
            issued_at: laravel::now().timestamp(),
        })?;
        Ok(fields)
    }

    /// Registers `honeypot_fields()` on a MiniJinja environment. It renders fresh, escaped HTML.
    pub fn register(&self, environment: &mut minijinja::Environment<'static>) {
        let honeypot = self.clone();
        environment.add_function("honeypot_fields", move || {
            honeypot.fields().map(|fields| fields.html()).map_err(|_| {
                minijinja::Error::new(
                    minijinja::ErrorKind::InvalidOperation,
                    "could not generate honeypot fields",
                )
            })
        });
    }

    fn is_name(&self, name: &str) -> bool {
        name == self.config.name_field
            || name
                .strip_prefix(&self.config.name_field)
                .is_some_and(|suffix| suffix.starts_with(['_', '[']))
    }

    /// Checks a parsed input tree without modifying it. Ordinary application fields are ignored.
    ///
    /// Only null or an exactly empty string is accepted in the trap. Arrays, objects, booleans,
    /// numbers, and files are rejected. Uses the application clock. For original form values and
    /// duplicate detection before input normalization, use [`ProtectAgainstSpam`].
    pub fn check(&self, input: &InputObject) -> Result<(), Spam> {
        if !self.config.enabled {
            return Ok(());
        }
        if input.keys().any(|name| {
            name.strip_prefix(&self.config.timing_field)
                .is_some_and(|suffix| suffix.starts_with(['_', '[']))
        }) {
            return Err(Spam::Fields);
        }
        let mut names = input.iter().filter(|(name, _)| self.is_name(name));
        let trap = names.next();
        let timing = input.get(&self.config.timing_field);
        if !self.config.required && trap.is_none() && timing.is_none() {
            return Ok(());
        }
        let (name, value) = trap.ok_or(Spam::Fields)?;
        if names.next().is_some() {
            return Err(Spam::Fields);
        }
        match value {
            InputValue::Null => {}
            InputValue::String(value) if value.is_empty() => {}
            InputValue::String(_) => return Err(Spam::Filled),
            _ => return Err(Spam::Fields),
        }
        let encrypted = timing
            .and_then(InputValue::as_str)
            .filter(|value| value.len() <= 4096)
            .ok_or(Spam::Fields)?;
        let token: Token = self.encrypter.decrypt(encrypted).map_err(|_| Spam::Token)?;
        if token.purpose != "spatie-honeypot:v1"
            || token.scope != self.config.scope
            || token.name != *name
            || token.timing_field != self.config.timing_field
            || (!self.config.randomize_name && *name != self.config.name_field)
            || (self.config.randomize_name && *name == self.config.name_field)
        {
            return Err(Spam::Token);
        }
        let age = laravel::now().timestamp().as_nanosecond() - token.issued_at.as_nanosecond();
        if age < self.config.minimum_age.as_nanos() as i128 {
            return Err(Spam::TooFast);
        }
        if age > self.config.maximum_age.as_nanos() as i128 {
            return Err(Spam::Expired);
        }
        Ok(())
    }
}

impl ValidationRule for Honeypot {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        self.check(field.input)
            .map_err(|_| RuleError::invalid(REJECTION))
    }

    fn implicit(&self) -> bool {
        true
    }
}

const REJECTION: &str = "This form could not be accepted. Reload the page and try again.";

/// Protects POST URL-encoded forms, preserving cached input and raw body for later middleware.
///
/// Other methods pass through. Enabled POST requests with another content type receive 415;
/// rejected forms receive a generic 422 without executing the handler or flashing passwords.
/// Keep the framework's CSRF protection enabled; this middleware does not replace it.
#[derive(Debug, Clone)]
pub struct ProtectAgainstSpam {
    honeypot: Honeypot,
}

impl ProtectAgainstSpam {
    /// Protects a route with the same configuration used to generate its template fields.
    #[must_use]
    pub fn new(honeypot: Honeypot) -> Self {
        Self { honeypot }
    }
}

impl Middleware for ProtectAgainstSpam {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if request.method() != laravel::axum::http::Method::POST || !self.honeypot.config.enabled {
            return Ok(next.run(request).await);
        }
        if !request
            .header("content-type")
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| {
                value
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
        {
            return Ok(Response::new("Expected a URL-encoded form.").with_status(415));
        }
        request.load_input().await?;
        let pairs: Vec<(String, String)> =
            serde_urlencoded::from_bytes(request.content().map_or(&[], |bytes| bytes.as_ref()))
                .map_err(|_| laravel::abort_with(400, "Invalid form encoding."))?;
        let mut input = InputObject::new();
        for (name, value) in pairs {
            if (self.honeypot.is_name(&name) || name == self.honeypot.config.timing_field)
                && input.contains_key(&name)
            {
                return Ok(Response::new(REJECTION).with_status(422));
            }
            input.insert(name, InputValue::String(value));
        }
        if self.honeypot.check(&input).is_err() {
            return Ok(Response::new(REJECTION).with_status(422));
        }
        Ok(next.run(request).await)
    }
}

#[cfg(doctest)]
mod guide {
    include!(concat!(env!("OUT_DIR"), "/documentation.rs"));
}
