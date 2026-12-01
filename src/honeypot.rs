use laravel::crypt::{EncryptError, Encrypter};
use laravel::validation::{Field, InputObject, InputValue, RuleError, ValidationRule};
use serde::{Deserialize, Serialize};

use crate::responder::REJECTION;
use crate::{Config, ConfigError, Fields};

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

/// Application-replaceable spam checking policy, selected through the middleware's type.
pub trait SpamProtection: Send + Sync + 'static {
    /// Check submitted fields. Return a reason to dispatch the spam event and responder.
    ///
    /// # Errors
    /// Returns the [`Spam`] reason when a submission is rejected.
    fn check(&self, input: &InputObject) -> Result<(), Spam>;

    /// Whether middleware should read and check POST bodies.
    fn enabled(&self) -> bool {
        true
    }
}

/// Generates fields and checks submissions using native encryption and the application's clock.
#[derive(Debug, Clone)]
#[must_use]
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

impl Honeypot {
    /// Creates protection with required fields and a one-second to two-hour acceptance window.
    pub fn new(encrypter: Encrypter) -> Self {
        Self {
            encrypter,
            config: Config::default(),
        }
    }

    /// Replaces settings, rejecting invalid names, ages, and scopes before serving requests.
    ///
    /// # Errors
    /// Returns [`ConfigError`] for invalid field names, time windows, or scopes.
    pub fn configure(mut self, config: Config) -> Result<Self, ConfigError> {
        config.validate()?;
        self.config = config;
        Ok(self)
    }

    /// Generates a fresh field pair inside an application scope.
    ///
    /// # Errors
    /// Returns [`EncryptError`] if the timing token cannot be generated.
    ///
    /// # Panics
    /// Requires an active application scope when protection is enabled.
    pub fn fields(&self) -> Result<Fields, EncryptError> {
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

    fn is_name(&self, name: &str) -> bool {
        name == self.config.name_field
            || name
                .strip_prefix(&self.config.name_field)
                .is_some_and(|suffix| suffix.starts_with(['_', '[']))
    }

    /// Checks an input tree without modifying it. Use middleware to preserve raw whitespace.
    ///
    /// # Errors
    /// Returns the [`Spam`] reason for invalid fields, tokens, or submission age.
    ///
    /// # Panics
    /// Timing checks require an active application scope.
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
        if !self.config.check_timing {
            return Ok(());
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
        let age = u128::try_from(age).map_err(|_| Spam::TooFast)?;
        if age < self.config.minimum_age.as_nanos() {
            return Err(Spam::TooFast);
        }
        if age > self.config.maximum_age.as_nanos() {
            return Err(Spam::Expired);
        }
        Ok(())
    }
}

impl SpamProtection for Honeypot {
    fn check(&self, input: &InputObject) -> Result<(), Spam> {
        self.check(input)
    }
    fn enabled(&self) -> bool {
        self.config.enabled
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
