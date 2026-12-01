use std::time::Duration;

use laravel::config::Env;

/// Per-form settings, suitable for a native typed application config section.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent configuration switches"
)]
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
    /// Check the timing token. Disable to use only the empty trap field.
    pub check_timing: bool,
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
            check_timing: true,
            minimum_age: Duration::from_secs(1),
            maximum_age: Duration::from_secs(7200),
            scope: "honeypot".into(),
        }
    }
}

impl Config {
    /// Reads the framework's environment; invalid values participate in startup validation.
    #[must_use]
    pub fn from_env(env: &Env) -> Self {
        let defaults = Self::default();
        Self {
            enabled: env.get("HONEYPOT_ENABLED").unwrap_or(defaults.enabled),
            required: env
                .get("HONEYPOT_FIELDS_REQUIRED")
                .unwrap_or(defaults.required),
            name_field: env.get("HONEYPOT_NAME").unwrap_or(defaults.name_field),
            timing_field: env
                .get("HONEYPOT_VALID_FROM")
                .unwrap_or(defaults.timing_field),
            randomize_name: env
                .get("HONEYPOT_RANDOMIZE")
                .unwrap_or(defaults.randomize_name),
            check_timing: env
                .get("HONEYPOT_VALID_FROM_TIMESTAMP")
                .unwrap_or(defaults.check_timing),
            minimum_age: env
                .get("HONEYPOT_SECONDS")
                .map_or(defaults.minimum_age, Duration::from_secs),
            maximum_age: env
                .get("HONEYPOT_MAX_SECONDS")
                .map_or(defaults.maximum_age, Duration::from_secs),
            scope: env.get("HONEYPOT_SCOPE").unwrap_or(defaults.scope),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        let identifier = |name: &str| {
            !name.is_empty()
                && name.len() <= 64
                && name.as_bytes()[0].is_ascii_alphabetic()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        };
        if !identifier(&self.name_field)
            || !identifier(&self.timing_field)
            || self.name_field == self.timing_field
            || self
                .timing_field
                .strip_prefix(&self.name_field)
                .is_some_and(|suffix| suffix.starts_with('_'))
            || self
                .name_field
                .strip_prefix(&self.timing_field)
                .is_some_and(|suffix| suffix.starts_with('_'))
        {
            return Err(ConfigError::FieldNames);
        }
        if self.minimum_age > self.maximum_age || self.maximum_age.is_zero() {
            return Err(ConfigError::Ages);
        }
        if self.scope.is_empty() || self.scope.len() > 128 {
            return Err(ConfigError::Scope);
        }
        Ok(())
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
