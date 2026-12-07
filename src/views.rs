use html_escape::encode_double_quoted_attribute as escape;
use minijinja_compat as minijinja;
use serde::Serialize;

use crate::Honeypot;

/// Serializable template data or Inertia prop. Contains no key or plaintext timestamp.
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
    /// Escaped HTML marked safe for `MiniJinja`. Needs no inline styles or CSP nonce.
    #[must_use]
    pub fn html(&self) -> minijinja::Value {
        if !self.enabled {
            return minijinja::Value::from_safe_string(String::new());
        }
        minijinja::Value::from_safe_string(format!(
            "<div hidden aria-hidden=\"true\"><input type=\"text\" name=\"{}\" value=\"\" autocomplete=\"off\" tabindex=\"-1\"><input type=\"hidden\" name=\"{}\" value=\"{}\" autocomplete=\"off\" tabindex=\"-1\"></div>",
            escape(&self.name_field),
            escape(&self.timing_field),
            escape(&self.token),
        ))
    }
}

impl Honeypot {
    /// Registers `honeypot_fields()` with Laravel's `MiniJinja` 2 environment.
    pub fn register(&self, environment: &mut minijinja::Environment<'static>) {
        let honeypot = self.clone();
        environment.add_function("honeypot_fields", move || {
            honeypot
                .fields()
                .map(|fields| fields.html())
                .map_err(|error| {
                    minijinja::Error::new(
                        minijinja::ErrorKind::InvalidOperation,
                        "could not generate honeypot fields",
                    )
                    .with_source(error)
                })
        });
    }

    /// Registers `honeypot_fields()` with a `MiniJinja` 3 environment.
    pub fn register_minijinja3(&self, environment: &mut ::minijinja::Environment<'static>) {
        let honeypot = self.clone();
        environment.add_function("honeypot_fields", move || {
            honeypot
                .fields()
                .map(|fields| ::minijinja::Value::from_safe_string(fields.html().to_string()))
                .map_err(|error| {
                    ::minijinja::Error::new(
                        ::minijinja::ErrorKind::InvalidOperation,
                        "could not generate honeypot fields",
                    )
                    .with_source(error)
                })
        });
    }
}
