use std::fmt;
use std::sync::Arc;

use laravel::http::Request;
use laravel::validation::{
    Field, InputObject, InputValue, RuleError, Validate, ValidationError, ValidationRule,
};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

use crate::{Spam, SpamProtection};

pub(crate) async fn check<P: SpamProtection>(
    request: &mut Request,
    protection: Arc<P>,
) -> laravel::Result<Result<(), Spam>> {
    let content_type = request
        .header("content-type")
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let bytes = request.content().map_or(&[][..], |bytes| bytes.as_ref());
    let input = match content_type.as_str() {
        "multipart/form-data" => return check_multipart(request, protection).await,
        "application/x-www-form-urlencoded" | "" => {
            let pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(bytes)
                .map_err(|_| laravel::abort_with(400, "Invalid form encoding."))?;
            let mut input = InputObject::new();
            for (name, value) in pairs {
                // Preserve duplicates as a wrong-typed value instead of silently keeping one.
                input
                    .entry(name)
                    .and_modify(|value| *value = InputValue::Array(Vec::new()))
                    .or_insert(InputValue::String(value));
            }
            input
        }
        "application/json" => {
            let input: JsonInput = serde_json::from_slice(bytes)
                .map_err(|_| laravel::abort_with(400, "Invalid JSON body."))?;
            input.0
        }
        _ => return Err(laravel::abort_with(415, "Expected a form or JSON body.")),
    };
    Ok(protection.check(&input))
}

struct JsonInput(InputObject);

impl<'de> Deserialize<'de> for JsonInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = JsonInput;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut input = InputObject::new();
                while let Some((name, value)) = map.next_entry::<String, serde_json::Value>()? {
                    // A duplicate trap/token must not disappear when decoding a JSON object.
                    input
                        .entry(name)
                        .and_modify(|value| *value = InputValue::Array(Vec::new()))
                        .or_insert_with(|| InputValue::from(value));
                }
                Ok(JsonInput(input))
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }
}

#[derive(Validate)]
#[validate(anyone)]
struct MultipartForm {
    #[validate(MultipartRule)]
    __honeypot: Option<serde_json::Value>,
}

impl<'de> Deserialize<'de> for MultipartForm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Only the whole-input rule reads these fields, including any submitted __honeypot value.
        serde::de::IgnoredAny::deserialize(deserializer)?;
        Ok(Self { __honeypot: None })
    }
}

struct MultipartRule;

impl ValidationRule for MultipartRule {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let protection = field
            .request("honeypot")?
            .extension::<Arc<dyn SpamProtection>>()
            .ok_or_else(|| laravel::abort_with(500, "Missing honeypot protection."))?;
        // Retain the typed reason for the responder instead of flashing validation input.
        protection.check(field.input).map_err(|reason| {
            RuleError::Failed(laravel::Error::new(
                laravel::axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                reason,
            ))
        })
    }

    fn implicit(&self) -> bool {
        true
    }
}

async fn check_multipart<P: SpamProtection>(
    request: &mut Request,
    protection: Arc<P>,
) -> laravel::Result<Result<(), Spam>> {
    // Request-local state keeps custom policies available to declared rules on Laravel 0.1.0+.
    let protection: Arc<dyn SpamProtection> = protection;
    let previous = request.extensions_mut().insert(protection);
    // Native validation exposes files as well as text, unlike Request::parse's non-file input.
    let result = request.validate::<MultipartForm>().await;
    request.extensions_mut().remove::<Arc<dyn SpamProtection>>();
    if let Some(previous) = previous {
        request.extensions_mut().insert(previous);
    }
    match result {
        Ok(_) => Ok(Ok(())),
        Err(ValidationError::Invalid(_)) => Ok(Err(Spam::Fields)),
        Err(ValidationError::Failed(error)) => match error.downcast_ref::<Spam>() {
            Some(reason) => Ok(Err(*reason)),
            None => Err(error),
        },
    }
}
