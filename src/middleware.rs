use std::sync::Arc;

use laravel::http::{Middleware, Next, Request, Response};
use laravel::validation::{
    Field, InputObject, InputValue, Rule, RuleError, Validate, ValidationError, ValidationRule,
};

use crate::{BlankPageResponder, Honeypot, Spam, SpamProtection, SpamResponder};

/// Dispatched through native events before responding to spam. Does not retain body or secrets.
#[derive(Debug, Clone)]
pub struct SpamDetectedEvent {
    /// Request method.
    pub method: String,
    /// Path, excluding query parameters that might contain sensitive values.
    pub path: String,
    /// Typed rejection reason.
    pub reason: Spam,
}

/// Protects POST form/JSON bodies while preserving native input, CSRF, and body limits.
///
/// Generic policies and responders allow application-owned implementations without a registry.
#[derive(Debug, Clone)]
pub struct ProtectAgainstSpam<P = Honeypot, R = BlankPageResponder> {
    protection: Arc<P>,
    responder: R,
}

impl<P: SpamProtection> ProtectAgainstSpam<P> {
    /// Select a checker; spam receives a blank successful page by default.
    #[must_use]
    pub fn new(protection: P) -> Self {
        Self {
            protection: Arc::new(protection),
            responder: BlankPageResponder,
        }
    }
}

impl<P, R> ProtectAgainstSpam<P, R> {
    /// Select an application responder, including one that continues to the handler.
    #[must_use]
    pub fn respond_with<S: SpamResponder>(self, responder: S) -> ProtectAgainstSpam<P, S> {
        ProtectAgainstSpam {
            protection: self.protection,
            responder,
        }
    }
}

impl<P: SpamProtection, R: SpamResponder> Middleware for ProtectAgainstSpam<P, R> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if request.method() != laravel::axum::http::Method::POST || !self.protection.enabled() {
            return Ok(next.run(request).await);
        }
        let content_type = request
            .header("content-type")
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        request.load_input().await?;
        let bytes = request.content().map_or(&[][..], |bytes| bytes.as_ref());
        let result = if content_type == "multipart/form-data" {
            check_multipart(&request, self.protection.clone()).await?
        } else {
            let input: InputObject = match content_type.as_str() {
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
                    let input: crate::input::JsonInput = serde_json::from_slice(bytes)
                        .map_err(|_| laravel::abort_with(400, "Invalid JSON body."))?;
                    input.0
                }
                _ => return Ok(Response::new("Expected a form or JSON body.").with_status(415)),
            };
            self.protection.check(&input)
        };
        if let Err(reason) = result {
            laravel::event::dispatch(SpamDetectedEvent {
                method: request.method().to_string(),
                path: request.path().to_owned(),
                reason,
            })
            .await?;
            return self.responder.respond(request, next).await;
        }
        Ok(next.run(request).await)
    }
}

#[derive(serde::Deserialize, Validate)]
#[validate(anyone)]
struct MultipartForm {}

struct MultipartRule<P>(Arc<P>);

impl<P: SpamProtection> ValidationRule for MultipartRule<P> {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        // Retain the typed reason for the responder instead of flashing validation input.
        self.0.check(field.input).map_err(|reason| {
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
    request: &Request,
    protection: Arc<P>,
) -> laravel::Result<Result<(), Spam>> {
    // Native validation exposes files as well as text, unlike Request::parse's non-file input.
    match request
        .validate_with::<MultipartForm>(|rules| {
            rules.field("__honeypot", [Rule::custom(MultipartRule(protection))])
        })
        .await
    {
        Ok(_) => Ok(Ok(())),
        Err(ValidationError::Invalid(_)) => Ok(Err(Spam::Fields)),
        Err(ValidationError::Failed(error)) => match error.downcast_ref::<Spam>() {
            Some(reason) => Ok(Err(*reason)),
            None => Err(error),
        },
    }
}
