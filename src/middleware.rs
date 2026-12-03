use std::sync::Arc;

use laravel::http::{Middleware, Next, Request, Response};

use crate::{BlankPageResponder, Honeypot, Spam, SpamProtection, SpamResponder, input};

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
#[derive(Debug)]
#[must_use]
pub struct ProtectAgainstSpam<P = Honeypot, R = BlankPageResponder> {
    // Native multipart validation owns its rules, so the checker must outlive a borrowed request.
    protection: Arc<P>,
    responder: R,
}

impl<P, R: Clone> Clone for ProtectAgainstSpam<P, R> {
    fn clone(&self) -> Self {
        Self {
            protection: Arc::clone(&self.protection),
            responder: self.responder.clone(),
        }
    }
}

impl<P: SpamProtection> ProtectAgainstSpam<P> {
    /// Select a checker; spam receives a blank successful page by default.
    pub fn new(protection: P) -> Self {
        Self {
            protection: Arc::new(protection),
            responder: BlankPageResponder,
        }
    }
}

impl<P, R> ProtectAgainstSpam<P, R> {
    /// Select an application responder, including one that continues to the handler.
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
        request.load_input().await?;
        let result = input::check(&mut request, Arc::clone(&self.protection)).await?;
        if let Err(reason) = result {
            laravel::event::dispatch(SpamDetectedEvent {
                method: request.method().to_string(),
                path: request.path().to_owned(),
                reason,
            })
            .await?;
            return self.responder.respond(request, next, reason).await;
        }
        Ok(next.run(request).await)
    }
}
