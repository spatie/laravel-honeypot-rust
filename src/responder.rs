use std::future::Future;

use laravel::http::{IntoResponse, Next, Redirect, Request, Response};

use crate::Spam;

pub(crate) const REJECTION: &str =
    "This form could not be accepted. Reload the page and try again.";

/// Application-selected response to spam. May delegate to `next` to continue the pipeline.
pub trait SpamResponder: Send + Sync + 'static {
    /// Handle a rejected submission after its event has been dispatched.
    ///
    /// # Errors
    /// Returns any operational error that prevents the responder from handling spam.
    fn respond(
        &self,
        request: Request,
        next: Next,
        reason: Spam,
    ) -> impl Future<Output = laravel::Result<Response>> + Send;
}

/// Returns an empty successful page without running the handler.
#[derive(Debug, Clone, Copy, Default)]
pub struct BlankPageResponder;

impl SpamResponder for BlankPageResponder {
    async fn respond(
        &self,
        _request: Request,
        _next: Next,
        _reason: Spam,
    ) -> laravel::Result<Response> {
        Ok(Response::new(""))
    }
}

/// Redirects back with 303 so browsers and Inertia follow with GET, without flashing input or errors.
#[derive(Debug, Clone, Copy, Default)]
pub struct RedirectBackResponder;

impl SpamResponder for RedirectBackResponder {
    async fn respond(
        &self,
        _request: Request,
        _next: Next,
        _reason: Spam,
    ) -> laravel::Result<Response> {
        Ok(Redirect::back().status(303).into_response())
    }
}

/// Returns a generic 422 response without flashing submitted values or exposing the reason.
#[derive(Debug, Clone, Copy, Default)]
pub struct RejectSpam;

impl SpamResponder for RejectSpam {
    async fn respond(
        &self,
        _request: Request,
        _next: Next,
        _reason: Spam,
    ) -> laravel::Result<Response> {
        Ok(Response::new(REJECTION).with_status(422))
    }
}
