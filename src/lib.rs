#![doc = include_str!("../README.md")]

mod config;
mod honeypot;
mod input;
mod middleware;
mod provider;
mod responder;
mod views;

pub use config::{Config, ConfigError};
pub use honeypot::{Honeypot, Spam, SpamProtection};
pub use middleware::{ProtectAgainstSpam, SpamDetectedEvent};
pub use provider::service_provider;
pub use responder::{BlankPageResponder, RedirectBackResponder, RejectSpam, SpamResponder};
pub use views::Fields;

#[cfg(doctest)]
mod guide {
    include!(concat!(env!("OUT_DIR"), "/documentation.rs"));
}
