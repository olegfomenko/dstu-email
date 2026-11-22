//! The mail server of `docs/server-api.md`: the ten operations as axum handlers over a [`Store`],
//! the session and body extractors of the transport rules, and TLS 1.3 serving with the exporter
//! value of each connection handed to the authentication handler as the channel binding.
//!
//! The server adds no cryptography of its own: every check calls the `protocol` crate, and every
//! answer is one of the `api` crate's types. Storage is Postgres through [`store::Store`].

pub mod app;
pub mod config;
pub mod error;
pub mod handlers;
pub mod http;
pub mod log;
pub mod store;
pub mod tls;

pub use app::{router, AppState, Clock, SharedState, SystemClock};
pub use config::Config;
pub use store::Store;
