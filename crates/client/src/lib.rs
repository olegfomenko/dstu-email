//! The client core: what the CA application and the user application call. It holds everything a
//! client does that the `protocol` crate does not: the pinned TLS transport to the server API of
//! `docs/server-api.md` ([`http`]), the identity on disk over the software key store ([`state`]),
//! and the two roles, [`Ca`] and [`User`], which drive the flows of `docs/spec_v0.1.md` 5.3, 5.4,
//! 5.5, 5.7 and 5.8 end to end. Every function blocks; the transport runs its own single-thread
//! runtime, so the crate binds to a UI language without an async boundary.
//!
//! An identity is one directory: `keys.bin`, the key store under a 32-byte wrapping key the
//! application supplies (normally from the operating system's keychain), and the DER state files of
//! [`state`]. Local mode only: the token backend arrives with roadmap step 5.

pub mod ca;
pub mod http;
pub mod state;
pub mod user;

pub use ca::{Ca, Validity};
pub use http::Server;
pub use state::Profile;
pub use user::{Received, User};

use api::ApiError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("protocol: {0}")]
    Protocol(#[from] protocol::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] crypto::Error),
    #[error("primitive: {0}")]
    Primitive(#[from] uapkic::Error),
    #[error("api: {0}")]
    Api(#[from] api::Error),
    #[error("der: {0}")]
    Der(#[from] der::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// The server answered with an error (transport rule 7).
    #[error("server answered {status}: {error:?}")]
    Server { status: u16, error: ApiError },
    /// The connection, TLS handshake, pin or HTTP exchange failed; the text says where.
    #[error("transport: {0}")]
    Transport(String),
    /// The operation needs a session (5.5); call `User::login` first.
    #[error("not logged in")]
    NoSession,
    /// The CA was opened without a server and asked to upload.
    #[error("no server configured")]
    NoServer,
    /// A state file of the identity directory is not what it should be; the text says which.
    #[error("identity state: {0}")]
    State(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
