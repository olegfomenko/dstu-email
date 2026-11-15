//! The `MailApi` module of `docs/server-api.md`, API v1: the DER request, response and error types
//! of every operation, the operation table with method, path and caller, the transport constants
//! and limits, and the bearer encoding of the session token. No I/O: the server and the clients put
//! these on the wire.
//!
//! The protocol structures the API carries (`OuterEnvelope`, `SessionToken`, `Certificate`, the
//! identifiers) are the `protocol` crate's types; `CertificateList` is x509-cert's.

pub mod bearer;
pub mod endpoint;
mod error;
pub mod limits;
pub mod types;

pub use endpoint::{Body, Caller, Endpoint};
pub use error::{ApiError, ApiErrorReason, Error, Result};

/// Media type of every DER body (transport rule 4).
pub const DER_MEDIA_TYPE: &str = "application/x-der";
/// Media type of blob bodies (transport rule 4).
pub const BLOB_MEDIA_TYPE: &str = "application/octet-stream";
