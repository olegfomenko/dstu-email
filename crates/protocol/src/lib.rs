//! Everything the server and the clients share, after `docs/spec_v0.1.md`: keys and the key holder
//! (`keys`), the PKI of sections 4, 5.3 and 5.4 (`pki`), the CMS profile of 5.6 with the KDF of 5.9
//! (`cms`), messages and the protocols of 5.7 and 5.8 (`message`), authentication of 5.5, the
//! `MailApi` of `docs/server-api.md`, and with the feature `ffi` the bricks the apps call.
//!
//! The DER toolkit is RustCrypto's (`der`, `spki`, `x509-cert`). The certificate and CMS containers
//! are declared here, restricted to the profile, so that anything outside it fails to decode; every
//! parser is strict, as 5.8.1 check 1 requires.

pub mod api;
pub mod asn1;
pub mod auth;
pub mod cms;
mod error;
#[cfg(feature = "ffi")]
pub mod ffi;
pub mod keys;
pub mod message;
pub mod pki;
pub mod time;

pub use error::{Error, PointRejection, Result};
pub use keys::{key_id, KeyId, WrappedCEK, CEK, CEK_LEN, KEK, KEK_LEN, WRAPPED_CEK_LEN};

#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!();
pub use keys::{BlobId, MessageId, UserId};
