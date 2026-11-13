//! Shared cryptographic layer of the protocol, above the `uapkic` primitives and below ASN.1:
//!
//! - [`kdf`]: the key encryption key of `docs/spec_v0.1.md` 5.9;
//! - [`point`]: public point validation, 5.11;
//! - [`backend`]: the operations a key holder performs (5.2), as a trait over key identifiers (SKI);
//! - [`soft`]: local mode: the software implementation of the trait and the secret-store interface
//!   it persists keys through, implemented by the embedding app or server; the token implementation
//!   comes with roadmap step 5;
//! - [`random`]: the randomness combiner of 5.7.
//!
//! Nothing here parses or builds DER; callers pass encoded structures as bytes.

pub mod backend;
mod error;
pub mod kdf;
pub mod point;
pub mod random;
pub mod soft;

pub use error::{Error, PointRejection, Result};
use uapkic::dstu4145::FIELD_LEN;
pub use uapkic::dstu4145::{CompressedPoint, Point, Signature};
use uapkic::hash;

pub const KEK_LEN: usize = 32;
pub const CEK_LEN: usize = 32;
pub const WRAPPED_CEK_LEN: usize = 96;

pub type KEK = [u8; KEK_LEN];
pub type CEK = [u8; CEK_LEN];
pub type WrappedCEK = [u8; WRAPPED_CEK_LEN];

/// Identifier of a persistent key: the SKI of its public point (4.3).
pub type KeyId = [u8; 32];

/// `SKI = Kupyna-256( 04 21 ‖ P )` over the compressed point (4.3): the identifier a backend
/// gives a generated key, and the one a certificate carries for it.
pub fn key_id(point: &CompressedPoint) -> Result<KeyId> {
    let mut input = [0u8; 2 + FIELD_LEN];
    input[0] = 0x04;
    input[1] = FIELD_LEN as u8;
    input[2..].copy_from_slice(point);
    Ok(hash::kupyna256(&input)?)
}
