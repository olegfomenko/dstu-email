//! Safe wrapper over `uapkic`, the primitives library of UAPKI (SpecInfoSystems, BSD-2-Clause), for the
//! algorithm set of the messenger protocol:
//!
//! - [`hash`]: Kupyna-256 (DSTU 7564) and its keyed mode KMAC;
//! - [`kalyna`]: Kalyna-256/256 (DSTU 7624) in CFB with a 256-bit segment, and CMAC;
//! - [`wrap`]: `Dstu7624Wrap` of the UA RFC 5652 profile (Order No. 687, section 4 item 15);
//! - [`dstu4145`]: DSTU 4145 on the m = 257 polynomial-basis curve: keys, compressed points, signatures,
//!   cofactor ECDH;
//! - [`drbg`]: the library's deterministic random bit generator.
//!
//! Byte conventions follow the national little-endian format: every field element, scalar, point coordinate
//! and signature half is least significant byte first, as the library itself produces and consumes them.
//! A signature on the wire is `r ‖ s`, 32 bytes each; a compressed point is 33 bytes.
//!
//! No C pointer leaves this crate. Each function allocates what it needs, copies the result into Rust
//! memory and frees the C side before returning; key material is freed with the library's wiping free.

mod ba;
pub mod drbg;
pub mod dstu4145;
mod error;
pub mod hash;
pub mod kalyna;
pub mod pbkdf;
pub mod selftest;
mod sys;
pub mod wrap;

pub use error::{Error, Result};
