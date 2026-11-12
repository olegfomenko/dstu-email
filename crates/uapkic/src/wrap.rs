//! `Dstu7624Wrap`: the content-encryption-key wrap of the UA RFC 5652 profile (Order No. 687, section 4,
//! items 15 and 16), as implemented by `uapkic`:
//!
//! ```text
//! ICV   = CMAC(CEK, KEK)              -- Kalyna-256/256-CMAC-256
//! TEMP1 = E(CEK ‖ ICV, KEK, IV)       -- CFB-256, IV: 32 fresh random bytes from the DRBG
//! TEMP2 = IV ‖ TEMP1
//! RES   = E(REV(TEMP2), KEK, IV1)     -- IV1: the fixed constant below
//! ```
//!
//! The output for a 32-byte CEK is 96 bytes. Unwrap recomputes the CMAC and fails on a mismatch.

use crate::ba::{Ba, Out};
use crate::error::{check, expect_len, Result};
use uapkic_sys as sys;

/// Key-encryption-key and content-encryption-key length, in bytes.
pub const KEY_LEN: usize = 32;

/// Length of a wrapped 32-byte CEK: IV (32) + CEK (32) + CMAC (32).
pub const WRAPPED_LEN: usize = 96;

/// `IV1`, the fixed initialisation vector of the second encryption step (`DSTU7624_WRAP_IV` in
/// `uapkic/src/keywrap.c`).
pub const IV1: [u8; 32] = [
    0x69, 0x73, 0x27, 0x1D, 0x6E, 0x61, 0x1D, 0x06, // 0..8
    0x61, 0x67, 0x15, 0x04, 0x6C, 0x65, 0x50, 0x4C, // 8..16
    0x20, 0x20, 0x00, 0x4F, 0x6D, 0x68, 0x01, 0x1F, // 16..24
    0x65, 0x61, 0x0C, 0x0C, 0x73, 0x73, 0x47, 0x14, // 24..32
];

/// Wraps `cek` under `kek`. The random IV comes from the library's DRBG.
pub fn wrap_cek(kek: &[u8; KEY_LEN], cek: &[u8; KEY_LEN]) -> Result<[u8; WRAPPED_LEN]> {
    let kek = Ba::from_slice(kek)?;
    let cek = Ba::from_slice(cek)?;
    let mut out = Out::new();
    // SAFETY: pointers live for the call; the library allocates into `out`.
    check(unsafe { sys::key_wrap_dstu7624(kek.as_ptr(), cek.as_ptr(), out.slot()) })?;
    out.take("key_wrap_dstu7624")?.to_array("wrapped CEK")
}

/// Unwraps a 96-byte wrapped CEK under `kek`. Returns [`crate::Error::VerifyFailed`] on a CMAC mismatch.
pub fn unwrap_cek(kek: &[u8; KEY_LEN], wrapped: &[u8]) -> Result<[u8; KEY_LEN]> {
    expect_len("wrapped CEK", WRAPPED_LEN, wrapped.len())?;
    let kek = Ba::from_slice(kek)?;
    let wrapped = Ba::from_slice(wrapped)?;
    let mut out = Out::new();
    // SAFETY: as above.
    check(unsafe { sys::key_unwrap_dstu7624(kek.as_ptr(), wrapped.as_ptr(), out.slot()) })?;
    out.take("key_unwrap_dstu7624")?.to_array("unwrapped CEK")
}
