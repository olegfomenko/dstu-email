//! PBKDF2 (RFC 8018) with HMAC over Kupyna-256 (DSTU 7564), for keys derived from passphrases.

use std::ffi::CString;

use crate::ba::{wipe, Ba, Out};
use crate::error::{check, Error, Result};
use crate::sys;

/// The 32-byte key PBKDF2-HMAC-Kupyna-256 derives from `passphrase` (its UTF-8 bytes), `salt` and
/// `iterations`. The C copy of the passphrase is wiped before returning.
pub fn pbkdf2_kupyna256(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32]> {
    let pass = CString::new(passphrase).map_err(|_| Error::Passphrase)?;
    let salt = Ba::from_slice(salt)?;
    let mut key = Out::new();
    // SAFETY: `pass` is a NUL-terminated string and `salt` a live ByteArray, both valid for the
    // call; the library allocates the 32-byte key into `key`.
    let code = unsafe {
        sys::pbkdf2(
            pass.as_ptr(),
            salt.as_ptr(),
            iterations as usize,
            32,
            sys::HashAlg::HASH_ALG_DSTU7564_256,
            key.slot(),
        )
    };
    let mut bytes = pass.into_bytes_with_nul();
    wipe(&mut bytes);
    check(code)?;
    key.take("pbkdf2")?.to_array("derived key")
}
