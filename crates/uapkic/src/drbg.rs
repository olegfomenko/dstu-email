//! The library's deterministic random bit generator (HMAC-DRBG over SHA-512 in `uapkic`, seeded from the
//! operating system and a CPU jitter source; see `drbg.h`). One global instance, serialised here.

use std::sync::Mutex;

use crate::ba::Ba;
use crate::error::{check, Result};
use crate::sys;

static LOCK: Mutex<()> = Mutex::new(());

/// Fills `out` with random bytes.
pub fn fill(out: &mut [u8]) -> Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut ba = Ba::zeroed(out.len())?;
    // SAFETY: `ba` is a live ByteArray of `out.len()` bytes.
    check(unsafe { sys::drbg_random(ba.as_mut_ptr()) })?;
    ba.with_slice(|s| {
        crate::error::expect_len("drbg output", out.len(), s.len())?;
        out.copy_from_slice(s);
        Ok(())
    })
}

/// Returns `n` random bytes.
pub fn random(n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    fill(&mut v)?;
    Ok(v)
}

/// Returns a random fixed-size array.
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut a = [0u8; N];
    fill(&mut a)?;
    Ok(a)
}

/// Reseeds the generator, mixing in `entropy` (may be empty to reseed from the library's own sources).
pub fn reseed(entropy: &[u8]) -> Result<()> {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if entropy.is_empty() {
        // SAFETY: a null entropy pointer is documented as allowed.
        check(unsafe { sys::drbg_reseed(std::ptr::null()) })
    } else {
        let ba = Ba::from_slice(entropy)?;
        // SAFETY: `ba` is live for the call.
        check(unsafe { sys::drbg_reseed(ba.as_ptr()) })
    }
}
