//! Kupyna-256 (DSTU 7564:2014) and its keyed mode KMAC.

use crate::ba::{Ba, Out};
use crate::error::{check, Error, Result};
use uapkic_sys as sys;

/// Output length of Kupyna-256, KMAC-256 and the key length this crate uses for KMAC, in bytes.
pub const LEN: usize = 32;

/// Kupyna-256 of `data` in one call.
pub fn kupyna256(data: &[u8]) -> Result<[u8; LEN]> {
    let mut h = Kupyna256::new()?;
    h.update(data)?;
    h.finish()
}

/// Streaming Kupyna-256.
pub struct Kupyna256 {
    ctx: *mut sys::Dstu7564Ctx,
}

impl Kupyna256 {
    pub fn new() -> Result<Kupyna256> {
        // SAFETY: plain allocation; checked for null below.
        let ctx = unsafe { sys::dstu7564_alloc() };
        if ctx.is_null() {
            return Err(Error::Null("dstu7564_alloc"));
        }
        let h = Kupyna256 { ctx };
        // SAFETY: `ctx` is live; 32 is a valid hash length.
        check(unsafe { sys::dstu7564_init(h.ctx, LEN) })?;
        Ok(h)
    }

    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        let ba = Ba::from_slice(data)?;
        // SAFETY: both pointers are live for the call.
        check(unsafe { sys::dstu7564_update(self.ctx, ba.as_ptr()) })
    }

    pub fn finish(self) -> Result<[u8; LEN]> {
        let mut out = Out::new();
        // SAFETY: `ctx` is live; the library allocates into `out`.
        check(unsafe { sys::dstu7564_final(self.ctx, out.slot()) })?;
        out.take("dstu7564_final")?.to_array("Kupyna-256 digest")
    }
}

impl Drop for Kupyna256 {
    fn drop(&mut self) {
        // SAFETY: freed exactly once.
        unsafe { sys::dstu7564_free(self.ctx) };
    }
}

/// Kupyna-256 KMAC (the keyed mode of DSTU 7564:2014) of `data` under `key`.
///
/// The key may have any length the library accepts; the protocol uses 32 bytes.
pub fn kmac256(key: &[u8], data: &[u8]) -> Result<[u8; LEN]> {
    // SAFETY: allocation checked for null; every pointer below is live for its call; the context is freed
    // on every path.
    unsafe {
        let ctx = sys::dstu7564_alloc();
        if ctx.is_null() {
            return Err(Error::Null("dstu7564_alloc"));
        }
        let result = (|| {
            let key = Ba::from_slice(key)?;
            let data = Ba::from_slice(data)?;
            check(sys::dstu7564_init_kmac(ctx, key.as_ptr(), LEN))?;
            check(sys::dstu7564_update_kmac(ctx, data.as_ptr()))?;
            let mut out = Out::new();
            check(sys::dstu7564_final_kmac(ctx, out.slot()))?;
            out.take("dstu7564_final_kmac")?.to_array("KMAC-256 tag")
        })();
        sys::dstu7564_free(ctx);
        result
    }
}

/// Constant-time comparison of two tags, for KMAC verification.
pub fn tags_equal(a: &[u8; LEN], b: &[u8; LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
