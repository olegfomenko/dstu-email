//! Kalyna-256/256 (DSTU 7624:2014): CFB with a 256-bit segment (`q = 256`, the `Калина-256/256-CFB-256`
//! of Order No. 687) and CMAC with a 256-bit tag.

use crate::ba::{Ba, Out};
use crate::error::{check, expect_len, Error, Result};
use uapkic_sys as sys;

/// Key, block, IV and CMAC length of Kalyna-256/256, in bytes.
pub const BLOCK: usize = 32;

/// CFB feedback segment in bytes: the full block, as Order No. 687 requires.
const Q_BYTES: usize = BLOCK;

struct Ctx(*mut sys::Dstu7624Ctx);

impl Ctx {
    fn new() -> Result<Ctx> {
        // SAFETY: plain allocation with the standard S-box; checked for null.
        let p = unsafe { sys::dstu7624_alloc(sys::Dstu7624SboxId::DSTU7624_SBOX_1) };
        if p.is_null() {
            return Err(Error::Null("dstu7624_alloc"));
        }
        Ok(Ctx(p))
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: freed exactly once.
        unsafe { sys::dstu7624_free(self.0) };
    }
}

fn cfb_init(ctx: &Ctx, key: &[u8; BLOCK], iv: &[u8; BLOCK]) -> Result<(Ba, Ba)> {
    let key = Ba::from_slice(key)?;
    let iv = Ba::from_slice(iv)?;
    // SAFETY: all pointers live for the call; q is within 1..=block size.
    check(unsafe { sys::dstu7624_init_cfb(ctx.0, key.as_ptr(), iv.as_ptr(), Q_BYTES) })?;
    Ok((key, iv))
}

/// Encrypts `plaintext` with Kalyna-256/256 in CFB, 256-bit segment. Any length; no padding; the
/// ciphertext has the length of the plaintext.
pub fn cfb_encrypt(key: &[u8; BLOCK], iv: &[u8; BLOCK], plaintext: &[u8]) -> Result<Vec<u8>> {
    let ctx = Ctx::new()?;
    let _keep = cfb_init(&ctx, key, iv)?;
    let data = Ba::from_slice(plaintext)?;
    let mut out = Out::new();
    // SAFETY: context initialised above; library allocates into `out`.
    check(unsafe { sys::dstu7624_encrypt(ctx.0, data.as_ptr(), out.slot()) })?;
    let out = out.take("dstu7624_encrypt")?.to_vec();
    expect_len("CFB ciphertext", plaintext.len(), out.len())?;
    Ok(out)
}

/// Inverse of [`cfb_encrypt`].
pub fn cfb_decrypt(key: &[u8; BLOCK], iv: &[u8; BLOCK], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let ctx = Ctx::new()?;
    let _keep = cfb_init(&ctx, key, iv)?;
    let data = Ba::from_slice(ciphertext)?;
    let mut out = Out::new();
    // SAFETY: as in `cfb_encrypt`.
    check(unsafe { sys::dstu7624_decrypt(ctx.0, data.as_ptr(), out.slot()) })?;
    let out = out.take("dstu7624_decrypt")?.to_vec();
    expect_len("CFB plaintext", ciphertext.len(), out.len())?;
    Ok(out)
}

/// Kalyna-256/256 CMAC of `data` under `key`, 256-bit tag (`Калина-256/256-CMAC-256`).
pub fn cmac(key: &[u8; BLOCK], data: &[u8]) -> Result<[u8; BLOCK]> {
    let ctx = Ctx::new()?;
    let key = Ba::from_slice(key)?;
    // SAFETY: pointers live; block size and tag length are the standard's 256-bit values.
    check(unsafe { sys::dstu7624_init_cmac(ctx.0, key.as_ptr(), BLOCK, BLOCK) })?;
    let data = Ba::from_slice(data)?;
    check(unsafe { sys::dstu7624_update_mac(ctx.0, data.as_ptr()) })?;
    let mut out = Out::new();
    check(unsafe { sys::dstu7624_final_mac(ctx.0, out.slot()) })?;
    out.take("dstu7624_final_mac")?.to_array("CMAC tag")
}
