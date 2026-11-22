//! DSTU 4145-2002 on the m = 257 polynomial-basis curve (`1.2.804.2.1.1.1.1.3.6.1.1.2.6`): key
//! generation, compressed points, signatures and cofactor Diffie-Hellman.
//!
//! All byte strings are little-endian, as the library produces them and as the national format requires.
//! Scalars (`d`, `r`, `s`) are 32 bytes; coordinates are 33 bytes (`⌈257/8⌉`); a compressed point is 33
//! bytes; a signature is `r ‖ s`, 64 bytes.

use crate::ba::{Ba, Out};
use crate::error::{check, expect_len, Error, Result};
use crate::sys;

/// Length of a scalar and of each signature half, in bytes.
pub const SCALAR_LEN: usize = 32;
/// Length of a field element, coordinate or compressed point, in bytes.
pub const FIELD_LEN: usize = 33;
/// Length of a signature `r ‖ s`.
pub const SIG_LEN: usize = 2 * SCALAR_LEN;

/// A private scalar.
pub type PrivateKey = [u8; SCALAR_LEN];
/// A compressed public point (DSTU 4145-2002, 6.9), little-endian.
pub type CompressedPoint = [u8; FIELD_LEN];
/// A signature `r ‖ s`.
pub type Signature = [u8; SIG_LEN];

/// The order `n` of the base point of the m = 257 curve, little-endian (from
/// `uapkic/src/ec-default-params.c`, `EC_PARAMS_DSTU4145_M257_PB`):
/// `n = 0x800000000000000000000000000000006759213AF182E987D3E17714907D470D`.
pub const ORDER_LE: [u8; SCALAR_LEN] = [
    0x0d, 0x47, 0x7d, 0x90, 0x14, 0x77, 0xe1, 0xd3, 0x87, 0xe9, 0x82, 0xf1, 0x3a, 0x21, 0x59, 0x67,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
];

/// An affine point with both coordinates, as the library consumes it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Point {
    pub x: [u8; FIELD_LEN],
    pub y: [u8; FIELD_LEN],
}

impl Point {
    /// `−P`. On a binary curve `y² + xy = x³ + ax² + b` the negative of `(x, y)` is `(x, x + y)`.
    pub fn negate(&self) -> Point {
        let mut y = self.y;
        for (yi, xi) in y.iter_mut().zip(self.x.iter()) {
            *yi ^= xi;
        }
        Point { x: self.x, y }
    }
}

/// The curve context. Not `Sync`: signing and verification set key state inside it.
pub struct Curve257 {
    ctx: *mut sys::EcCtx,
}

// SAFETY: the context is owned by this value alone, is never shared with the library after a call
// returns, and the library keeps no thread-local state for it (the DRBG, which has global state, is
// a separate context behind its own lock). Moving the owner to another thread is therefore sound.
unsafe impl Send for Curve257 {}

impl Curve257 {
    pub fn new() -> Result<Curve257> {
        // SAFETY: allocation of the standard parameter set; checked for null.
        let ctx = unsafe { sys::ec_alloc_default(sys::EcParamsId::EC_PARAMS_ID_DSTU4145_M257_PB) };
        if ctx.is_null() {
            return Err(Error::Null("ec_alloc_default"));
        }
        Ok(Curve257 { ctx })
    }

    /// Generates a private scalar with the library's DRBG.
    pub fn generate_private_key(&self) -> Result<PrivateKey> {
        let mut d = Out::new();
        // SAFETY: context live; library allocates into `d`.
        check(unsafe { sys::dstu4145_generate_privkey(self.ctx, d.slot()) })?;
        d.take("dstu4145_generate_privkey")?
            .with_slice(|s| fixed::<SCALAR_LEN>(s, "private key"))
    }

    /// The public point `Q = -d·P` of `d`, both coordinates.
    pub fn public_key(&self, d: &PrivateKey) -> Result<Point> {
        let d = Ba::from_slice(d)?;
        let (mut qx, mut qy) = (Out::new(), Out::new());
        // SAFETY: pointers live; library allocates both coordinates.
        check(unsafe { sys::dstu4145_get_pubkey(self.ctx, d.as_ptr(), qx.slot(), qy.slot()) })?;
        Ok(Point {
            x: fixed::<FIELD_LEN>(&qx.take("qx")?.to_vec(), "Q.x")?,
            y: fixed::<FIELD_LEN>(&qy.take("qy")?.to_vec(), "Q.y")?,
        })
    }

    /// Compresses a point per DSTU 4145-2002, 6.9.
    pub fn compress(&self, q: &Point) -> Result<CompressedPoint> {
        let (qx, qy) = (Ba::from_slice(&q.x)?, Ba::from_slice(&q.y)?);
        let mut out = Out::new();
        // SAFETY: pointers live.
        check(unsafe {
            sys::dstu4145_compress_pubkey(self.ctx, qx.as_ptr(), qy.as_ptr(), out.slot())
        })?;
        fixed::<FIELD_LEN>(&out.take("compressed point")?.to_vec(), "compressed point")
    }

    /// Decompresses a point. Fails when the 33 bytes do not encode a point on the curve, which is the
    /// on-curve check of the protocol's point validation.
    pub fn decompress(&self, q: &CompressedPoint) -> Result<Point> {
        let q = Ba::from_slice(q)?;
        let (mut qx, mut qy) = (Out::new(), Out::new());
        // SAFETY: pointers live.
        check(unsafe {
            sys::dstu4145_decompress_pubkey(self.ctx, q.as_ptr(), qx.slot(), qy.slot())
        })?;
        Ok(Point {
            x: fixed::<FIELD_LEN>(&qx.take("qx")?.to_vec(), "Q.x")?,
            y: fixed::<FIELD_LEN>(&qy.take("qy")?.to_vec(), "Q.y")?,
        })
    }

    /// Signs a 32-byte digest with `d`. Returns `r ‖ s`, each 32 bytes little-endian.
    pub fn sign(&mut self, d: &PrivateKey, digest: &[u8; 32]) -> Result<Signature> {
        // The generic `ec_*` layer of uapkic takes scalars and coordinates big-endian, while the
        // `dstu4145_*` layer and this API are little-endian; convert at the boundary.
        let d = secret_ba(d)?;
        let h = Ba::from_slice(digest)?;
        let (mut r, mut s) = (Out::new(), Out::new());
        // `ec_init_sign` keeps the key in the context until it is freed, so the signature is made on
        // a fresh context that replaces this one; freeing the old one wipes the key.
        // SAFETY: allocation of the standard parameter set; checked for null.
        let fresh =
            unsafe { sys::ec_alloc_default(sys::EcParamsId::EC_PARAMS_ID_DSTU4145_M257_PB) };
        if fresh.is_null() {
            return Err(Error::Null("ec_alloc_default"));
        }
        let used = std::mem::replace(&mut self.ctx, fresh);
        // SAFETY: `used` is live and owned here; `ec_init_sign` installs the key for the following
        // `dstu4145_sign`; `ec_free` releases `used` exactly once, wiping the key, whatever the result.
        let signed = unsafe {
            check(sys::ec_init_sign(used, d.as_ptr()))
                .and_then(|()| check(sys::dstu4145_sign(used, h.as_ptr(), r.slot(), s.slot())))
        };
        // SAFETY: as above.
        unsafe { sys::ec_free(used) };
        signed?;
        let r = fixed::<SCALAR_LEN>(&r.take("r")?.to_vec(), "r")?;
        let s = fixed::<SCALAR_LEN>(&s.take("s")?.to_vec(), "s")?;
        let mut sig = [0u8; SIG_LEN];
        sig[..SCALAR_LEN].copy_from_slice(&r);
        sig[SCALAR_LEN..].copy_from_slice(&s);
        Ok(sig)
    }

    /// Verifies `sig` over `digest` with the public point `q`. `Ok(())` on success,
    /// [`Error::VerifyFailed`] on a bad signature.
    pub fn verify(&mut self, q: &Point, digest: &[u8; 32], sig: &Signature) -> Result<()> {
        // `ec_init_verify` is big-endian (see `sign`); `dstu4145_verify` itself is little-endian.
        let (qx, qy) = (Ba::from_slice(&rev(&q.x))?, Ba::from_slice(&rev(&q.y))?);
        let h = Ba::from_slice(digest)?;
        let r = Ba::from_slice(&sig[..SCALAR_LEN])?;
        let s = Ba::from_slice(&sig[SCALAR_LEN..])?;
        // SAFETY: as in `sign`.
        unsafe {
            check(sys::ec_init_verify(self.ctx, qx.as_ptr(), qy.as_ptr()))?;
            check(sys::dstu4145_verify(
                self.ctx,
                h.as_ptr(),
                r.as_ptr(),
                s.as_ptr(),
            ))
        }
    }

    /// Cofactor Diffie-Hellman: the x-coordinate `Z` of `d · h · Q`, 33 bytes little-endian.
    pub fn ecdh_cofactor(&self, d: &PrivateKey, q: &Point) -> Result<[u8; FIELD_LEN]> {
        // `ec_dh` takes `d`, `qx`, `qy` big-endian and returns `zx`, `zy` big-endian (it swaps its
        // little-endian internals on the way out); this API stays little-endian on both sides.
        let d = secret_ba(d)?;
        let (qx, qy) = (Ba::from_slice(&rev(&q.x))?, Ba::from_slice(&rev(&q.y))?);
        let (mut zx, mut zy) = (Out::new(), Out::new());
        // SAFETY: pointers live; `with_cofactor = true` selects the cofactor variant.
        check(unsafe {
            sys::ec_dh(
                self.ctx,
                true,
                d.as_ptr(),
                qx.as_ptr(),
                qy.as_ptr(),
                zx.slot(),
                zy.slot(),
            )
        })?;
        let _zy = zy.take("zy")?;
        zx.take("zx")?
            .with_slice(|s| fixed_rev::<FIELD_LEN>(s, "Z.x"))
    }

    /// The library's public key check, DSTU 4145 §10.1: `Q ≠ O`, coordinates in the field, `Q` on the
    /// curve, `n · Q = O`. `ec_init_verify` and `ec_dh` run it on every point they receive; this
    /// exposes it on its own, as `ec_dh` with the scalar 1 and no cofactor, whose only effect on a
    /// valid point is that check. Fails with [`Error::InvalidPublicKey`].
    pub fn check_public_key(&self, q: &Point) -> Result<()> {
        let mut one = [0u8; SCALAR_LEN];
        one[0] = 1;
        self.multiply(&one, q).map(|_| ())
    }

    /// Plain scalar multiplication `k · Q` without the cofactor, both coordinates. The library checks
    /// `Q` as in [`Self::check_public_key`] first. Returns [`Error::Infinity`] when the product is the
    /// point at infinity, which the library reports as `RET_INVALID_PARAM`.
    pub fn multiply(&self, k: &PrivateKey, q: &Point) -> Result<Point> {
        const RET_INVALID_PARAM: i32 = sys::RET_INVALID_PARAM as i32;
        let k = secret_ba(k)?;
        let (qx, qy) = (Ba::from_slice(&rev(&q.x))?, Ba::from_slice(&rev(&q.y))?);
        let (mut zx, mut zy) = (Out::new(), Out::new());
        // SAFETY: as in `ecdh_cofactor`, with `with_cofactor = false`.
        let code = unsafe {
            sys::ec_dh(
                self.ctx,
                false,
                k.as_ptr(),
                qx.as_ptr(),
                qy.as_ptr(),
                zx.slot(),
                zy.slot(),
            )
        };
        if code == RET_INVALID_PARAM {
            return Err(Error::Infinity);
        }
        check(code)?;
        Ok(Point {
            x: zx
                .take("zx")?
                .with_slice(|s| fixed_rev::<FIELD_LEN>(s, "kQ.x"))?,
            y: zy
                .take("zy")?
                .with_slice(|s| fixed_rev::<FIELD_LEN>(s, "kQ.y"))?,
        })
    }
}

impl Drop for Curve257 {
    fn drop(&mut self) {
        // SAFETY: freed exactly once.
        unsafe { sys::ec_free(self.ctx) };
    }
}

/// A scalar reversed to big-endian in a library `ByteArray` (wiped when freed); the stack copy
/// used on the way is wiped here.
fn secret_ba(d: &PrivateKey) -> Result<Ba> {
    let mut be = *d;
    be.reverse();
    let ba = Ba::from_slice(&be);
    crate::ba::wipe(&mut be);
    ba
}

/// A big-endian value the library returned, as `N` bytes little-endian, without a heap copy: as
/// [`fixed`] over the reversed bytes.
fn fixed_rev<const N: usize>(be: &[u8], what: &'static str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    for (i, b) in be.iter().rev().enumerate() {
        match out.get_mut(i) {
            Some(o) => *o = *b,
            None if *b == 0 => {}
            None => {
                return Err(Error::BadLength {
                    what,
                    expected: N,
                    got: be.len(),
                })
            }
        }
    }
    Ok(out)
}

/// Reverses the byte order (little-endian <-> big-endian) of a public value.
fn rev(v: &[u8]) -> Vec<u8> {
    let mut out = v.to_vec();
    out.reverse();
    out
}

/// Normalises a little-endian value the library returned to exactly `N` bytes: shorter values are
/// zero-extended at the end, longer values may only carry zero bytes beyond `N`.
fn fixed<const N: usize>(v: &[u8], what: &'static str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    if v.len() <= N {
        out[..v.len()].copy_from_slice(v);
        return Ok(out);
    }
    if v[N..].iter().any(|&b| b != 0) {
        expect_len(what, N, v.len())?;
    }
    out.copy_from_slice(&v[..N]);
    Ok(out)
}
