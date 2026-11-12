//! DSTU 4145-2002 on the m = 257 polynomial-basis curve (`1.2.804.2.1.1.1.1.3.6.1.1.2.6`): key
//! generation, compressed points, signatures and cofactor Diffie-Hellman.
//!
//! All byte strings are little-endian, as the library produces them and as the national format requires.
//! Scalars (`d`, `r`, `s`) are 32 bytes; coordinates are 33 bytes (`⌈257/8⌉`); a compressed point is 33
//! bytes; a signature is `r ‖ s`, 64 bytes.

use crate::ba::{Ba, Out};
use crate::error::{check, expect_len, Error, Result};
use uapkic_sys as sys;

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

/// An affine point with both coordinates, as the library consumes it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Point {
    pub x: [u8; FIELD_LEN],
    pub y: [u8; FIELD_LEN],
}

/// The curve context. Not `Sync`: signing and verification set key state inside it.
pub struct Curve257 {
    ctx: *mut sys::EcCtx,
}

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
        fixed::<SCALAR_LEN>(
            &d.take("dstu4145_generate_privkey")?.to_vec(),
            "private key",
        )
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
        let d = Ba::from_slice(&rev(d))?;
        let h = Ba::from_slice(digest)?;
        let (mut r, mut s) = (Out::new(), Out::new());
        // SAFETY: the context is live and exclusively borrowed; `ec_init_sign` installs the key for the
        // following `dstu4145_sign`.
        unsafe {
            check(sys::ec_init_sign(self.ctx, d.as_ptr()))?;
            check(sys::dstu4145_sign(self.ctx, h.as_ptr(), r.slot(), s.slot()))?;
        }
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
        let d = Ba::from_slice(&rev(d))?;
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
        let zx_be = zx.take("zx")?.to_vec();
        fixed::<FIELD_LEN>(&rev(&zx_be), "Z.x")
    }
}

impl Drop for Curve257 {
    fn drop(&mut self) {
        // SAFETY: freed exactly once.
        unsafe { sys::ec_free(self.ctx) };
    }
}

/// Reverses the byte order (little-endian <-> big-endian).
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
