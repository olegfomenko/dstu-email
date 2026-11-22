//! The randomness combiner of `docs/spec_v0.1.md` 5.7: `random(n) = Token.Random(n) ⊕
//! Host_DRBG(n)`. The first half comes from the key backend, the second from the host generator, so
//! a weak token generator cannot lower the entropy of message ids, CEKs, IVs and UKMs below the
//! host's.

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::backend::KeyBackend;
use uapkic::drbg;

/// `n` bytes combined from `backend.random` and the host DRBG; wiped when dropped, since they
/// become CEKs and attachment keys.
pub fn combined(backend: &mut dyn KeyBackend, n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(backend.random(n)?);
    if out.len() != n {
        return Err(Error::BadLength {
            what: "backend randomness",
            expected: n,
            got: out.len(),
        });
    }
    let host = Zeroizing::new(drbg::random(n)?);
    for (o, h) in out.iter_mut().zip(host.iter()) {
        *o ^= h;
    }
    Ok(out)
}

/// Fixed-size variant of [`combined`].
pub fn combined_array<const N: usize>(backend: &mut dyn KeyBackend) -> Result<[u8; N]> {
    let v = combined(backend, N)?;
    let mut a = [0u8; N];
    a.copy_from_slice(&v);
    Ok(a)
}
