use thiserror::Error;

/// An error code returned by `uapkic` (`RET_*` in `uapkic-errors.h`), or a failure of this wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    /// The library returned a non-zero code.
    #[error("uapkic error {0}")]
    Lib(i32),
    /// A signature or MAC did not verify (`RET_VERIFY_FAILED`, `RET_INVALID_MAC`).
    #[error("verification failed")]
    VerifyFailed,
    /// An argument had the wrong length for the algorithm.
    #[error("{what}: expected {expected} bytes, got {got}")]
    BadLength {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    /// A passphrase holds a NUL character, which the library's C string cannot carry.
    #[error("the passphrase holds a NUL character")]
    Passphrase,
    /// The library returned a null pointer where a value was expected.
    #[error("uapkic returned null for {0}")]
    Null(&'static str),
    /// A point operation produced the point at infinity.
    #[error("point at infinity")]
    Infinity,
    /// A public point failed the library's DSTU 4145 §10.1 check (`RET_INVALID_PUBLIC_KEY`): not a
    /// field element, not on the curve, or `n · Q` is not the point at infinity.
    #[error("invalid public key")]
    InvalidPublicKey,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Maps a `uapkic` return code to a `Result`.
pub(crate) fn check(code: i32) -> Result<()> {
    const RET_OK: i32 = crate::sys::RET_OK as i32;
    const RET_VERIFY_FAILED: i32 = crate::sys::RET_VERIFY_FAILED as i32;
    const RET_INVALID_MAC: i32 = crate::sys::RET_INVALID_MAC as i32;
    const RET_INVALID_PUBLIC_KEY: i32 = crate::sys::RET_INVALID_PUBLIC_KEY as i32;
    match code {
        RET_OK => Ok(()),
        RET_VERIFY_FAILED | RET_INVALID_MAC => Err(Error::VerifyFailed),
        RET_INVALID_PUBLIC_KEY => Err(Error::InvalidPublicKey),
        other => Err(Error::Lib(other)),
    }
}

pub(crate) fn expect_len(what: &'static str, expected: usize, got: usize) -> Result<()> {
    if expected == got {
        Ok(())
    } else {
        Err(Error::BadLength {
            what,
            expected,
            got,
        })
    }
}
