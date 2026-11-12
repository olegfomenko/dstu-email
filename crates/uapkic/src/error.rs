use std::fmt;

/// An error code returned by `uapkic` (`RET_*` in `uapkic-errors.h`), or a failure of this wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The library returned a non-zero code.
    Lib(i32),
    /// A signature or MAC did not verify (`RET_VERIFY_FAILED`, `RET_INVALID_MAC`).
    VerifyFailed,
    /// An argument had the wrong length for the algorithm.
    BadLength {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    /// The library returned a null pointer where a value was expected.
    Null(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Lib(code) => write!(f, "uapkic error {code}"),
            Error::VerifyFailed => write!(f, "verification failed"),
            Error::BadLength {
                what,
                expected,
                got,
            } => {
                write!(f, "{what}: expected {expected} bytes, got {got}")
            }
            Error::Null(what) => write!(f, "uapkic returned null for {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// Maps a `uapkic` return code to a `Result`.
pub(crate) fn check(code: i32) -> Result<()> {
    const RET_OK: i32 = uapkic_sys::RET_OK as i32;
    const RET_VERIFY_FAILED: i32 = uapkic_sys::RET_VERIFY_FAILED as i32;
    const RET_INVALID_MAC: i32 = uapkic_sys::RET_INVALID_MAC as i32;
    match code {
        RET_OK => Ok(()),
        RET_VERIFY_FAILED | RET_INVALID_MAC => Err(Error::VerifyFailed),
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
