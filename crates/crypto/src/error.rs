use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    /// A primitive failed.
    #[error("primitive: {0}")]
    Primitive(#[from] uapkic::Error),
    /// A received public point failed validation (5.11); the reason says which check.
    #[error("invalid public point: {0}")]
    InvalidPoint(PointRejection),
    /// No persistent key under the identifier.
    #[error("no key under this identifier")]
    UnknownKey,
    /// Wrong length of an argument.
    #[error("{what}: expected {expected} bytes, got {got}")]
    BadLength {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    /// The embedding application's secret store failed; the text is the store's own message.
    #[error("secret store: {0}")]
    Storage(String),
}

/// Why a point was rejected, in the order the checks of 5.11 run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PointRejection {
    /// Bits above 256 set: not a field element.
    #[error("coordinate is not a field element")]
    NotInField,
    /// The 33 bytes do not decompress to a point on the curve.
    #[error("not on the curve")]
    NotOnCurve,
    /// `x = 0`: the point of order 2, or the encoding of infinity.
    #[error("point at infinity or of order 2")]
    Infinity,
    /// `n · P` is not the point at infinity: a component in the subgroup of order `h = 4`.
    #[error("point has a small-subgroup component")]
    SmallSubgroup,
}

pub type Result<T> = std::result::Result<T, Error>;
