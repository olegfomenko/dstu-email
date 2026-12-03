use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// A DER encoding or decoding failure, including a structure that does not match the declared
    /// shape.
    #[error("der: {0}")]
    Der(#[from] der::Error),
    /// A field has a value the profile does not allow; the text names the field and the rule.
    #[error("profile: {0}")]
    Profile(&'static str),
    /// A signature did not verify.
    #[error("signature invalid")]
    Signature,
    /// A received public point failed validation (5.11); the reason says which check.
    #[error("invalid public point: {0}")]
    InvalidPoint(PointRejection),
    /// No persistent key under the identifier.
    #[error("no key under this identifier")]
    UnknownKey,
    /// Wrong length of an argument or of a value a backend returned.
    #[error("{what}: expected {expected} bytes, got {got}")]
    BadLength {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    /// The embedding application's secret store failed; the text is the store's own message.
    #[error("secret store: {0}")]
    Storage(String),
    /// A primitive failed.
    #[error("primitive: {0}")]
    Primitive(#[from] uapkic::Error),
    /// The recipient's own entry is missing from `recipientEncryptedKeys`.
    #[error("no recipient entry for this key")]
    NotARecipient,
    /// A time value is outside what the encoding can represent.
    #[error("time out of range")]
    Time,
    #[error("token: {0}")]
    Token(#[from] cryptoki::error::Error),
    /// An enrolment refused (5.3.5, 5.3.7): by the CA on review, with the `failInfo` it answers
    /// with, or as the CA's answer the user's app read.
    #[error("{why} ({info})")]
    Rejected {
        info: crate::pki::enrolment::FailInfo,
        why: &'static str,
    },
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

/// `Err(Error::Profile(what))` unless `cond`.
pub(crate) fn require(cond: bool, what: &'static str) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(Error::Profile(what))
    }
}
