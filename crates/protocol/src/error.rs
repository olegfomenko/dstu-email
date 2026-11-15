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
    /// A key operation failed.
    #[error("crypto: {0}")]
    Crypto(#[from] crypto::Error),
    /// A primitive failed.
    #[error("primitive: {0}")]
    Primitive(#[from] uapkic::Error),
    /// The recipient's own entry is missing from `recipientEncryptedKeys`.
    #[error("no recipient entry for this key")]
    NotARecipient,
    /// A time value is outside what the encoding can represent.
    #[error("time out of range")]
    Time,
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
