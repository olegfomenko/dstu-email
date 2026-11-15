//! `Authorization: Bearer base64url(DER(SessionToken))`, RFC 4648 §5 without padding (transport
//! rule 5). The encoding is RustCrypto's `base64ct` with its unpadded URL alphabet, which refuses
//! padding, foreign characters and non-zero trailing bits.

use base64ct::{Base64UrlUnpadded, Encoding};
use der::{Decode, Encode};
use protocol::auth::SessionToken;

use crate::error::{Error, Result};

/// The value of the `Authorization` header for a token.
pub fn header_value(token: &SessionToken) -> Result<String> {
    Ok(format!(
        "Bearer {}",
        Base64UrlUnpadded::encode_string(&token.to_der()?)
    ))
}

/// The token in an `Authorization` header value; any deviation is [`Error::Bearer`], which the
/// server answers with `401 sessionInvalid`. The token's `mac`, `context` and `expiresAt` are then
/// checked with `SessionToken::verify`.
pub fn parse_header_value(value: &str) -> Result<SessionToken> {
    let text = value.strip_prefix("Bearer ").ok_or(Error::Bearer)?;
    let der = Base64UrlUnpadded::decode_vec(text).map_err(|_| Error::Bearer)?;
    SessionToken::from_der(&der).map_err(|_| Error::Bearer)
}
