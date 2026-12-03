//! The building blocks of the protocol for the Kotlin apps, through UniFFI (feature `ffi`): the
//! key store (an encrypted file or a token) as an object, and the operations of 4, 5.3 to 5.8 and
//! the `MailApi` encodings as functions over bytes, text and Unix seconds. The apps put these in
//! order; nothing here decides a flow. Certificates, requests and CMS values cross as DER,
//! identifiers and points as bytes, and small records carry the few facts an app shows or stores.
//!
//! This module holds the error, the argument helpers and the clock; [`store`] the key store,
//! [`ca`] certificates and the CA, [`enrolment`] both sides of 5.3, [`mail`] 5.5 to 5.8.

pub mod ca;
pub mod enrolment;
pub mod mail;
pub mod store;

use der::asn1::OctetString;
use der::{Decode, Encode};
use zeroize::Zeroizing;

use crate::asn1::decode_strict;
use crate::cms::ContentInfo;
use crate::pki::cert::Certificate;
use crate::pki::enrolment::DAY_SECS;
use crate::time::{self, UnixSeconds};

/// What a call can fail with; the text is the protocol error's message.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    #[error("{0}")]
    Protocol(String),
    /// A value of the wrong length or form from the caller.
    #[error("{0}")]
    Argument(String),
    /// An enrolment refused (5.3.5, 5.3.7): a check the CA's review failed, or the CA's answer
    /// the user's app read. The text names the check and ends with the `failInfo` in parentheses,
    /// as RFC 5272 names it (`badIdentity`, `popFailed`, ...); `enrolment_status` gives it as a
    /// value.
    #[error("{0}")]
    Rejected(String),
}

impl From<crate::Error> for FfiError {
    fn from(e: crate::Error) -> FfiError {
        match e {
            crate::Error::Rejected { .. } => FfiError::Rejected(e.to_string()),
            _ => FfiError::Protocol(e.to_string()),
        }
    }
}

impl From<crate::api::Error> for FfiError {
    fn from(e: crate::api::Error) -> FfiError {
        FfiError::Protocol(e.to_string())
    }
}

impl From<der::Error> for FfiError {
    fn from(e: der::Error) -> FfiError {
        FfiError::Protocol(crate::Error::from(e).to_string())
    }
}

impl From<uapkic::Error> for FfiError {
    fn from(e: uapkic::Error) -> FfiError {
        FfiError::Protocol(crate::Error::from(e).to_string())
    }
}

type Res<T> = Result<T, FfiError>;

/// Bytes from the caller as an array of exactly `N`.
fn array<const N: usize>(bytes: &[u8], what: &str) -> Res<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| FfiError::Argument(format!("{what} must be {N} bytes")))
}

/// A secret from the caller as an array of exactly `N`: the code, `y`, a wrapping key. Both the
/// bytes passed and the copy are wiped when dropped.
fn secret<const N: usize>(bytes: Vec<u8>, what: &str) -> Res<Zeroizing<[u8; N]>> {
    let bytes = Zeroizing::new(bytes);
    Ok(Zeroizing::new(array(&bytes, what)?))
}

fn ids<const N: usize>(list: &[Vec<u8>], what: &str) -> Res<Vec<[u8; N]>> {
    list.iter().map(|b| array(b, what)).collect()
}

/// The bytes of each OCTET STRING, in order.
fn to_bytes_list(items: &[OctetString]) -> Vec<Vec<u8>> {
    items.iter().map(|u| u.as_bytes().to_vec()).collect()
}

/// A certificate from outside, in strict DER: the decoder accepts an encoded DEFAULT value, the
/// re-encoding drops it.
fn cert(der: &[u8]) -> Res<Certificate> {
    let c = Certificate::from_der(der)?;
    if c.to_der()? != der {
        return Err(FfiError::Protocol("certificate is not DER".into()));
    }
    Ok(c)
}

fn content_info(der: &[u8]) -> Res<ContentInfo> {
    Ok(decode_strict(der)?)
}

/// A certificate's validity window in Unix seconds.
#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct Validity {
    pub not_before: UnixSeconds,
    pub not_after: UnixSeconds,
}

/// A validity window from an hour ago (clock skew) lasting `days`.
#[uniffi::export]
pub fn validity_for_days(days: u32) -> Validity {
    let now = time::now();
    Validity {
        not_before: now.saturating_sub(3600),
        not_after: now + UnixSeconds::from(days) * DAY_SECS,
    }
}

/// Unix seconds now, the clock every time value here is compared with.
#[uniffi::export]
pub fn now_seconds() -> UnixSeconds {
    time::now()
}
