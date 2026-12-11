//! `ApiError` and `ApiErrorReason` (the errors block of the module), with the status each reason
//! maps to (transport rule 7).

use der::asn1::OctetString;
use der::{Enumerated, Sequence};
use thiserror::Error as ThisError;

use crate::asn1;
use crate::keys::{BlobId, UserId};

/// `ApiErrorReason ::= ENUMERATED { ... }`, each value tied to one HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enumerated)]
#[asn1(type = "ENUMERATED")]
#[repr(u8)]
pub enum ApiErrorReason {
    /// 400: malformed request: transport rules, DER, version, field rules.
    Rejected = 1,
    /// 400: certificate, CRL or CA-signed structure fails profile, signature or time.
    Invalid = 2,
    /// 401: session token missing, malformed, wrong mac or context, or expired, or its session
    /// ended (5.5.1).
    SessionInvalid = 3,
    /// 401: nonce not issued, already used, or older than 60 s.
    ChallengeInvalid = 4,
    /// 401: `Cert_sig` fails validation or the `AuthTBS` signature is invalid.
    AuthenticationFailed = 5,
    /// 403: the caller's `Cert_sig` is not in the directory.
    SenderRevoked = 6,
    /// 403: the caller is not in `OuterHeader.recipients`.
    NotRecipient = 7,
    /// 404: no such path, message, blob or invitation, or the invitation expired.
    NotFound = 8,
    /// 404: a recipient is not in the directory; see `userIds`.
    RecipientUnknown = 9,
    /// 404: `blobId` is not declared by an unexpired message of the caller; see `blobIds`.
    BlobUnknown = 10,
    /// 409: `messageId`, `blobId`, `UserID` or `enrolmentId` taken, or an enrolment message out of
    /// turn.
    Duplicate = 11,
    /// 409: certificate or `UserID` was removed by a CRL.
    CertificateRevoked = 12,
    /// 409: `cRLNumber` not greater than the last applied.
    StaleCrl = 13,
    /// 503: the server cannot answer now; retry later.
    UnknownStatus = 14,
    /// 403: the caller's stored messages and blobs would exceed the quota (transport rule 10).
    QuotaExceeded = 15,
    /// 403: the `UserID` is in cooldown after repeated failed authentications (5.5.2).
    AuthCooldown = 16,
    /// 403: the user is disabled after `T_inactive` without authentication (4.6).
    UserInactive = 17,
}

impl ApiErrorReason {
    /// The one HTTP status of this reason.
    pub fn status(self) -> u16 {
        use ApiErrorReason::*;
        match self {
            Rejected | Invalid => 400,
            SessionInvalid | ChallengeInvalid | AuthenticationFailed => 401,
            SenderRevoked | NotRecipient | QuotaExceeded | AuthCooldown | UserInactive => 403,
            NotFound | RecipientUnknown | BlobUnknown => 404,
            Duplicate | CertificateRevoked | StaleCrl => 409,
            UnknownStatus => 503,
        }
    }
}

/// `ApiError`, the body of every non-200 response.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ApiError {
    pub reason: ApiErrorReason,
    /// `recipientUnknown`: those recipients; otherwise empty.
    pub user_ids: Vec<OctetString>,
    /// `blobUnknown`: that blob; otherwise empty.
    pub blob_ids: Vec<OctetString>,
}

impl ApiError {
    pub fn new(reason: ApiErrorReason) -> ApiError {
        ApiError {
            reason,
            user_ids: Vec::new(),
            blob_ids: Vec::new(),
        }
    }

    /// `404 recipientUnknown` naming the recipients.
    pub fn recipient_unknown(user_ids: &[UserId]) -> Result<ApiError> {
        Ok(ApiError {
            reason: ApiErrorReason::RecipientUnknown,
            user_ids: asn1::octets(user_ids)?,
            blob_ids: Vec::new(),
        })
    }

    /// `404 blobUnknown` naming the blob.
    pub fn blob_unknown(blob_id: &BlobId) -> Result<ApiError> {
        Ok(ApiError {
            reason: ApiErrorReason::BlobUnknown,
            user_ids: Vec::new(),
            blob_ids: vec![OctetString::new(blob_id.as_slice())?],
        })
    }

    pub fn status(&self) -> u16 {
        self.reason.status()
    }
}

/// Errors of this crate: encoding, and requests that break a field rule of the API before any
/// protocol check runs.
#[derive(Debug, ThisError)]
pub enum Error {
    #[error("der: {0}")]
    Der(#[from] der::Error),
    #[error("protocol: {0}")]
    Protocol(#[from] crate::Error),
    /// A request violates a rule of the API document; the text names it. The matching answer is
    /// `400 rejected`.
    #[error("rejected: {0}")]
    Rejected(&'static str),
    /// A bearer header is not `Bearer <base64url>`; the matching answer is `401 sessionInvalid`.
    #[error("bearer token malformed")]
    Bearer,
}

pub type Result<T> = std::result::Result<T, Error>;
