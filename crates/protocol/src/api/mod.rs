//! The `MailApi` module of `docs/server-api.md`, API v1: the DER request, response and error types
//! of every operation ([`types`], [`ApiError`]), the operation table with method, path and caller,
//! the transport constants and limits, and the bearer encoding of the session token. No I/O: the
//! server and the clients put these on the wire.

mod error;
pub mod types;

use crate::auth::SessionToken;
use base64ct::{Base64UrlUnpadded, Encoding};
use der::{Decode, Encode};

pub use self::error::{ApiError, ApiErrorReason, Error, Result};

/// Media type of every DER body (transport rule 4).
pub const DER_MEDIA_TYPE: &str = "application/x-der";
/// Media type of blob bodies (transport rule 4).
pub const BLOB_MEDIA_TYPE: &str = "application/octet-stream";

// ---- The fixed limits of API v1 (transport rules 9 and 10) ----

/// What one user may keep stored at once: bodies of submitted messages and uploaded blobs.
pub const USER_QUOTA: u64 = 1 << 30;
/// Operations without a session per client IP address per minute.
pub const ANONYMOUS_PER_MINUTE: u32 = 60;

/// DER body of *Submit message*.
pub const MAX_SUBMIT_MESSAGE_BODY: usize = 1 << 20;
/// DER body of *CA upload CRL*, which is complete with every revocation so far.
pub const MAX_CRL_BODY: usize = 4 << 20;
/// Every other DER request body.
pub const MAX_DER_BODY: usize = 64 << 10;
/// DER body of *CA register invitation* and of the four operations that store a CMC message, so
/// that a *Fetch enrolments* answer stays within a few MiB.
pub const MAX_ENROLMENT_BODY: usize = 8 << 10;
/// A blob.
pub const MAX_BLOB: usize = 64 << 20;
/// `OuterHeader.recipients`, and so the `UserID`s per *Lookup certificates*.
pub const MAX_RECIPIENTS: usize = 64;
/// `OuterHeader.blobIds`.
pub const MAX_BLOB_IDS: usize = 32;
/// Entries per *List new messages* response.
pub const MAX_LIST_ENTRIES: usize = 100;
/// Enrolment IDs per *Fetch enrolments* request.
pub const MAX_FETCH_ENROLMENTS: usize = 100;

// ---- The operations table: method, path, caller and body kinds under `/v1` ----

/// Who may call an operation and what it carries (transport rules 5 and 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// Any client, no session token.
    Anyone,
    /// A user with `Authorization: Bearer <token>`.
    Session,
    /// The CA, no session; the content is signed by the CA key.
    Ca,
}

/// What a request or response body is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    /// One DER value, `application/x-der`.
    Der,
    /// Blob bytes, `application/octet-stream`.
    Blob,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
    GetChallenge,
    SubmitAuthResponse,
    Logout,
    LookupCertificates,
    SubmitMessage,
    UploadBlob,
    ListMessages,
    FetchMessage,
    FetchBlob,
    RegisterInvite,
    SubmitCertificationRequests,
    SubmitDecryptedChallenge,
    FetchEnrolments,
    AnswerCertificationRequests,
    AnswerDecryptedChallenge,
    UploadCertificates,
    UploadCrl,
}

impl Endpoint {
    pub const ALL: [Endpoint; 17] = [
        Endpoint::GetChallenge,
        Endpoint::SubmitAuthResponse,
        Endpoint::Logout,
        Endpoint::LookupCertificates,
        Endpoint::SubmitMessage,
        Endpoint::UploadBlob,
        Endpoint::ListMessages,
        Endpoint::FetchMessage,
        Endpoint::FetchBlob,
        Endpoint::RegisterInvite,
        Endpoint::SubmitCertificationRequests,
        Endpoint::SubmitDecryptedChallenge,
        Endpoint::FetchEnrolments,
        Endpoint::AnswerCertificationRequests,
        Endpoint::AnswerDecryptedChallenge,
        Endpoint::UploadCertificates,
        Endpoint::UploadCrl,
    ];

    pub fn method(self) -> &'static str {
        match self {
            Endpoint::UploadBlob => "PUT",
            _ => "POST",
        }
    }

    /// The fixed path; *Upload blob* has the blob id in it, see [`Endpoint::upload_blob_path`].
    pub fn path(self) -> &'static str {
        match self {
            Endpoint::GetChallenge => "/v1/auth/challenge",
            Endpoint::SubmitAuthResponse => "/v1/auth/response",
            Endpoint::Logout => "/v1/auth/logout",
            Endpoint::LookupCertificates => "/v1/certificates/lookup",
            Endpoint::SubmitMessage => "/v1/messages",
            Endpoint::UploadBlob => "/v1/blobs/{blobId}",
            Endpoint::ListMessages => "/v1/messages/list",
            Endpoint::FetchMessage => "/v1/messages/fetch",
            Endpoint::FetchBlob => "/v1/blobs/fetch",
            Endpoint::RegisterInvite => "/v1/invites",
            Endpoint::SubmitCertificationRequests => "/v1/enrolment/request",
            Endpoint::SubmitDecryptedChallenge => "/v1/enrolment/pop",
            Endpoint::FetchEnrolments => "/v1/enrolment/fetch",
            Endpoint::AnswerCertificationRequests => "/v1/enrolment/challenge",
            Endpoint::AnswerDecryptedChallenge => "/v1/enrolment/result",
            Endpoint::UploadCertificates => "/v1/certificates",
            Endpoint::UploadCrl => "/v1/crl",
        }
    }

    /// `/v1/blobs/<blobId as 32 lowercase hex digits>`.
    pub fn upload_blob_path(blob_id: &crate::keys::BlobId) -> String {
        let mut s = String::with_capacity(10 + 32);
        s.push_str("/v1/blobs/");
        for b in blob_id {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// The blob id of an *Upload blob* path, if it is one.
    pub fn parse_upload_blob_path(path: &str) -> Option<crate::keys::BlobId> {
        let hex = path.strip_prefix("/v1/blobs/")?;
        if hex.len() != 32
            || !hex
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return None;
        }
        let mut id = [0u8; 16];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            id[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some(id)
    }

    pub fn caller(self) -> Caller {
        match self {
            Endpoint::GetChallenge
            | Endpoint::SubmitAuthResponse
            | Endpoint::SubmitCertificationRequests
            | Endpoint::SubmitDecryptedChallenge
            | Endpoint::FetchEnrolments => Caller::Anyone,
            Endpoint::RegisterInvite
            | Endpoint::AnswerCertificationRequests
            | Endpoint::AnswerDecryptedChallenge
            | Endpoint::UploadCertificates
            | Endpoint::UploadCrl => Caller::Ca,
            _ => Caller::Session,
        }
    }

    pub fn request_body(self) -> BodyKind {
        match self {
            Endpoint::UploadBlob => BodyKind::Blob,
            _ => BodyKind::Der,
        }
    }

    pub fn response_body(self) -> BodyKind {
        match self {
            Endpoint::FetchBlob => BodyKind::Blob,
            _ => BodyKind::Der,
        }
    }

    /// The largest request body the server reads for this operation (transport rule 9).
    pub fn max_request_body(self) -> usize {
        match self {
            Endpoint::SubmitMessage => self::MAX_SUBMIT_MESSAGE_BODY,
            Endpoint::UploadBlob => self::MAX_BLOB,
            Endpoint::UploadCrl => self::MAX_CRL_BODY,
            Endpoint::RegisterInvite
            | Endpoint::SubmitCertificationRequests
            | Endpoint::SubmitDecryptedChallenge
            | Endpoint::AnswerCertificationRequests
            | Endpoint::AnswerDecryptedChallenge => self::MAX_ENROLMENT_BODY,
            _ => self::MAX_DER_BODY,
        }
    }
}

// ---- Bearer: `base64url(DER(SessionToken))`, RFC 4648 §5 unpadded (transport rule 5) ----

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
