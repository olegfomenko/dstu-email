//! The request and response types of every operation, in the order of the API document. Field
//! names follow the module; constructors take the protocol's fixed-size identifiers, and `check`
//! functions enforce the field rules the document lists under *Failures* that need no server state.

use der::asn1::{GeneralizedTime, OctetString};
use der::Sequence;
pub use x509_cert::crl::CertificateList;

use crate::asn1::{self, fixed, fixed_all};
use crate::auth::{Challenge, SessionToken};
use crate::cms::ContentInfo;
pub use crate::cms::EnvelopedData;
use crate::keys::{BlobId, MessageId, UserId};
use crate::message::outer::CheckedHeader;
pub use crate::message::outer::OuterEnvelope;
use crate::pki::algs;
use crate::pki::cert::Certificate;
use crate::pki::enrolment::EnrolmentId;
pub use crate::pki::enrolment::Invite;
use crate::time::UnixSeconds;

use super::error::{Error, Result};

fn octets(bytes: &[u8]) -> Result<OctetString> {
    Ok(OctetString::new(bytes)?)
}

fn time(t: UnixSeconds) -> Result<GeneralizedTime> {
    Ok(crate::time::generalized(t)?)
}

/// `Err(Error::Rejected(what))` unless `cond`.
fn rule(cond: bool, what: &'static str) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(Error::Rejected(what))
    }
}

// ---- Get challenge ----

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct GetChallengeRequest {
    pub user_id: OctetString,
}

impl GetChallengeRequest {
    pub fn new(user_id: &UserId) -> Result<Self> {
        Ok(GetChallengeRequest {
            user_id: octets(user_id)?,
        })
    }
    pub fn user_id(&self) -> Result<UserId> {
        Ok(fixed(&self.user_id, "userId length")?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct GetChallengeResponse {
    pub server_id: String,
    pub nonce: OctetString,
    pub issued_at: GeneralizedTime,
}

impl GetChallengeResponse {
    pub fn new(server_id: &str, nonce: &[u8; 32], issued_at: UnixSeconds) -> Result<Self> {
        Ok(GetChallengeResponse {
            server_id: server_id.to_owned(),
            nonce: octets(nonce)?,
            issued_at: time(issued_at)?,
        })
    }
    /// The challenge the client answers (5.5).
    pub fn challenge(&self) -> Result<Challenge> {
        Ok(Challenge {
            server_id: self.server_id.clone(),
            nonce: fixed(&self.nonce, "nonce length")?,
            issued_at: crate::time::from_generalized(&self.issued_at),
        })
    }
}

// ---- Submit auth response ----

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct AuthenticateRequest {
    pub nonce: OctetString,
    pub signature: OctetString,
}

impl AuthenticateRequest {
    pub fn new(nonce: &[u8; 32], signature: &[u8; 64]) -> Result<Self> {
        Ok(AuthenticateRequest {
            nonce: octets(nonce)?,
            signature: octets(signature)?,
        })
    }
    pub fn nonce(&self) -> Result<[u8; 32]> {
        Ok(fixed(&self.nonce, "nonce length")?)
    }
    pub fn signature(&self) -> Result<[u8; 64]> {
        Ok(fixed(&self.signature, "signature length")?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct AuthenticateResponse {
    pub session_token: SessionToken,
    pub server_time: GeneralizedTime,
}

impl AuthenticateResponse {
    pub fn new(session_token: SessionToken, server_time: UnixSeconds) -> Result<Self> {
        Ok(AuthenticateResponse {
            session_token,
            server_time: time(server_time)?,
        })
    }
}

// ---- Logout ----

/// `LogoutRequest ::= NULL`: the session is the one of the token.
pub type LogoutRequest = der::asn1::Null;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct LogoutResponse {
    pub ended_at: GeneralizedTime,
}

impl LogoutResponse {
    pub fn new(ended_at: UnixSeconds) -> Result<Self> {
        Ok(LogoutResponse {
            ended_at: time(ended_at)?,
        })
    }
}

// ---- Lookup certificates ----

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct LookupCertificatesRequest {
    pub user_ids: Vec<OctetString>,
}

impl LookupCertificatesRequest {
    pub fn new(user_ids: &[UserId]) -> Result<Self> {
        let r = LookupCertificatesRequest {
            user_ids: asn1::octets(user_ids)?,
        };
        r.check()?;
        Ok(r)
    }
    /// 1 to 64 identifiers of 32 bytes, no repeats.
    pub fn check(&self) -> Result<Vec<UserId>> {
        rule(
            (1..=super::MAX_RECIPIENTS).contains(&self.user_ids.len()),
            "userIds count",
        )?;
        rule(asn1::distinct(&self.user_ids), "userIds repeated")?;
        Ok(fixed_all(&self.user_ids, "userId length")?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct LookupCertificatesResponse {
    pub found: Vec<UserCertificates>,
}

/// A user's pair as the directory lists it.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct UserCertificates {
    pub cert_sig: Certificate,
    pub cert_enc: Certificate,
}

// ---- Submit message ----

pub type SubmitMessageRequest = OuterEnvelope;

/// The field rules of *Submit message* the server checks before anything else: `version`,
/// `suiteId`, the content type, one well-formed `EnvelopedData` of a `SignedData` (check 1 of
/// 5.8.1), `recipients` (1 to 64, no repeats) and `blobIds` (at most 32, no repeats). Returns the
/// decoded envelope with the header values.
pub fn check_submit_message(envelope: &OuterEnvelope) -> Result<(CheckedHeader, EnvelopedData)> {
    let checked = envelope.header.check()?;
    let enveloped = envelope.enveloped_data()?;
    enveloped.check(algs::ID_SIGNED_DATA)?;
    rule(
        checked.recipients.len() <= super::MAX_RECIPIENTS,
        "recipients count",
    )?;
    rule(
        checked.blob_ids.len() <= super::MAX_BLOB_IDS,
        "blobIds count",
    )?;
    rule(asn1::distinct(&checked.recipients), "recipients repeated")?;
    rule(asn1::distinct(&checked.blob_ids), "blobIds repeated")?;
    Ok((checked, enveloped))
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SubmitMessageResponse {
    pub message_id: OctetString,
    pub submitted_at: GeneralizedTime,
}

impl SubmitMessageResponse {
    pub fn new(message_id: &MessageId, submitted_at: UnixSeconds) -> Result<Self> {
        Ok(SubmitMessageResponse {
            message_id: octets(message_id)?,
            submitted_at: time(submitted_at)?,
        })
    }
}

// ---- Upload blob ----

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct UploadBlobResponse {
    pub blob_id: OctetString,
    pub size: u64,
}

impl UploadBlobResponse {
    pub fn new(blob_id: &BlobId, size: u64) -> Result<Self> {
        Ok(UploadBlobResponse {
            blob_id: octets(blob_id)?,
            size,
        })
    }
}

// ---- List new messages ----

/// `MailboxCursor ::= INTEGER (0..MAX)`; 0 is "from the oldest stored message".
pub type MailboxCursor = u64;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ListMessagesRequest {
    pub cursor: MailboxCursor,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ListMessagesResponse {
    pub messages: Vec<MailboxEntry>,
    pub cursor: MailboxCursor,
    pub more: bool,
}

impl ListMessagesResponse {
    /// At most 100 entries (transport rule 9).
    pub fn check(&self) -> Result<()> {
        rule(
            self.messages.len() <= super::MAX_LIST_ENTRIES,
            "messages count",
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct MailboxEntry {
    pub message_id: OctetString,
    pub submitted_at: GeneralizedTime,
}

impl MailboxEntry {
    pub fn new(message_id: &MessageId, submitted_at: UnixSeconds) -> Result<Self> {
        Ok(MailboxEntry {
            message_id: octets(message_id)?,
            submitted_at: time(submitted_at)?,
        })
    }
}

// ---- Fetch message, fetch blob ----

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct FetchMessageRequest {
    pub message_id: OctetString,
}

impl FetchMessageRequest {
    pub fn new(message_id: &MessageId) -> Result<Self> {
        Ok(FetchMessageRequest {
            message_id: octets(message_id)?,
        })
    }
    pub fn message_id(&self) -> Result<MessageId> {
        Ok(fixed(&self.message_id, "messageId length")?)
    }
}

pub type FetchMessageResponse = OuterEnvelope;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct FetchBlobRequest {
    pub blob_id: OctetString,
}

impl FetchBlobRequest {
    pub fn new(blob_id: &BlobId) -> Result<Self> {
        Ok(FetchBlobRequest {
            blob_id: octets(blob_id)?,
        })
    }
    pub fn blob_id(&self) -> Result<BlobId> {
        Ok(fixed(&self.blob_id, "blobId length")?)
    }
}

// ---- Enrolment (protocol 5.3) ----

pub type RegisterInviteRequest = Invite;
pub type RegisterInviteResponse = EnrolmentAck;

/// The body of the four operations that store a CMC message: *Submit certification requests*,
/// *Submit decrypted challenge*, *CA answer certification requests*, *CA answer decrypted
/// challenge*.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EnrolmentMessage {
    pub enrolment_id: OctetString,
    pub message: ContentInfo,
}

impl EnrolmentMessage {
    pub fn new(id: &EnrolmentId, message: ContentInfo) -> Result<Self> {
        Ok(EnrolmentMessage {
            enrolment_id: octets(id)?,
            message,
        })
    }

    pub fn enrolment_id(&self) -> Result<EnrolmentId> {
        Ok(fixed(&self.enrolment_id, "enrolmentId length")?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EnrolmentAck {
    pub enrolment_id: OctetString,
}

impl EnrolmentAck {
    pub fn new(id: &EnrolmentId) -> Result<Self> {
        Ok(EnrolmentAck {
            enrolment_id: octets(id)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct FetchEnrolmentsRequest {
    pub enrolment_ids: Vec<OctetString>,
}

impl FetchEnrolmentsRequest {
    pub fn new(ids: &[EnrolmentId]) -> Result<Self> {
        Ok(FetchEnrolmentsRequest {
            enrolment_ids: asn1::octets(ids)?,
        })
    }

    /// 1 to 100 IDs of 16 bytes, no repeats.
    pub fn check(&self) -> Result<Vec<EnrolmentId>> {
        let n = self.enrolment_ids.len();
        rule(
            (1..=super::MAX_FETCH_ENROLMENTS).contains(&n),
            "enrolmentIds count",
        )?;
        rule(asn1::distinct(&self.enrolment_ids), "enrolmentIds repeated")?;
        Ok(fixed_all(&self.enrolment_ids, "enrolmentId length")?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct FetchEnrolmentsResponse {
    pub found: Vec<Enrolment>,
}

/// An enrolment as stored: the invitation and the CMC messages so far, in order.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Enrolment {
    pub invite: Invite,
    pub messages: Vec<ContentInfo>,
}

// ---- CA uploads ----

pub type UploadCertificatesRequest = UserCertificates;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct UploadCertificatesResponse {
    pub user_id: OctetString,
}

impl UploadCertificatesResponse {
    pub fn new(user_id: &UserId) -> Result<Self> {
        Ok(UploadCertificatesResponse {
            user_id: octets(user_id)?,
        })
    }
}

pub type UploadCrlRequest = CertificateList;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct UploadCrlResponse {
    pub crl_number: u64,
    pub removed: Vec<OctetString>,
}

impl UploadCrlResponse {
    pub fn new(crl_number: u64, removed: &[UserId]) -> Result<Self> {
        Ok(UploadCrlResponse {
            crl_number,
            removed: asn1::octets(removed)?,
        })
    }
}
