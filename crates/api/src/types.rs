//! The request and response types of every operation, in the order of the API document. Field
//! names follow the module; constructors take the protocol's fixed-size identifiers, and `check`
//! functions enforce the field rules the document lists under *Failures* that need no server state.

use std::collections::HashSet;

use der::asn1::{GeneralizedTime, OctetString};
use der::Sequence;
pub use x509_cert::crl::CertificateList;

use protocol::auth::SessionToken;
use protocol::cert::Certificate;
pub use protocol::cms::EnvelopedData;
use protocol::keys::{self, BlobId, MessageId, UserId};
pub use protocol::outer::OuterEnvelope;
use protocol::time::UnixSeconds;

use crate::error::{Error, Result};
use crate::limits;

fn octets(bytes: &[u8]) -> Result<OctetString> {
    Ok(OctetString::new(bytes)?)
}

fn time(t: UnixSeconds) -> Result<GeneralizedTime> {
    Ok(protocol::time::generalized(t)?)
}

/// `Err(Error::Rejected(what))` unless `cond`.
fn rule(cond: bool, what: &'static str) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(Error::Rejected(what))
    }
}

fn no_repeats(ids: &[OctetString], what: &'static str) -> Result<()> {
    let mut seen = HashSet::with_capacity(ids.len());
    rule(ids.iter().all(|id| seen.insert(id.as_bytes())), what)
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
        Ok(keys::fixed(&self.user_id, "userId length")?)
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
    pub fn challenge(&self) -> Result<protocol::auth::Challenge> {
        Ok(protocol::auth::Challenge {
            server_id: self.server_id.clone(),
            nonce: keys::fixed(&self.nonce, "nonce length")?,
            issued_at: protocol::time::from_generalized(&self.issued_at),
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
        Ok(keys::fixed(&self.nonce, "nonce length")?)
    }
    pub fn signature(&self) -> Result<[u8; 64]> {
        Ok(keys::fixed(&self.signature, "signature length")?)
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

// ---- Lookup certificates ----

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct LookupCertificatesRequest {
    pub user_ids: Vec<OctetString>,
}

impl LookupCertificatesRequest {
    pub fn new(user_ids: &[UserId]) -> Result<Self> {
        let r = LookupCertificatesRequest {
            user_ids: user_ids.iter().map(|u| octets(u)).collect::<Result<_>>()?,
        };
        r.check()?;
        Ok(r)
    }
    /// 1 to 64 identifiers of 32 bytes, no repeats.
    pub fn check(&self) -> Result<Vec<UserId>> {
        rule(
            (1..=limits::MAX_RECIPIENTS).contains(&self.user_ids.len()),
            "userIds count",
        )?;
        no_repeats(&self.user_ids, "userIds repeated")?;
        Ok(self
            .user_ids
            .iter()
            .map(|u| keys::fixed(u, "userId length"))
            .collect::<protocol::Result<_>>()?)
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
pub fn check_submit_message(
    envelope: &OuterEnvelope,
) -> Result<(protocol::outer::Checked, EnvelopedData)> {
    let checked = envelope.header.check()?;
    let enveloped = envelope.enveloped_data()?;
    enveloped.check(protocol::oid::ID_SIGNED_DATA)?;
    rule(
        checked.recipients.len() <= limits::MAX_RECIPIENTS,
        "recipients count",
    )?;
    rule(
        checked.blob_ids.len() <= limits::MAX_BLOB_IDS,
        "blobIds count",
    )?;
    no_repeats(&envelope.header.recipients, "recipients repeated")?;
    no_repeats(&envelope.header.blob_ids, "blobIds repeated")?;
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
            self.messages.len() <= limits::MAX_LIST_ENTRIES,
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
        Ok(keys::fixed(&self.message_id, "messageId length")?)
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
        Ok(keys::fixed(&self.blob_id, "blobId length")?)
    }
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
            removed: removed.iter().map(|u| octets(u)).collect::<Result<_>>()?,
        })
    }
}
