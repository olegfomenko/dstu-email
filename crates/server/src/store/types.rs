//! The entities of the store: what the handlers hand in and the rows the statements return.

use der::Error as DerError;
use protocol::keys::{BlobId, MessageId, UserId};
use protocol::pki::cert::Certificate;
use protocol::time::{UnixSeconds, SKEW_SECS, TTL_SECS};

/// `T_dup = TTL + skew` (5.12.1): how long a message row is kept after submission; it is readable
/// for TTL and then only holds the id for the duplicate check.
pub const T_DUP: UnixSeconds = TTL_SECS + SKEW_SECS;

/// A backend failure; the handler answers `503 unknownStatus`.
#[derive(Debug, thiserror::Error)]
#[error("store: {0}")]
pub struct StoreError(pub String);

pub type StoreResult<T> = Result<T, StoreError>;

/// A user's pair and display name (4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub cert_sig: Certificate,
    pub cert_enc: Certificate,
    pub display_name: String,
}

/// A user's row: the record, and whether a CRL removed the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRow {
    pub record: UserRecord,
    pub revoked: bool,
}

/// A message to store, after the header checks passed.
#[derive(Debug, Clone)]
pub struct NewMessage {
    pub id: MessageId,
    pub submitter: UserId,
    /// The body as received.
    pub body: Vec<u8>,
    pub body_hash: [u8; 32],
    pub recipients: Vec<UserId>,
    pub blob_ids: Vec<BlobId>,
    pub submitted_at: UnixSeconds,
}

/// What a stored message row says about who submitted what and when, for the duplicate check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRow {
    pub submitter: UserId,
    pub body_hash: [u8; 32],
    pub submitted_at: UnixSeconds,
}

/// A mailbox entry with its cursor value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxItem {
    pub cursor: u64,
    pub message_id: MessageId,
    pub submitted_at: UnixSeconds,
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> StoreError {
        StoreError(e.to_string())
    }
}

impl From<sqlx::migrate::MigrateError> for StoreError {
    fn from(e: sqlx::migrate::MigrateError) -> StoreError {
        StoreError(e.to_string())
    }
}

impl From<DerError> for StoreError {
    fn from(e: DerError) -> StoreError {
        StoreError(e.to_string())
    }
}
