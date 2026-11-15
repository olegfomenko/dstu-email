//! The fixed limits of API v1 (transport rule 9).

/// DER body of *Submit message*.
pub const MAX_SUBMIT_MESSAGE_BODY: usize = 1 << 20;
/// Every other DER request body.
pub const MAX_DER_BODY: usize = 64 << 10;
/// A blob.
pub const MAX_BLOB: usize = 64 << 20;
/// `OuterHeader.recipients`, and so the `UserID`s per *Lookup certificates*.
pub const MAX_RECIPIENTS: usize = 64;
/// `OuterHeader.blobIds`.
pub const MAX_BLOB_IDS: usize = 32;
/// Entries per *List new messages* response.
pub const MAX_LIST_ENTRIES: usize = 100;
