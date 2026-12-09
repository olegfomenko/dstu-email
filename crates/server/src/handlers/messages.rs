//! *Submit message*, *Upload blob*, *List new messages*, *Fetch message*, *Fetch blob* (5.6, 5.7).

use axum::extract::{Request, State};
use axum::response::Response;
use protocol::api::types::{
    check_submit_message, FetchBlobRequest, FetchMessageRequest, ListMessagesRequest,
    ListMessagesResponse, MailboxEntry, SubmitMessageResponse, UploadBlobResponse,
};
use protocol::api::{ApiError, Endpoint};
use protocol::cms::EnvelopedData;
use protocol::keys::UserId;
use protocol::message::outer::OuterEnvelope;
use uapkic::hash;

use crate::app::SharedState;
use crate::error::{Fail, Result};
use crate::http::{bytes_ok, der_ok, read_body, Der, Session};
use crate::store::{self, MessageRow, NewMessage, T_DUP};

/// `POST /v1/messages`. Failures in order: `400 rejected` for the structure, `409 duplicate`,
/// `403 notRecipient`, `404 recipientUnknown`, and last `400 rejected` when the recipient key
/// entries do not match `recipients` (5.7), the one rule that needs the directory. A resend of the
/// same body by the same submitter within `T_dup` is answered like the first submission.
pub async fn submit(
    State(state): State<SharedState>,
    Session(caller, _): Session,
    req: Der<OuterEnvelope, { protocol::api::MAX_SUBMIT_MESSAGE_BODY }>,
) -> Result<Response> {
    let (checked, enveloped) = check_submit_message(&req.value)?;
    let now = state.now();
    let message = NewMessage {
        id: checked.message_id,
        submitter: caller,
        body_hash: hash::kupyna256(&req.raw).map_err(Fail::fault)?,
        body: req.raw.to_vec(),
        recipients: checked.recipients,
        blob_ids: checked.blob_ids,
        submitted_at: now,
    };

    let mut tx = state.store.begin_tx().await?;
    // submits run one at a time, so cursor values commit in the order they are taken
    store::lock_mailboxes(&mut *tx).await?;
    if !store::insert_message(&mut *tx, &message).await? {
        let taken = store::get_message(&mut *tx, &message.id)
            .await?
            .ok_or_else(Fail::unknown_status)?;
        if now < taken.submitted_at + T_DUP {
            return retry_or_duplicate(&message, &taken, &caller);
        }
        // kept past T_dup only because the sweep has not run yet: the id is free
        store::delete_message(&mut *tx, &message.id).await?;
        if !store::insert_message(&mut *tx, &message).await? {
            return Err(Fail::unknown_status());
        }
    }

    if !message.recipients.contains(&caller) {
        return Err(Fail::not_recipient());
    }
    let listed = store::get_enc_skis(&mut *tx, &message.recipients, now).await?;
    check_recipients(&message.recipients, &listed, &enveloped)?;

    // the new body is in the transaction already, so it is counted
    if store::stored_bytes(&mut *tx, &caller, now).await? > protocol::api::USER_QUOTA {
        return Err(Fail::quota_exceeded());
    }

    store::insert_recipients(&mut *tx, &message.id, &message.recipients).await?;
    if !store::insert_blobs(&mut *tx, &message.id, &message.blob_ids).await? {
        return Err(Fail::duplicate()); // a blobId another message declares
    }
    store::set_visible(&mut *tx, &message.id).await?;

    tx.commit().await?;
    der_ok(&SubmitMessageResponse::new(&message.id, now).map_err(Fail::fault)?)
}

/// The answer when the id is taken within `T_dup`: the first answer for a retry of the same body
/// by the same submitter, `409 duplicate` otherwise.
fn retry_or_duplicate(
    message: &NewMessage,
    taken: &MessageRow,
    caller: &UserId,
) -> Result<Response> {
    if taken.submitter == *caller && taken.body_hash == message.body_hash {
        return der_ok(
            &SubmitMessageResponse::new(&message.id, taken.submitted_at).map_err(Fail::fault)?,
        );
    }
    if taken.submitter != *caller {
        // a security event (5.6): the operator's log gets both submitters
        crate::log!(
            "security: messageId {} submitted by {} was resubmitted by {}",
            hex(&message.id),
            hex(&taken.submitter),
            hex(caller),
        );
    }
    Err(Fail::duplicate())
}

/// In order: `404 recipientUnknown` naming the recipients not listed, and `400 rejected` unless
/// the rule of 5.7 the directory enforces holds: one recipient entry per listed `UserID`, its
/// `rid` the SKI of that user's `Cert_enc`, and no other entry.
fn check_recipients(
    recipients: &[UserId],
    listed: &[(UserId, Vec<u8>)],
    enveloped: &EnvelopedData,
) -> Result<()> {
    let unknown: Vec<_> = recipients
        .iter()
        .filter(|r| !listed.iter().any(|(id, _)| id == *r))
        .copied()
        .collect();
    if !unknown.is_empty() {
        return Err(Fail(
            ApiError::recipient_unknown(&unknown).map_err(Fail::fault)?,
        ));
    }
    let mut found = enveloped.recipients().map_err(|_| Fail::rejected())?;
    let mut expected: Vec<&[u8]> = listed.iter().map(|(_, s)| s.as_slice()).collect();
    expected.sort_unstable();
    found.sort_unstable();
    if expected != found {
        return Err(Fail::rejected());
    }
    Ok(())
}

/// `PUT /v1/blobs/{blobId}`. Failures in order: `400 rejected`, `404 blobUnknown`,
/// `409 duplicate`. A second upload of the same bytes is answered like the first.
pub async fn upload_blob(
    State(state): State<SharedState>,
    Session(caller, _): Session,
    req: Request,
) -> Result<Response> {
    let blob_id = Endpoint::parse_upload_blob_path(req.uri().path()).ok_or_else(Fail::rejected)?;
    let _slot = state.blob_slot().await?;
    let bytes = read_body(req, protocol::api::BLOB_MEDIA_TYPE, protocol::api::MAX_BLOB).await?;
    let now = state.now();

    let mut tx = state.store.begin_tx().await?;
    // the last blob makes its message visible, which takes a cursor value (see `submit`)
    store::lock_mailboxes(&mut *tx).await?;
    match store::get_blob_for_upload(&mut *tx, &blob_id, &caller, now).await? {
        None => return Err(Fail(ApiError::blob_unknown(&blob_id).map_err(Fail::fault)?)),
        Some((_, Some(existing))) if existing != bytes => return Err(Fail::duplicate()),
        Some((_, Some(_))) => {}
        Some((message_id, None)) => {
            let stored = store::stored_bytes(&mut *tx, &caller, now).await?;
            if stored + bytes.len() as u64 > protocol::api::USER_QUOTA {
                return Err(Fail::quota_exceeded());
            }
            store::set_blob_data(&mut *tx, &blob_id, &bytes).await?;
            store::set_visible(&mut *tx, &message_id).await?;
        }
    }
    tx.commit().await?;

    der_ok(&UploadBlobResponse::new(&blob_id, bytes.len() as u64).map_err(Fail::fault)?)
}

/// `POST /v1/messages/list`. No failures beyond the transport rules.
pub async fn list(
    State(state): State<SharedState>,
    Session(caller, _): Session,
    req: Der<ListMessagesRequest>,
) -> Result<Response> {
    let (items, more) = store::get_mailbox(
        state.store.pool(),
        &caller,
        req.value.cursor,
        protocol::api::MAX_LIST_ENTRIES,
        state.now(),
    )
    .await?;
    let cursor = items.last().map(|i| i.cursor).unwrap_or(req.value.cursor);
    let messages = items
        .iter()
        .map(|i| MailboxEntry::new(&i.message_id, i.submitted_at))
        .collect::<protocol::api::Result<Vec<_>>>()
        .map_err(Fail::fault)?;
    der_ok(&ListMessagesResponse {
        messages,
        cursor,
        more,
    })
}

/// `POST /v1/messages/fetch`. Failure: `404 notFound` for a message that does not exist, is not
/// visible, has expired, or does not list the caller; all alike.
pub async fn fetch_message(
    State(state): State<SharedState>,
    Session(caller, _): Session,
    req: Der<FetchMessageRequest>,
) -> Result<Response> {
    let id = req.value.message_id()?;
    let body = store::get_message_body(state.store.pool(), &id, &caller, state.now())
        .await?
        .ok_or_else(Fail::not_found)?;
    Ok(bytes_ok(body, protocol::api::DER_MEDIA_TYPE))
}

/// `POST /v1/blobs/fetch`. Failure: `404 notFound` unless the blob is uploaded and declared by a
/// visible, unexpired message that lists the caller.
pub async fn fetch_blob(
    State(state): State<SharedState>,
    Session(caller, _): Session,
    req: Der<FetchBlobRequest>,
) -> Result<Response> {
    let blob_id = req.value.blob_id()?;
    let _slot = state.blob_slot().await?;
    let blob = store::get_blob(state.store.pool(), &blob_id, &caller, state.now())
        .await?
        .ok_or_else(Fail::not_found)?;
    Ok(bytes_ok(blob, protocol::api::BLOB_MEDIA_TYPE))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
