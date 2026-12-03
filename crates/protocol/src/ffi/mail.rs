//! The user's mail (5.5 to 5.8): authentication, the directory lookup, composing a message, the
//! mailbox and its blobs, opening a message and its attachments, and the server's error body.

use std::sync::Arc;

use der::asn1::OctetString;
use der::{Decode, Encode};
use uapkic::dstu4145::Curve257;

use super::store::{lock, KeyStore};
use super::{array, cert, ids, to_bytes_list, FfiError, Res};
use crate::api::types::{
    AuthenticateRequest, AuthenticateResponse, FetchBlobRequest, FetchMessageRequest,
    GetChallengeRequest, GetChallengeResponse, ListMessagesRequest, ListMessagesResponse,
    LookupCertificatesRequest, LookupCertificatesResponse, UserCertificates,
};
use crate::api::{header_value, ApiError};
use crate::asn1;
use crate::keys::{BlobId, MessageId, UserId};
use crate::message::payload::AttachmentRef;
use crate::message::receive::{self, Failure, Receiver};
use crate::message::send::{self, Draft, Lookup, Sender};
use crate::pki::cert::Certificate;
use crate::time::{self, UnixSeconds};

/// The body of *Get challenge* for the owner of `Cert_sig`.
#[uniffi::export]
pub fn encode_get_challenge(cert_sig_der: Vec<u8>) -> Res<Vec<u8>> {
    let user = cert(&cert_sig_der)?.user_id()?;
    Ok(GetChallengeRequest::new(&user)?.to_der()?)
}

/// The body of *Submit auth response* (5.5): the challenge in `challenge_body` signed with the key
/// of `Cert_sig`, bound to `channel_binding`, the TLS exporter value of the connection it came on.
/// The challenge must name `server_id`, the verifier the client means to reach.
#[uniffi::export]
pub fn encode_auth_response(
    store: Arc<KeyStore>,
    cert_sig_der: Vec<u8>,
    server_id: String,
    challenge_body: Vec<u8>,
    channel_binding: Vec<u8>,
) -> Res<Vec<u8>> {
    let cert_sig = cert(&cert_sig_der)?;
    let challenge = GetChallengeResponse::from_der(&challenge_body)?.challenge()?;
    if challenge.server_id != server_id {
        return Err(FfiError::Protocol(
            "the challenge names another serverId".into(),
        ));
    }
    let cb: [u8; 32] = array(&channel_binding, "channel binding")?;
    let signature = challenge.respond(
        &mut **lock(&store)?,
        &cert_sig.ski()?,
        &cert_sig.user_id()?,
        &cb,
    )?;
    Ok(AuthenticateRequest::new(&challenge.nonce, &signature)?.to_der()?)
}

/// The session from *Submit auth response*: the `Authorization` header value and the server's
/// clock.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Session {
    pub authorization: String,
    pub server_time: UnixSeconds,
}

#[uniffi::export]
pub fn decode_auth_response(body: Vec<u8>) -> Res<Session> {
    let r = AuthenticateResponse::from_der(&body)?;
    Ok(Session {
        authorization: header_value(&r.session_token)?,
        server_time: time::from_generalized(&r.server_time),
    })
}

/// A user whose pair passed `Validate certificates` (5.7).
#[derive(Debug, Clone, uniffi::Record)]
pub struct Contact {
    pub user_id: Vec<u8>,
    pub display_name: String,
    pub cert_sig: Vec<u8>,
    pub cert_enc: Vec<u8>,
}

/// The body of *Lookup certificates*.
#[uniffi::export]
pub fn encode_lookup(user_ids: Vec<Vec<u8>>) -> Res<Vec<u8>> {
    let ids: Vec<UserId> = ids(&user_ids, "UserID")?;
    Ok(LookupCertificatesRequest::new(&ids)?.to_der()?)
}

/// The pairs the directory returned for `user_ids` that pass `Validate certificates` against
/// `CA_root` at `now` (5.7). A user without a valid pair is left out, as if not listed: nothing is
/// sent to them, and a message whose sender is left out fails check 11.
#[uniffi::export]
pub fn decode_lookup(
    body: Vec<u8>,
    user_ids: Vec<Vec<u8>>,
    ca_der: Vec<u8>,
    now: UnixSeconds,
) -> Res<Vec<Contact>> {
    let asked: Vec<UserId> = ids(&user_ids, "UserID")?;
    let ca = cert(&ca_der)?;
    let mut curve = Curve257::new()?;
    let mut valid = |pair: &UserCertificates| -> Res<Contact> {
        let user_id = pair.cert_sig.user_id()?;
        if !asked.contains(&user_id) {
            return Err(FfiError::Protocol("not asked for".into()));
        }
        let lookup = Lookup {
            user_id,
            cert_sig: &pair.cert_sig,
            cert_enc: &pair.cert_enc,
        };
        send::validate_lookup(&mut curve, &ca, now, &lookup)?;
        Ok(Contact {
            user_id: user_id.to_vec(),
            display_name: pair.cert_sig.user_subject()?.display_name,
            cert_sig: pair.cert_sig.to_der()?,
            cert_enc: pair.cert_enc.to_der()?,
        })
    };
    Ok(LookupCertificatesResponse::from_der(&body)?
        .found
        .iter()
        .filter_map(|pair| valid(pair).ok())
        .collect())
}

/// A file to attach, in the clear.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FileData {
    pub name: String,
    pub media_type: String,
    pub data: Vec<u8>,
}

/// One encrypted attachment to upload with *Upload blob*.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Blob {
    pub blob_id: Vec<u8>,
    pub data: Vec<u8>,
}

/// What *Submit message* sends, and the blobs to upload once it is accepted.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Outgoing {
    pub envelope: Vec<u8>,
    pub blobs: Vec<Blob>,
}

/// 5.7: the message from the owner of `cert_sig`/`cert_enc` to the `to` contacts, signed and
/// encrypted with the keys in `store`; the sender is a recipient too.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn compose_message(
    store: Arc<KeyStore>,
    cert_sig_der: Vec<u8>,
    cert_enc_der: Vec<u8>,
    ca_der: Vec<u8>,
    now: UnixSeconds,
    to: Vec<Contact>,
    subject: String,
    body: String,
    attachments: Vec<FileData>,
) -> Res<Outgoing> {
    let (cert_sig, cert_enc, ca) = (cert(&cert_sig_der)?, cert(&cert_enc_der)?, cert(&ca_der)?);

    // the recipients' certificates are parsed first, since a `Lookup` borrows them
    let pairs = to
        .iter()
        .map(|c| {
            Ok((
                array(&c.user_id, "UserID")?,
                cert(&c.cert_sig)?,
                cert(&c.cert_enc)?,
            ))
        })
        .collect::<Res<Vec<(UserId, Certificate, Certificate)>>>()?;
    let lookups: Vec<Lookup<'_>> = pairs
        .iter()
        .map(|(user_id, cert_sig, cert_enc)| Lookup {
            user_id: *user_id,
            cert_sig,
            cert_enc,
        })
        .collect();

    let files: Vec<send::Attachment<'_>> = attachments
        .iter()
        .map(|a| send::Attachment {
            name: &a.name,
            media_type: &a.media_type,
            data: &a.data,
        })
        .collect();
    let sender = Sender {
        user_id: cert_sig.user_id()?,
        cert_sig: &cert_sig,
        cert_enc: &cert_enc,
    };
    let draft = Draft {
        subject: &subject,
        body: &body,
        attachments: &files,
    };

    let mut curve = Curve257::new()?;
    let out = send::compose(
        &mut **lock(&store)?,
        &mut curve,
        &ca,
        now,
        &sender,
        &lookups,
        &draft,
    )?;
    Ok(Outgoing {
        envelope: out.envelope.to_der()?,
        blobs: out
            .blobs
            .into_iter()
            .map(|(id, data)| Blob {
                blob_id: id.to_vec(),
                data,
            })
            .collect(),
    })
}

/// A mailbox entry of *List new messages*.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MailboxEntry {
    pub message_id: Vec<u8>,
    pub submitted_at: UnixSeconds,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MailboxPage {
    pub entries: Vec<MailboxEntry>,
    pub cursor: u64,
    pub more: bool,
}

#[uniffi::export]
pub fn encode_list_messages(cursor: u64) -> Res<Vec<u8>> {
    Ok(ListMessagesRequest { cursor }.to_der()?)
}

#[uniffi::export]
pub fn decode_list_messages(body: Vec<u8>) -> Res<MailboxPage> {
    let r = ListMessagesResponse::from_der(&body)?;
    r.check()?;
    Ok(MailboxPage {
        entries: r
            .messages
            .iter()
            .map(|e| {
                let id: MessageId = asn1::fixed(&e.message_id, "messageId length")?;
                Ok(MailboxEntry {
                    message_id: id.to_vec(),
                    submitted_at: time::from_generalized(&e.submitted_at),
                })
            })
            .collect::<Res<_>>()?,
        cursor: r.cursor,
        more: r.more,
    })
}

#[uniffi::export]
pub fn encode_fetch_message(message_id: Vec<u8>) -> Res<Vec<u8>> {
    let id: MessageId = array(&message_id, "messageId")?;
    Ok(FetchMessageRequest::new(&id)?.to_der()?)
}

#[uniffi::export]
pub fn encode_fetch_blob(blob_id: Vec<u8>) -> Res<Vec<u8>> {
    let id: BlobId = array(&blob_id, "blobId")?;
    Ok(FetchBlobRequest::new(&id)?.to_der()?)
}

/// The path of *Upload blob* for `blob_id`.
#[uniffi::export]
pub fn upload_blob_path(blob_id: Vec<u8>) -> Res<String> {
    let id: BlobId = array(&blob_id, "blobId")?;
    Ok(crate::api::Endpoint::upload_blob_path(&id))
}

/// An attachment as the payload declares it, with what decrypts its blob.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AttachmentInfo {
    pub index: u32,
    pub blob_id: Vec<u8>,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub blob_hash: Vec<u8>,
}

/// A message that passed checks 1 to 10 of 5.8.1.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ReceivedMessage {
    pub message_id: Vec<u8>,
    pub sender: Vec<u8>,
    pub sender_name: String,
    /// The sender's `Cert_sig` as carried; check 11 compares it with the directory's.
    pub sender_cert_sig: Vec<u8>,
    pub to: Vec<Vec<u8>>,
    pub date: UnixSeconds,
    pub subject: String,
    pub body: String,
    pub attachments: Vec<AttachmentInfo>,
}

/// Checks 1 to 10 of 5.8.1 on a fetched `OuterEnvelope` for the owner of `cert_enc`, with its key
/// in `store`. Checks 11 (the sender's `Cert_sig` is the directory's) and 12 (not seen before) are
/// the app's.
#[uniffi::export]
pub fn open_message(
    store: Arc<KeyStore>,
    cert_enc_der: Vec<u8>,
    ca_der: Vec<u8>,
    now: UnixSeconds,
    envelope: Vec<u8>,
) -> Res<ReceivedMessage> {
    let cert_enc = cert(&cert_enc_der)?;
    let ca = cert(&ca_der)?;
    let me = Receiver {
        user_id: cert_enc.user_subject()?.user_id,
        enc_key: cert_enc.ski()?,
        ca: &ca,
    };
    let mut curve = Curve257::new()?;
    let m =
        receive::verify(&mut **lock(&store)?, &mut curve, now, &me, &envelope).map_err(|f| {
            FfiError::Protocol(match f {
                Failure::Rejected(e) => format!("rejected: {e}"),
                Failure::Invalid(e) => format!("invalid: {e}"),
                other => format!("{other:?}"),
            })
        })?;
    let p = &m.payload;
    Ok(ReceivedMessage {
        message_id: p.message_id.as_bytes().to_vec(),
        sender: m.sender.to_vec(),
        sender_name: m.sender_name.clone(),
        sender_cert_sig: m.cert_sig.to_der()?,
        to: to_bytes_list(&p.to),
        date: time::from_generalized(&p.date),
        subject: p.subject.clone(),
        body: String::from_utf8(p.body.content.as_bytes().to_vec())
            .map_err(|_| FfiError::Protocol("body is not UTF-8".into()))?,
        attachments: p
            .attachments
            .iter()
            .map(|a| AttachmentInfo {
                index: a.index,
                blob_id: a.blob_id.as_bytes().to_vec(),
                name: a.name.clone(),
                media_type: a.media_type.clone(),
                size: a.size,
                key: a.key.as_bytes().to_vec(),
                iv: a.iv.as_bytes().to_vec(),
                blob_hash: a.blob_hash.as_bytes().to_vec(),
            })
            .collect(),
    })
}

/// The file of an attachment: `blobHash` checked, then decrypted (5.8.1).
#[uniffi::export]
pub fn open_attachment(attachment: AttachmentInfo, blob: Vec<u8>) -> Res<Vec<u8>> {
    let a = AttachmentRef {
        index: attachment.index,
        blob_id: OctetString::new(attachment.blob_id)?,
        name: attachment.name,
        media_type: attachment.media_type,
        size: attachment.size,
        key: OctetString::new(attachment.key)?,
        iv: OctetString::new(attachment.iv)?,
        blob_hash: OctetString::new(attachment.blob_hash)?,
    };
    Ok(receive::open_attachment(&a, &blob)?)
}

/// The body of every non-200 answer (transport rule 7).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ApiErrorInfo {
    pub status: u16,
    pub reason: String,
    pub user_ids: Vec<Vec<u8>>,
}

#[uniffi::export]
pub fn decode_api_error(body: Vec<u8>) -> Res<ApiErrorInfo> {
    let e = ApiError::from_der(&body)?;
    Ok(ApiErrorInfo {
        status: e.status(),
        reason: format!("{:?}", e.reason),
        user_ids: to_bytes_list(&e.user_ids),
    })
}
