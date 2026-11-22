//! The sending protocol, 5.7: from the looked-up certificates and the composed text and files to
//! the `OuterEnvelope` and the encrypted blobs the client submits. Network and storage are the
//! caller's; this is the cryptographic part only.

use crate::keys::backend::KeyBackend;
use crate::keys::random;
use uapkic::dstu4145::Curve257;
use uapkic::{hash, kalyna};
use zeroize::Zeroizing;

use crate::cms::envelope::Recipient;
use crate::cms::{EnvelopedData, SignedData};
use crate::error::{require, Result};
use crate::keys::{self, BlobId, MessageId, UserId};
use crate::message::outer::{OuterEnvelope, OuterHeader};
use crate::message::payload::{self, Payload};
use crate::pki::algs;
use crate::pki::cert::{Certificate, Kind};
use crate::time::UnixSeconds;
use der::Encode;

/// The sender's own identity and certificates.
pub struct Sender<'a> {
    pub user_id: UserId,
    pub cert_sig: &'a Certificate,
    pub cert_enc: &'a Certificate,
}

/// One answer of the certificate lookup (5.7): the requested UserID and the pair the server
/// returned for it.
pub struct Lookup<'a> {
    pub user_id: UserId,
    pub cert_sig: &'a Certificate,
    pub cert_enc: &'a Certificate,
}

/// A file to attach, in the clear.
pub struct Attachment<'a> {
    pub name: &'a str,
    pub media_type: &'a str,
    pub data: &'a [u8],
}

/// What the user composed.
pub struct Draft<'a> {
    pub subject: &'a str,
    pub body: &'a str,
    pub attachments: &'a [Attachment<'a>],
}

/// What goes to the server: the `OuterEnvelope` and, in `blobIds` order, the encrypted blobs.
pub struct Outgoing {
    pub envelope: OuterEnvelope,
    pub blobs: Vec<(BlobId, Vec<u8>)>,
}

/// `Validate certificates` of 5.7: both certificates valid against `ca` and of the right kinds,
/// `Kupyna-256(DER(SPKI(Cert_sig)))` equal to the requested UserID, and the subject `UID` of
/// `Cert_enc` equal to it as well.
pub fn validate_lookup(
    curve: &mut Curve257,
    ca: &Certificate,
    now: UnixSeconds,
    lookup: &Lookup<'_>,
) -> Result<()> {
    lookup
        .cert_sig
        .validate_user(curve, Kind::UserSig, ca, now)?;
    lookup
        .cert_enc
        .validate_user(curve, Kind::UserEnc, ca, now)?;
    require(
        keys::user_id(&lookup.cert_sig.tbs_certificate.subject_public_key_info)? == lookup.user_id,
        "Cert_sig does not belong to the requested UserID",
    )?;
    require(
        lookup.cert_enc.user_subject()?.user_id == lookup.user_id,
        "Cert_enc subject UID differs from the requested UserID",
    )
}

/// Encrypts one attachment: `Kalyna-256/256-CFB(K_i, IV_i, file_i)` with fresh `blobId`, `K_i`,
/// `IV_i`, and `blobHash = Kupyna-256(blob)` (5.6.5).
struct EncryptedAttachment {
    blob_id: BlobId,
    key: [u8; 32],
    iv: [u8; 32],
    hash: [u8; 32],
    blob: Vec<u8>,
}

fn encrypt_attachment(backend: &mut dyn KeyBackend, data: &[u8]) -> Result<EncryptedAttachment> {
    let blob_id: BlobId = random::combined_array(backend)?;
    let key: [u8; 32] = random::combined_array(backend)?;
    let iv: [u8; 32] = random::combined_array(backend)?;
    let blob = kalyna::cfb_encrypt(&key, &iv, data)?;
    let hash = hash::kupyna256(&blob)?;
    Ok(EncryptedAttachment {
        blob_id,
        key,
        iv,
        hash,
        blob,
    })
}

/// Composes a message (5.7). `to` are the lookups for every recipient other than the sender; the
/// sender is added to the recipients itself. Every lookup and the sender's own pair are validated
/// first; a failure anywhere means nothing is sent.
pub fn compose(
    backend: &mut dyn KeyBackend,
    curve: &mut Curve257,
    ca: &Certificate,
    now: UnixSeconds,
    sender: &Sender<'_>,
    to: &[Lookup<'_>],
    draft: &Draft<'_>,
) -> Result<Outgoing> {
    let attachments = draft.attachments;
    require(!to.is_empty(), "no recipients")?;
    validate_lookup(
        curve,
        ca,
        now,
        &Lookup {
            user_id: sender.user_id,
            cert_sig: sender.cert_sig,
            cert_enc: sender.cert_enc,
        },
    )?;
    for (i, l) in to.iter().enumerate() {
        validate_lookup(curve, ca, now, l)?;
        require(l.user_id != sender.user_id, "sender listed in to")?;
        require(
            to[..i].iter().all(|o| o.user_id != l.user_id),
            "recipient listed twice",
        )?;
    }

    let message_id: MessageId = random::combined_array(backend)?;
    let encrypted = attachments
        .iter()
        .map(|a| encrypt_attachment(backend, a.data))
        .collect::<Result<Vec<_>>>()?;
    let refs: Vec<payload::Attachment<'_>> = attachments
        .iter()
        .zip(encrypted.iter())
        .map(|(a, e)| payload::Attachment {
            blob_id: &e.blob_id,
            name: a.name,
            media_type: a.media_type,
            size: a.data.len() as u64,
            key: &e.key,
            iv: &e.iv,
            blob_hash: &e.hash,
        })
        .collect();
    let to_ids: Vec<UserId> = to.iter().map(|l| l.user_id).collect();
    let payload = Payload::new(
        &message_id,
        &sender.user_id,
        &to_ids,
        crate::time::generalized(now)?,
        draft.subject,
        draft.body,
        &refs,
    )?;
    let signed = SignedData::build(backend, sender.cert_sig, &payload, now)?;

    let mut recipients = to
        .iter()
        .map(|l| Recipient::of(l.cert_enc))
        .collect::<Result<Vec<_>>>()?;
    recipients.push(Recipient::of(sender.cert_enc)?);
    let cek: Zeroizing<[u8; 32]> = Zeroizing::new(random::combined_array(backend)?);
    let iv: [u8; 32] = random::combined_array(backend)?;
    let ukm = random::combined_array(backend)?;
    let enveloped = EnvelopedData::seal(
        backend,
        &recipients,
        algs::ID_SIGNED_DATA,
        &signed.to_der()?,
        &cek,
        &iv,
        &ukm,
    )?;

    let mut all_recipients = to_ids;
    all_recipients.push(sender.user_id);
    let blob_ids: Vec<BlobId> = encrypted.iter().map(|e| e.blob_id).collect();
    let header = OuterHeader::new(&message_id, &all_recipients, &blob_ids)?;
    Ok(Outgoing {
        envelope: OuterEnvelope::new(header, &enveloped)?,
        blobs: encrypted.into_iter().map(|e| (e.blob_id, e.blob)).collect(),
    })
}
