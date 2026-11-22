//! The receiving protocol, 5.8, in the verification order of 5.8.1. Every check is run here except
//! the two that need the client's state: the directory lookup of check 11 and the duplicate set of
//! check 12, which the caller provides through [`Directory`] and [`Seen`].

use crate::keys::backend::KeyBackend;
use crate::KeyId;
use der::{Decode, Encode};
use uapkic::dstu4145::Curve257;
use uapkic::{hash, kalyna};

use crate::cms::SignedData;
use crate::error::{require, Error, Result};
use crate::keys::{self, MessageId, UserId};
use crate::message::outer::OuterEnvelope;
use crate::message::payload::{AttachmentRef, Payload};
use crate::pki::algs;
use crate::pki::cert::Certificate;
use crate::time::{UnixSeconds, SKEW_SECS, TTL_SECS};

/// The failure outcomes of 5.8.1; success is a [`Message`].
#[derive(Debug)]
pub enum Failure {
    /// Checks 1 to 4 failed: the envelope is malformed or not for this recipient.
    Rejected(Error),
    /// Checks 5 to 10 failed: the content does not verify or contradicts the envelope.
    Invalid(Error),
    /// Check 11: the sender's `Cert_sig` is not in the directory, or is not the one carried.
    SenderRevoked,
    /// Check 11: the directory could not be asked.
    UnknownStatus,
    /// Check 12: `(from, messageId)` was accepted before; dropped silently.
    Duplicate,
}

/// A valid message.
#[derive(Debug, Clone)]
pub struct Message {
    pub sender: UserId,
    pub sender_name: String,
    pub cert_sig: Certificate,
    pub payload: Payload,
    pub signing_time: UnixSeconds,
}

/// The directory could not be asked (check 11 answers UNKNOWN_STATUS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreachable;

/// The client's view of the directory (check 11, lookup no older than `T_dir`).
pub trait Directory {
    /// The current `Cert_sig` of `user`, `None` if the directory has none.
    fn cert_sig(&self, user: &UserId) -> std::result::Result<Option<Certificate>, Unreachable>;
}

/// The client's record of accepted `(from, messageId)` pairs within `T_dup` (check 12).
pub trait Seen {
    /// Records the pair; `true` if it was not there before.
    fn first_time(&mut self, from: &UserId, message_id: &MessageId) -> bool;
}

/// The receiving user.
pub struct Receiver<'a> {
    pub user_id: UserId,
    pub enc_key: KeyId,
    pub ca: &'a Certificate,
}

/// Checks 1 to 4: decode, open the envelope for `me`, decode the `SignedData`.
fn open_signed(
    backend: &mut dyn KeyBackend,
    curve: &Curve257,
    me: &Receiver<'_>,
    envelope_der: &[u8],
) -> Result<(OuterEnvelope, SignedData)> {
    let envelope = OuterEnvelope::from_der(envelope_der)?;
    // strict DER (check 1): the decoder accepts an encoded DEFAULT value, the re-encoding drops it
    require(
        envelope.to_der()? == envelope_der,
        "OuterEnvelope is not DER",
    )?;
    envelope.header.check()?;
    let signed_der =
        envelope
            .enveloped_data()?
            .open(backend, curve, &me.enc_key, algs::ID_SIGNED_DATA)?;
    let signed = SignedData::from_der(&signed_der)?;
    require(signed.to_der()? == *signed_der, "SignedData is not DER")?;
    Ok((envelope, signed))
}

/// Checks 5 to 10.
fn verify_content(
    curve: &mut Curve257,
    now: UnixSeconds,
    me: &Receiver<'_>,
    envelope: &OuterEnvelope,
    signed: &SignedData,
) -> Result<Message> {
    let verified = signed.verify(curve, me.ca, now)?;
    let checked = verified.payload.check()?;
    require(
        checked.from == verified.sender,
        "Payload.from is not the signer",
    )?;
    checked.matches_header(&envelope.header)?;
    require(
        envelope.header.check()?.recipients.contains(&me.user_id),
        "not among recipients",
    )?;
    let date = crate::time::from_generalized(&verified.payload.date);
    require(
        date == verified.signing_time,
        "Payload.date differs from signingTime",
    )?;
    require(
        now.saturating_sub(TTL_SECS + SKEW_SECS) <= date && date <= now.saturating_add(SKEW_SECS),
        "Payload.date outside the window",
    )?;
    let sender_name = verified.cert_sig.user_subject()?.display_name;
    Ok(Message {
        sender: verified.sender,
        sender_name,
        cert_sig: verified.cert_sig,
        payload: verified.payload,
        signing_time: verified.signing_time,
    })
}

/// Checks 1 to 10 of 5.8.1 on a received `OuterEnvelope`: everything that needs neither the
/// directory nor the record of accepted messages.
pub fn verify(
    backend: &mut dyn KeyBackend,
    curve: &mut Curve257,
    now: UnixSeconds,
    me: &Receiver<'_>,
    envelope_der: &[u8],
) -> std::result::Result<Message, Failure> {
    let (envelope, signed) =
        open_signed(backend, curve, me, envelope_der).map_err(Failure::Rejected)?;
    verify_content(curve, now, me, &envelope, &signed).map_err(Failure::Invalid)
}

/// Runs the verification order of 5.8.1 on a received `OuterEnvelope`.
pub fn open(
    backend: &mut dyn KeyBackend,
    curve: &mut Curve257,
    now: UnixSeconds,
    me: &Receiver<'_>,
    envelope_der: &[u8],
    directory: &dyn Directory,
    seen: &mut dyn Seen,
) -> std::result::Result<Message, Failure> {
    let message = verify(backend, curve, now, me, envelope_der)?;
    match directory.cert_sig(&message.sender) {
        Ok(Some(c)) if c == message.cert_sig => {}
        Ok(_) => return Err(Failure::SenderRevoked),
        Err(Unreachable) => return Err(Failure::UnknownStatus),
    }
    let message_id: MessageId =
        keys::fixed(&message.payload.message_id, "messageId").map_err(Failure::Invalid)?;
    if !seen.first_time(&message.sender, &message_id) {
        return Err(Failure::Duplicate);
    }
    Ok(message)
}

/// An attachment: `Kupyna-256(blob)` must equal `blobHash` before decryption (5.8.1), then
/// `Kalyna-256/256-CFB` under `K_i`, `IV_i`.
pub fn open_attachment(attachment: &AttachmentRef, blob: &[u8]) -> Result<Vec<u8>> {
    require(
        hash::kupyna256(blob)? == attachment.blob_hash.as_bytes(),
        "blobHash",
    )?;
    let key: [u8; 32] = keys::fixed(&attachment.key, "AttachmentRef.key length")?;
    let iv: [u8; 32] = keys::fixed(&attachment.iv, "AttachmentRef.iv length")?;
    let file = kalyna::cfb_decrypt(&key, &iv, blob)?;
    require(file.len() as u64 == attachment.size, "AttachmentRef.size")?;
    Ok(file)
}
