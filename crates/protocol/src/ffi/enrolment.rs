//! The enrolment of 5.3: the code and the invitation, the records *Fetch enrolments* returns and
//! where they stand, the CA's steps (review, challenge, refusal, issuance) and the user's (keys,
//! requests, the answer to the challenge, the issued pair).

use std::sync::Arc;

use der::asn1::{OctetString, Uint};
use der::{Decode, Encode};
use uapkic::dstu4145::Curve257;
use zeroize::Zeroizing;

use super::ca::ca_and_key;
use super::store::{lock, Backend, KeyStore};
use super::{array, cert, content_info, ids, secret, FfiError, Res};
use crate::api::types::{
    EnrolmentAck, EnrolmentMessage, FetchEnrolmentsRequest, FetchEnrolmentsResponse,
};
use crate::asn1::decode_strict;
use crate::cms::ContentInfo;
use crate::pki::cert::Certificate;
use crate::pki::enrolment::ca::{CaKey, Enrolment as CaEnrolment, Finished};
use crate::pki::enrolment::cmc::{self, Exchange};
use crate::pki::enrolment::user::{self, UserKeys};
use crate::pki::enrolment::{self, Code, EnrolmentId, FailInfo, Invite, Status, Viewer};
use crate::time::UnixSeconds;

// ---- The code and the invitation (5.3.2) ----

/// The enrolment code from its text, with any spaces and in either case (5.3.2).
#[uniffi::export]
pub fn parse_enrolment_code(text: String) -> Res<Vec<u8>> {
    enrolment::parse_code(&Zeroizing::new(text))
        .map(|c| Zeroizing::new(c).to_vec())
        .ok_or_else(|| FfiError::Argument("not an enrolment code".into()))
}

/// The text of the code, 26 base32 characters, ungrouped (5.12.3).
#[uniffi::export]
pub fn enrolment_code_text(code_bytes: Vec<u8>) -> Res<String> {
    let code: Zeroizing<Code> = secret(code_bytes, "enrolment code")?;
    Ok(enrolment::code_text(&code))
}

/// `enrolmentId` of the code (5.3.2).
#[uniffi::export]
pub fn enrolment_id_of(code_bytes: Vec<u8>) -> Res<Vec<u8>> {
    let code: Zeroizing<Code> = secret(code_bytes, "enrolment code")?;
    Ok(enrolment::enrolment_id(&code)?.to_vec())
}

/// What an invitation says.
#[derive(Debug, Clone, uniffi::Record)]
pub struct InviteInfo {
    pub enrolment_id: Vec<u8>,
    pub display_name: String,
    pub validity_days: u32,
    pub expires_at: UnixSeconds,
}

/// An invitation, verified against `CA_root`; its expiry is not checked here.
#[uniffi::export]
pub fn read_invite(invite_der: Vec<u8>, ca_der: Vec<u8>) -> Res<InviteInfo> {
    let invite: Invite = decode_strict(&invite_der)?;
    invite.verify(&mut Curve257::new()?, &cert(&ca_der)?)?;
    Ok(InviteInfo {
        enrolment_id: invite.enrolment_id()?.to_vec(),
        expires_at: invite.expires_at(),
        validity_days: invite.body.validity_days,
        display_name: invite.body.display_name,
    })
}

/// A new invitation (5.3.2): the code, its `enrolmentId` and the signed `Invite` as DER, which is
/// also the body of *CA register invitation*.
/// No `Debug`: it holds the code.
#[derive(Clone, uniffi::Record)]
pub struct NewInviteInfo {
    pub code: Vec<u8>,
    pub enrolment_id: Vec<u8>,
    pub invite: Vec<u8>,
}

#[uniffi::export]
pub fn create_invite(
    store: Arc<KeyStore>,
    ca_der: Vec<u8>,
    ca_key: Vec<u8>,
    display_name: String,
    validity_days: u32,
    expires_at: UnixSeconds,
    now: UnixSeconds,
) -> Res<NewInviteInfo> {
    let (ca, key) = ca_and_key(&store, &ca_der, &ca_key)?;
    let new = enrolment::ca::invite(
        &mut **lock(&store)?,
        CaKey {
            cert: &ca,
            key: &key,
        },
        &display_name,
        validity_days,
        expires_at,
        now,
    )?;
    Ok(NewInviteInfo {
        code: new.code.to_vec(),
        enrolment_id: new.enrolment_id.to_vec(),
        invite: new.invite.to_der()?,
    })
}

// ---- Records and their bodies (*Fetch enrolments* and the messages) ----

/// An enrolment as *Fetch enrolments* returns it: the invitation and the CMC messages, as DER.
#[derive(Debug, Clone, uniffi::Record)]
pub struct EnrolmentRecord {
    pub enrolment_id: Vec<u8>,
    pub invite: Vec<u8>,
    pub messages: Vec<Vec<u8>>,
}

impl EnrolmentRecord {
    fn parts(&self) -> Res<(Invite, Vec<ContentInfo>)> {
        let invite: Invite = decode_strict(&self.invite)?;
        let messages = self
            .messages
            .iter()
            .map(|m| content_info(m))
            .collect::<Res<Vec<_>>>()?;
        Ok((invite, messages))
    }
}

/// The enrolment's messages must be exactly `N`.
fn messages_n<const N: usize>(messages: &[ContentInfo]) -> Res<&[ContentInfo; N]> {
    messages.try_into().map_err(|_| {
        FfiError::Argument(format!(
            "the enrolment has {} messages, not {N}",
            messages.len()
        ))
    })
}

/// The body of *Submit certification requests*, *Submit decrypted challenge*, *CA answer
/// certification requests* and *CA answer decrypted challenge*.
#[uniffi::export]
pub fn encode_enrolment_message(enrolment_id: Vec<u8>, message: Vec<u8>) -> Res<Vec<u8>> {
    let id: EnrolmentId = array(&enrolment_id, "enrolmentId")?;
    Ok(EnrolmentMessage::new(&id, content_info(&message)?)?.to_der()?)
}

/// The `enrolmentId` of an `EnrolmentAck`, the answer to every enrolment operation that stores.
#[uniffi::export]
pub fn decode_enrolment_ack(body: Vec<u8>) -> Res<Vec<u8>> {
    Ok(EnrolmentAck::from_der(&body)?
        .enrolment_id
        .as_bytes()
        .to_vec())
}

/// The body of *Fetch enrolments*.
#[uniffi::export]
pub fn encode_fetch_enrolments(enrolment_ids: Vec<Vec<u8>>) -> Res<Vec<u8>> {
    let request = FetchEnrolmentsRequest::new(&ids::<16>(&enrolment_ids, "enrolmentId")?)?;
    request.check()?;
    Ok(request.to_der()?)
}

#[uniffi::export]
pub fn decode_fetch_enrolments(body: Vec<u8>) -> Res<Vec<EnrolmentRecord>> {
    let response: FetchEnrolmentsResponse = decode_strict(&body)?;
    response
        .found
        .iter()
        .map(|e| {
            Ok(EnrolmentRecord {
                enrolment_id: e.invite.enrolment_id()?.to_vec(),
                invite: e.invite.to_der()?,
                messages: e
                    .messages
                    .iter()
                    .map(|m| m.to_der())
                    .collect::<der::Result<_>>()?,
            })
        })
        .collect()
}

// ---- Where an enrolment stands ----

/// Where an enrolment stands (5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EnrolmentState {
    Invited,
    Requested,
    Challenged,
    PopSubmitted,
    Issued,
    Rejected { info: FailInfo },
    Expired,
}

fn enrolment_state(
    record: &EnrolmentRecord,
    ca_der: &[u8],
    viewer: Viewer<'_>,
    now: UnixSeconds,
) -> Res<EnrolmentState> {
    let (invite, messages) = record.parts()?;
    let ca = cert(ca_der)?;
    let status = enrolment::status(&mut Curve257::new()?, &ca, viewer, &invite, &messages, now)?;
    Ok(match status {
        Status::Invited => EnrolmentState::Invited,
        Status::Requested => EnrolmentState::Requested,
        Status::Challenged => EnrolmentState::Challenged,
        Status::PopSubmitted => EnrolmentState::PopSubmitted,
        Status::Issued => EnrolmentState::Issued,
        Status::Rejected(info) => EnrolmentState::Rejected { info },
        Status::Expired => EnrolmentState::Expired,
    })
}

/// Where the enrolment of `code` stands at `now`, for the CA: the invitation must be the code's
/// and the requests must name it; the invitation and the CA's responses are verified against
/// `CA_root`, each answering the user's message before it. Anything else is an error, never
/// [`EnrolmentState::Rejected`].
#[uniffi::export]
pub fn ca_enrolment_status(
    record: EnrolmentRecord,
    ca_der: Vec<u8>,
    code_bytes: Vec<u8>,
    now: UnixSeconds,
) -> Res<EnrolmentState> {
    let code: Zeroizing<Code> = secret(code_bytes, "enrolment code")?;
    enrolment_state(&record, &ca_der, Viewer::Ca(&code), now)
}

/// Where the user's own enrolment stands at `now`: the invitation must name `enrolment_id`, the
/// one of the app's code, and the stored first `PKIData` must be `first_message`, the one the app
/// sent (`None` before it sent one); the rest as [`ca_enrolment_status`]. `Invited` while the app
/// holds a sent message means the server has not stored it: the app submits the saved bytes again.
#[uniffi::export]
pub fn user_enrolment_status(
    record: EnrolmentRecord,
    ca_der: Vec<u8>,
    enrolment_id: Vec<u8>,
    first_message: Option<Vec<u8>>,
    now: UnixSeconds,
) -> Res<EnrolmentState> {
    let id: EnrolmentId = array(&enrolment_id, "enrolmentId")?;
    let own = first_message.map(|m| content_info(&m)).transpose()?;
    let viewer = Viewer::User {
        id: &id,
        first: own.as_ref(),
    };
    enrolment_state(&record, &ca_der, viewer, now)
}

// ---- The CA's steps (5.3.5, 5.3.7) ----

/// What every CA step reads: the code it kept, and the record's invitation and messages.
struct CaParts {
    code: Zeroizing<Code>,
    invite: Invite,
    messages: Vec<ContentInfo>,
}

/// The record with exactly `N` messages, and the code.
fn ca_parts<const N: usize>(record: &EnrolmentRecord, code_bytes: Vec<u8>) -> Res<CaParts> {
    let (invite, messages) = record.parts()?;
    messages_n::<N>(&messages)?;
    Ok(CaParts {
        code: secret(code_bytes, "enrolment code")?,
        invite,
        messages,
    })
}

impl CaParts {
    fn view(&self) -> CaEnrolment<'_> {
        CaEnrolment {
            code: &self.code,
            invite: &self.invite,
            messages: &self.messages,
        }
    }
}

/// The reviewed user, for the operator (5.3.5).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ApplicantInfo {
    pub user_id: Vec<u8>,
    pub display_name: String,
}

/// 5.3.5: the six checks of the certification requests of the enrolment of `code`. `Ok` with the
/// user when all pass; [`FfiError::Rejected`] naming the check that failed.
#[uniffi::export]
pub fn review_request(
    ca_der: Vec<u8>,
    code_bytes: Vec<u8>,
    record: EnrolmentRecord,
    now: UnixSeconds,
) -> Res<ApplicantInfo> {
    let parts = ca_parts::<1>(&record, code_bytes)?;
    let applicant =
        enrolment::ca::review(&mut Curve257::new()?, &cert(&ca_der)?, parts.view(), now)?;
    Ok(ApplicantInfo {
        user_id: applicant.subject.user_id.to_vec(),
        display_name: applicant.subject.display_name,
    })
}

/// The challenge of 5.3.5 and the `y` the CA keeps with the code until 5.3.7.
/// No `Debug`: it holds `y`.
#[derive(Clone, uniffi::Record)]
pub struct ChallengeInfo {
    pub response: Vec<u8>,
    pub y: Vec<u8>,
}

/// 5.3.5 after the operator approved: the checks again, then the `PKIResponse` with the challenge,
/// signed with the CA key in `store`. The CA saves the response and `y` before it posts the
/// response, and after a lost answer from the server posts the saved bytes again: a new call
/// makes a new challenge with another `y`, which [`finish_enrolment`] then refuses to use.
#[uniffi::export]
pub fn challenge_request(
    store: Arc<KeyStore>,
    ca_der: Vec<u8>,
    ca_key: Vec<u8>,
    code_bytes: Vec<u8>,
    record: EnrolmentRecord,
    now: UnixSeconds,
) -> Res<ChallengeInfo> {
    let (ca, key) = ca_and_key(&store, &ca_der, &ca_key)?;
    let parts = ca_parts::<1>(&record, code_bytes)?;
    let (response, y) = enrolment::ca::challenge(
        &mut **lock(&store)?,
        &mut Curve257::new()?,
        CaKey {
            cert: &ca,
            key: &key,
        },
        parts.view(),
        now,
    )?;
    Ok(ChallengeInfo {
        response: response.to_der()?,
        y: y.to_vec(),
    })
}

/// 5.3.5: the refusal of the certification requests, signed with the CA key in `store`. Its
/// `failInfo` is that of the first failed check, or `badRequest` when the operator refused
/// requests that passed them.
#[uniffi::export]
pub fn reject_request(
    store: Arc<KeyStore>,
    ca_der: Vec<u8>,
    ca_key: Vec<u8>,
    code_bytes: Vec<u8>,
    record: EnrolmentRecord,
    now: UnixSeconds,
) -> Res<Vec<u8>> {
    let (ca, key) = ca_and_key(&store, &ca_der, &ca_key)?;
    let parts = ca_parts::<1>(&record, code_bytes)?;
    let info = match enrolment::ca::review(&mut Curve257::new()?, &ca, parts.view(), now) {
        Ok(_) => FailInfo::BadRequest,
        Err(crate::Error::Rejected { info, .. }) => info,
        Err(e) => return Err(e.into()),
    };
    let [request] = messages_n::<1>(&parts.messages)?;
    Ok(enrolment::ca::reject(&mut **lock(&store)?, &key, request, info, now)?.to_der()?)
}

/// `Cert_sig` and `Cert_enc` as DER.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CertPair {
    pub cert_sig: Vec<u8>,
    pub cert_enc: Vec<u8>,
}

fn cert_pair(cert_sig: &Certificate, cert_enc: &Certificate) -> Res<CertPair> {
    Ok(CertPair {
        cert_sig: cert_sig.to_der()?,
        cert_enc: cert_enc.to_der()?,
    })
}

/// How 5.3.7 ended: the response to post, and the pair when issued (to list first) or the
/// `failInfo` of the refusal.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FinishInfo {
    pub response: Vec<u8>,
    pub pair: Option<CertPair>,
    pub fail_info: Option<FailInfo>,
}

/// 5.3.7: the decrypted challenge checked against `y`, then the pair issued with the CA key in
/// `store` or the refusal. The CA saves the result before it lists the pair and posts the
/// response, and on a retry lists and posts the saved bytes: a new call issues another pair,
/// which the server refuses for a `UserID` already listed.
#[uniffi::export]
pub fn finish_enrolment(
    store: Arc<KeyStore>,
    ca_der: Vec<u8>,
    ca_key: Vec<u8>,
    code_bytes: Vec<u8>,
    y: Vec<u8>,
    record: EnrolmentRecord,
    now: UnixSeconds,
) -> Res<FinishInfo> {
    let (ca, key) = ca_and_key(&store, &ca_der, &ca_key)?;
    let parts = ca_parts::<3>(&record, code_bytes)?;
    let y = secret::<32>(y, "y")?;
    let finished = enrolment::ca::finish(
        &mut **lock(&store)?,
        &mut Curve257::new()?,
        CaKey {
            cert: &ca,
            key: &key,
        },
        parts.view(),
        &y,
        now,
    )?;
    let (response, pair, fail_info) = match finished {
        Finished::Issued {
            cert_sig,
            cert_enc,
            response,
        } => (response, Some(cert_pair(&cert_sig, &cert_enc)?), None),
        Finished::Rejected { info, response } => (response, None, Some(info)),
    };
    Ok(FinishInfo {
        response: response.to_der()?,
        pair,
        fail_info,
    })
}

// ---- The user's steps (5.3.4, 5.3.6, 5.3.7) ----

/// The user's two key pairs (5.3.4) and the `UserID` they define (4.4).
#[derive(Debug, Clone, uniffi::Record)]
pub struct UserKeysInfo {
    pub user_id: Vec<u8>,
    pub sig_key: Vec<u8>,
    pub sig_point: Vec<u8>,
    pub enc_key: Vec<u8>,
    pub enc_point: Vec<u8>,
}

impl UserKeysInfo {
    fn keys(&self) -> Res<UserKeys> {
        Ok(UserKeys {
            user_id: array(&self.user_id, "UserID")?,
            sig_key: array(&self.sig_key, "sig key id")?,
            sig_point: array(&self.sig_point, "sig point")?,
            enc_key: array(&self.enc_key, "enc key id")?,
            enc_point: array(&self.enc_point, "enc point")?,
        })
    }
}

/// `GenerateKeyPair(sig)`, `GenerateKeyPair(enc)` in `store` (5.3.4); a token that already holds
/// keys or certificates of ours is refused.
#[uniffi::export]
pub fn generate_user_keys(store: Arc<KeyStore>) -> Res<UserKeysInfo> {
    let mut backend = lock(&store)?;
    if let Backend::Token(token) = &*backend {
        if token.has_user_keys()? {
            return Err(FfiError::Argument(
                "the token already holds keys or certificates of an identity".into(),
            ));
        }
    }
    let k = UserKeys::generate(&mut **backend)?;
    Ok(UserKeysInfo {
        user_id: k.user_id.to_vec(),
        sig_key: k.sig_key.to_vec(),
        sig_point: k.sig_point.to_vec(),
        enc_key: k.enc_key.to_vec(),
        enc_point: k.enc_point.to_vec(),
    })
}

/// The user's message and the exchange values it keeps until the CA's answer (5.3.3).
#[derive(Debug, Clone, uniffi::Record)]
pub struct PendingEnrolment {
    /// The enrolment's `enrolmentId`: every record the app reads must be of its invitation.
    pub enrolment_id: Vec<u8>,
    pub message: Vec<u8>,
    pub transaction_id: Vec<u8>,
    pub sender_nonce: Vec<u8>,
}

fn pending(id: &EnrolmentId, message: ContentInfo, exchange: &Exchange) -> Res<PendingEnrolment> {
    Ok(PendingEnrolment {
        enrolment_id: id.to_vec(),
        message: message.to_der()?,
        transaction_id: exchange.transaction_id.as_bytes().to_vec(),
        sender_nonce: exchange.sender_nonce.as_bytes().to_vec(),
    })
}

fn exchange(pending: &PendingEnrolment) -> Res<Exchange> {
    Ok(Exchange {
        transaction_id: Uint::new(&pending.transaction_id)?,
        sender_nonce: OctetString::new(pending.sender_nonce.as_slice())?,
    })
}

/// The record must be of the app's enrolment, and `stored` the message the app sent.
fn own_message(invite: &Invite, stored: &ContentInfo, pending: &PendingEnrolment) -> Res<()> {
    if invite.enrolment_id()?.as_slice() != pending.enrolment_id.as_slice() {
        return Err(FfiError::Protocol(
            "the record is of another enrolment's invitation".into(),
        ));
    }
    if *stored != content_info(&pending.message)? {
        return Err(FfiError::Protocol(
            "the stored message is not the one this app sent".into(),
        ));
    }
    Ok(())
}

/// The exchange of a `PKIData` the app sent for the enrolment `enrolment_id`, read back from its
/// own copy: for an app that kept the message but lost the rest of its [`PendingEnrolment`].
#[uniffi::export]
pub fn pending_enrolment(enrolment_id: Vec<u8>, message: Vec<u8>) -> Res<PendingEnrolment> {
    let id: EnrolmentId = array(&enrolment_id, "enrolmentId")?;
    let own = content_info(&message)?;
    let exchange = cmc::user_message(&own)?.exchange;
    pending(&id, own, &exchange)
}

/// 5.3.2 and 5.3.4: the invitation of `code` checked against `CA_root` at `now`, then the
/// `PKIData` with the certification requests for `keys` in `store`. The app saves the returned
/// [`PendingEnrolment`] before it submits it, and submits the saved bytes again after a lost
/// answer from the server.
#[uniffi::export]
pub fn request_certificates(
    store: Arc<KeyStore>,
    keys: UserKeysInfo,
    ca_der: Vec<u8>,
    code_bytes: Vec<u8>,
    invite_der: Vec<u8>,
    now: UnixSeconds,
) -> Res<PendingEnrolment> {
    let invite: Invite = decode_strict(&invite_der)?;
    let code: Zeroizing<Code> = secret(code_bytes, "enrolment code")?;
    user::check_invite(&mut Curve257::new()?, &cert(&ca_der)?, &invite, &code, now)?;
    let (message, exchange) =
        user::request(&mut **lock(&store)?, &keys.keys()?, &invite, &code, now)?;
    pending(&invite.enrolment_id()?, message, &exchange)
}

/// 5.3.6: the challenge of the enrolment answered with `SK_enc` in `store`. `first` is what
/// [`request_certificates`] returned; the stored first `PKIData` must be its message. A refusal by
/// the CA is [`FfiError::Rejected`]. The app saves the returned [`PendingEnrolment`] before it
/// submits it, and submits the saved bytes again after a lost answer from the server: a new call
/// makes a new message, which the server refuses as a duplicate.
#[uniffi::export]
pub fn answer_challenge(
    store: Arc<KeyStore>,
    ca_der: Vec<u8>,
    keys: UserKeysInfo,
    record: EnrolmentRecord,
    first: PendingEnrolment,
    now: UnixSeconds,
) -> Res<PendingEnrolment> {
    let (invite, messages) = record.parts()?;
    let [sent, _] = messages_n::<2>(&messages)?;
    own_message(&invite, sent, &first)?;
    let (message, exchange) = user::answer_challenge(
        &mut **lock(&store)?,
        &mut Curve257::new()?,
        &cert(&ca_der)?,
        &keys.keys()?,
        &messages,
        &exchange(&first)?,
        now,
    )?;
    pending(&invite.enrolment_id()?, message, &exchange)
}

/// 5.3.7: the pair in the CA's last response, checked. `second` is what [`answer_challenge`]
/// returned; the stored decrypted challenge must be its message. A refusal by the CA is
/// [`FfiError::Rejected`].
#[uniffi::export]
pub fn read_certificates(
    ca_der: Vec<u8>,
    keys: UserKeysInfo,
    record: EnrolmentRecord,
    second: PendingEnrolment,
) -> Res<CertPair> {
    let (invite, messages) = record.parts()?;
    let [_, _, sent, result] = messages_n::<4>(&messages)?;
    own_message(&invite, sent, &second)?;
    let (cert_sig, cert_enc) = user::read_certificates(
        &mut Curve257::new()?,
        &cert(&ca_der)?,
        &keys.keys()?,
        &invite,
        &exchange(&second)?,
        result,
    )?;
    cert_pair(&cert_sig, &cert_enc)
}
