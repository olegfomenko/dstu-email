//! The enrolment of 5.3: the CA's signed `Invite` and the one-time code (5.3.2), and the CMC
//! exchange (5.3.3 to 5.3.7) as building blocks for each side: [`user`] generates the key pairs and
//! builds the requests and answers, [`ca`] reviews, challenges, issues or rejects, and [`status`]
//! says where a fetched enrolment stands. Nothing here talks to the server or decides a flow.

pub mod ca;
pub mod cmc;
pub mod user;

use der::asn1::{GeneralizedTime, OctetString};
use der::{Encode, Sequence};
use uapkic::dstu4145::Curve257;
use uapkic::hash;
use zeroize::Zeroizing;

use crate::asn1;
use crate::cms::{ContentInfo, SignedData};
use crate::error::{require, Error, Result};
use crate::keys::backend::KeyBackend;
use crate::keys::KeyId;
use crate::pki::algs;
use crate::pki::cert::Certificate;
use crate::pki::sig;
use crate::time::{self, UnixSeconds};

pub use cmc::FailInfo;
use cmc::{Exchange, PkiResponse, Response};

/// `InviteBody.context` (5.12.3).
pub const INVITE_CONTEXT: &str = "MAIL-INVITE-v1";
/// The label of the `enrolmentId` derivation (5.12.3).
const ENROL_ID_LABEL: &[u8] = b"MAIL-ENROL-ID-v1";
pub(crate) const DAY_SECS: UnixSeconds = 24 * 3600;
/// `T_invite`: the longest an enrolment may last (5.12.1).
pub const T_INVITE_SECS: UnixSeconds = 7 * DAY_SECS;

/// The one-time code, 128 bits (5.3.2).
pub type Code = [u8; 16];
/// `EnrolmentID ::= OCTET STRING (SIZE (16))`.
pub type EnrolmentId = [u8; 16];

/// The text form of the code: base32, lowercase, no padding, 26 characters (5.12.3). Everywhere
/// the protocol uses "the code", it is this text.
pub fn code_text(code: &Code) -> String {
    asn1::base32(code)
}

/// The code from its text, with any spaces and in either case, as a person types it.
pub fn parse_code(text: &str) -> Option<Code> {
    // sized once, so no growth leaves a copy of the code behind
    let mut compact = Zeroizing::new(String::with_capacity(text.len()));
    compact.extend(
        text.chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase()),
    );
    asn1::from_base32(&compact)
}

/// `Kupyna-256(a ‖ b)`, where either may hold a secret: the input is sized once, so no growth
/// leaves a copy behind, and both it and the digest are wiped when dropped.
pub(crate) fn kupyna256_concat(a: &[u8], b: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut input = Zeroizing::new(Vec::with_capacity(a.len() + b.len()));
    input.extend_from_slice(a);
    input.extend_from_slice(b);
    Ok(Zeroizing::new(hash::kupyna256(&input)?))
}

/// `enrolmentId = first 16 bytes of Kupyna-256("MAIL-ENROL-ID-v1" ‖ code)` (5.3.2).
pub fn enrolment_id(code: &Code) -> Result<EnrolmentId> {
    let text = Zeroizing::new(code_text(code));
    let digest = kupyna256_concat(ENROL_ID_LABEL, text.as_bytes())?;
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(id)
}

/// The CMC `identification`: `enrolmentId` in base32 (5.3.4).
pub fn identification(id: &EnrolmentId) -> String {
    asn1::base32(id)
}

/// The key of the code proof: `Kupyna-256(code ‖ identification)`, both as UTF-8 (5.3.4).
fn proof_key(code: &Code, identification: &str) -> Result<Zeroizing<[u8; 32]>> {
    let text = Zeroizing::new(code_text(code));
    kupyna256_concat(text.as_bytes(), identification.as_bytes())
}

/// The `Invite` of 5.3.2: the CA's permission for one enrolment.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Invite {
    pub body: InviteBody,
    /// The CA key's 64-byte signature over `Kupyna-256(DER(body))` (5.12.6).
    pub signature: OctetString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct InviteBody {
    pub context: String,
    pub enrolment_id: OctetString,
    pub display_name: String,
    pub validity_days: u32,
    pub expires_at: GeneralizedTime,
}

impl Invite {
    /// Signs an invitation with the CA key under `ca_key`.
    pub fn sign(
        backend: &mut dyn KeyBackend,
        ca_key: &KeyId,
        id: &EnrolmentId,
        display_name: &str,
        validity_days: u32,
        expires_at: UnixSeconds,
    ) -> Result<Invite> {
        let body = InviteBody {
            context: INVITE_CONTEXT.to_owned(),
            enrolment_id: OctetString::new(id.as_slice())?,
            display_name: display_name.to_owned(),
            validity_days,
            expires_at: time::generalized(expires_at)?,
        };
        body.check()?;
        let signature = sig::sign(backend, ca_key, &body.to_der()?)?;
        Ok(Invite {
            body,
            signature: OctetString::new(signature.as_slice())?,
        })
    }

    /// The context, the field rules and the signature by `CA_root`'s key (5.3.2).
    pub fn verify(&self, curve: &mut Curve257, ca: &Certificate) -> Result<()> {
        self.body.check()?;
        let signature = sig::from_octet_string(&self.signature)?;
        sig::verify(curve, &ca.point()?, &self.body.to_der()?, &signature)
    }

    pub fn enrolment_id(&self) -> Result<EnrolmentId> {
        asn1::fixed(&self.body.enrolment_id, "enrolmentId length")
    }

    /// The invitation names `id`: it is of that enrolment.
    pub fn check_id(&self, id: &EnrolmentId) -> Result<()> {
        require(
            self.enrolment_id()? == *id,
            "another enrolment's invitation",
        )
    }

    pub fn expires_at(&self) -> UnixSeconds {
        time::from_generalized(&self.body.expires_at)
    }

    /// How long the certificates are valid, in seconds (5.3.7).
    pub fn validity_secs(&self) -> UnixSeconds {
        UnixSeconds::from(self.body.validity_days) * DAY_SECS
    }
}

impl InviteBody {
    fn check(&self) -> Result<()> {
        require(self.context == INVITE_CONTEXT, "InviteBody.context")?;
        require(
            self.enrolment_id.as_bytes().len() == 16,
            "InviteBody.enrolmentId",
        )?;
        require(!self.display_name.is_empty(), "InviteBody.displayName")?;
        require(self.validity_days > 0, "InviteBody.validityDays")
    }
}

/// Where a fetched enrolment stands, from its invitation and messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// No request yet.
    Invited,
    /// The requests wait for the CA's review.
    Requested,
    /// The CA challenged; the user's answer is awaited.
    Challenged,
    /// The answer waits for the CA.
    PopSubmitted,
    Issued,
    Rejected(FailInfo),
    /// `expiresAt` passed before the enrolment ended.
    Expired,
}

/// The CA's response `m` to the user's message with `answered`, after its signature by
/// `CA_root`'s key and its binding to that message: the same `transactionId`, and
/// `recipientNonce` equal to its `senderNonce` (5.3.3).
pub(super) fn read_response(
    curve: &mut Curve257,
    ca: &Certificate,
    answered: &Exchange,
    m: &ContentInfo,
) -> Result<(SignedData, Response)> {
    let (signed, response) = cmc::open::<PkiResponse>(m, algs::ID_CCT_PKI_RESPONSE)?;
    signed.verify_signer(curve, &ca.point()?, algs::ID_CCT_PKI_RESPONSE)?;
    let response = Response::read(&response)?;
    require(
        response.exchange.transaction_id == answered.transaction_id,
        "transactionId",
    )?;
    require(
        response.recipient_nonce == answered.sender_nonce,
        "recipientNonce",
    )?;
    Ok((signed, response))
}

/// Who asks [`status`], with what it holds to recognise its own enrolment in what the server
/// returns.
#[derive(Clone, Copy)]
pub enum Viewer<'a> {
    /// The CA, with the code it kept: the invitation must be the code's, and the requests must
    /// name its `enrolmentId` in `identification`.
    Ca(&'a Code),
    /// The user's app, with the `enrolmentId` of its code and its own first `PKIData` as it sent
    /// it (5.3.4), `None` before it sent one: the invitation must name that `enrolmentId`, and the
    /// stored first `PKIData` must be the app's.
    User {
        id: &'a EnrolmentId,
        first: Option<&'a ContentInfo>,
    },
}

/// The status of an enrolment whose messages are, in order, those *Fetch enrolments* returns. The
/// invitation and the CA's responses are verified against `CA_root`, the enrolment must be the
/// viewer's own, and each response must answer the user's message before it: a refusal the CA did
/// not sign, signed for another message or for another enrolment, is an error, never
/// [`Status::Rejected`]. A refusal of the requests ends the enrolment even when a decrypted
/// challenge was stored after it.
pub fn status(
    curve: &mut Curve257,
    ca: &Certificate,
    viewer: Viewer<'_>,
    invite: &Invite,
    messages: &[ContentInfo],
    now: UnixSeconds,
) -> Result<Status> {
    invite.verify(curve, ca)?;
    require(messages.len() <= 4, "more than four enrolment messages")?;
    check_viewer(viewer, invite, messages.first())?;

    // each response of the CA must answer the user's message before it
    let mut failure = |answered: &ContentInfo, m: &ContentInfo| -> Result<Option<FailInfo>> {
        let answered = cmc::user_message(answered)?.exchange;
        read_response(curve, ca, &answered, m)?.1.failure()
    };
    if let [request, challenge, ..] = messages {
        match failure(request, challenge)? {
            Some(FailInfo::PopRequired) => {}
            Some(info) => return Ok(Status::Rejected(info)),
            None => return Err(Error::Profile("success before the proof of possession")),
        }
    }
    if let [_, _, pop, result] = messages {
        return match failure(pop, result)? {
            None => Ok(Status::Issued),
            Some(FailInfo::PopRequired) => {
                Err(Error::Profile("a challenge in place of the result"))
            }
            Some(info) => Ok(Status::Rejected(info)),
        };
    }

    if now >= invite.expires_at() {
        return Ok(Status::Expired);
    }
    Ok(match messages.len() {
        0 => Status::Invited,
        1 => Status::Requested,
        2 => Status::Challenged,
        _ => Status::PopSubmitted,
    })
}

/// The enrolment is the viewer's own: the invitation names its `enrolmentId`, and the first
/// `PKIData`, if stored, names it too (the CA) or is the app's own (the user).
fn check_viewer(viewer: Viewer<'_>, invite: &Invite, first: Option<&ContentInfo>) -> Result<()> {
    let id = match viewer {
        Viewer::Ca(code) => enrolment_id(code)?,
        Viewer::User { id, .. } => *id,
    };
    invite.check_id(&id)?;
    let Some(request) = first else {
        return Ok(());
    };
    match viewer {
        Viewer::Ca(_) => {
            let named = cmc::named_id(&cmc::user_message(request)?.data.control_sequence)?;
            require(named == identification(&id), "another enrolment's requests")
        }
        Viewer::User { first: own, .. } => {
            require(own == Some(request), "not the app's own requests")
        }
    }
}
