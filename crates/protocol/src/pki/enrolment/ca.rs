//! The CA's side of the enrolment: the invitation and its code (5.3.2), the review of the
//! certification requests (5.3.5), the challenge or a refusal, and the check of the decrypted
//! challenge with the issuance or a refusal (5.3.7). The CA keeps only the code and `y` between
//! visits; everything else it reads back from the enrolment.

use der::asn1::{OctetString, SetOfVec};
use der::Encode;
use uapkic::dstu4145::{CompressedPoint, Curve257};
use uapkic::hash;
use zeroize::Zeroizing;

use super::cmc::{
    self, DecryptedPop, EncryptedPop, Exchange, FailInfo, IdentifyProofV2, PkiData, PkiResponse,
    Requests, Response, UserMessage,
};
use super::{
    enrolment_id, identification, proof_key, read_response, Code, EnrolmentId, Invite, DAY_SECS,
    T_INVITE_SECS,
};
use crate::asn1;
use crate::cms::envelope::Recipient;
use crate::cms::{ContentInfo, EnvelopedData, SignedData};
use crate::error::{require, Error, Result};
use crate::keys::backend::KeyBackend;
use crate::keys::{self, point, random, KeyId};
use crate::pki::algs;
use crate::pki::cert::{self, Certificate, Kind, Request, TbsCertificate, UserSubject};
use crate::time::{UnixSeconds, SKEW_SECS};

/// A new invitation and the code it was made for.
pub struct NewInvite {
    pub code: Zeroizing<Code>,
    pub enrolment_id: EnrolmentId,
    pub invite: Invite,
}

/// The CA's certificate and the identifier of its key in the backend, which signs.
#[derive(Clone, Copy)]
pub struct CaKey<'a> {
    pub cert: &'a Certificate,
    pub key: &'a KeyId,
}

/// A user the CA has reviewed (5.3.5): the subject and the two validated public points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applicant {
    pub subject: UserSubject,
    pub pk_sig: CompressedPoint,
    pub pk_enc: CompressedPoint,
}

impl Applicant {
    /// Issues `Cert_sig` and `Cert_enc` (4.2) with random 128-bit serial numbers and the given
    /// validity.
    pub fn issue(
        &self,
        backend: &mut dyn KeyBackend,
        ca_cert: &Certificate,
        ca_key: &KeyId,
        not_before: UnixSeconds,
        not_after: UnixSeconds,
    ) -> Result<(Certificate, Certificate)> {
        let issuer_ski = ca_cert.ski()?;
        let subject = cert::user_name(&self.subject.user_id, &self.subject.display_name)?;
        let mut issue_one = |kind, point: &CompressedPoint| -> Result<Certificate> {
            let serial: [u8; 16] = random::combined_array(backend)?;
            TbsCertificate::build(&Request {
                kind,
                serial: &serial,
                issuer: &ca_cert.tbs_certificate.subject,
                subject: &subject,
                not_before,
                not_after,
                point,
                issuer_ski: &issuer_ski,
            })?
            .issue(backend, ca_key)
        };
        let cert_sig = issue_one(Kind::UserSig, &self.pk_sig)?;
        let cert_enc = issue_one(Kind::UserEnc, &self.pk_enc)?;
        Ok((cert_sig, cert_enc))
    }
}

/// An enrolment as the CA holds it: the code it kept, and the invitation and messages it fetched.
#[derive(Clone, Copy)]
pub struct Enrolment<'a> {
    pub code: &'a Code,
    pub invite: &'a Invite,
    pub messages: &'a [ContentInfo],
}

/// 5.3.2: a fresh code from the combined randomness of 5.7 and the invitation for it, signed with
/// the CA key. `expires_at` must be after `now` and at most `T_invite` ahead, and certificates of
/// `validity_days` issued by then must end within `CA_root` (4.2).
pub fn invite(
    backend: &mut dyn KeyBackend,
    ca: CaKey<'_>,
    display_name: &str,
    validity_days: u32,
    expires_at: UnixSeconds,
    now: UnixSeconds,
) -> Result<NewInvite> {
    require(
        expires_at > now && expires_at - now <= T_INVITE_SECS,
        "invitation lifetime",
    )?;
    // certificates issued as late as `expiresAt` must still end within `CA_root` (4.2)
    let validity = UnixSeconds::from(validity_days) * DAY_SECS;
    require(
        expires_at.saturating_add(validity) <= ca.cert.not_after(),
        "certificates would outlive CA_root",
    )?;
    let code = Zeroizing::new(random::combined_array::<16>(backend)?);
    let id = enrolment_id(&code)?;
    let invite = Invite::sign(
        backend,
        ca.key,
        &id,
        display_name,
        validity_days,
        expires_at,
    )?;
    Ok(NewInvite {
        code,
        enrolment_id: id,
        invite,
    })
}

/// A failure of the request's own making becomes a refusal with `info`; a failure of the CA's
/// machinery (token, store, primitives) stays what it is.
fn refuse(info: FailInfo, why: &'static str) -> impl Fn(Error) -> Error {
    move |e| match e {
        Error::Der(_)
        | Error::Profile(_)
        | Error::Signature
        | Error::InvalidPoint(_)
        | Error::BadLength { .. } => Error::Rejected { info, why },
        other => other,
    }
}

fn check(cond: bool, info: FailInfo, why: &'static str) -> Result<()> {
    require(cond, why).map_err(refuse(info, why))
}

/// The reviewed first `PKIData`: its exchange and requests.
struct First {
    exchange: Exchange,
    requests: Requests,
    data: PkiData,
}

/// The six checks of 5.3.5 on the first `PKIData` of the enrolment of `code`. A failed check is
/// [`Error::Rejected`] with the `failInfo` the CA answers with: `badIdentity` for the code proof,
/// `badMessageCheck` for a signature, `badRequest` otherwise. An invitation that is not the code's,
/// or requests whose `identification` names another enrolment, are a plain error: they belong to
/// another enrolment, and the CA answers nothing.
fn review_first(
    curve: &mut Curve257,
    ca: &Certificate,
    code: &Code,
    invite: &Invite,
    request: &ContentInfo,
    now: UnixSeconds,
) -> Result<(Applicant, First)> {
    use FailInfo::{BadIdentity, BadMessageCheck, BadRequest};
    require(now < invite.expires_at(), "invitation expired")?;
    let id = enrolment_id(code)?;

    // 1. the invitation is the CA's own, for this enrolment. Not so is no request to refuse but
    // another enrolment's, which the CA must not answer: a refusal bound to its nonces would end
    // that enrolment
    invite.verify(curve, ca)?;
    invite.check_id(&id)?;

    // the form of 5.3.4, read before the checks that need its parts (6 below completes it)
    let form = refuse(BadRequest, "request format");
    let form_ok = |ok| check(ok, BadRequest, "request format");
    let UserMessage {
        signed,
        data,
        exchange,
    } = cmc::user_message(request).map_err(&form)?;
    let c = &data.control_sequence;
    form_ok(data.sequences_empty() && c.len() == 4)?;
    let ident = cmc::named_id(c).map_err(&form)?;
    let proof: IdentifyProofV2 = c[3]
        .value(cmc::BP_FOURTH, algs::ID_CMC_IDENTITY_PROOF_V2)
        .map_err(&form)?;
    let requests = Requests::of(&data.req_sequence).map_err(&form)?;

    // 2. the code proof; requests naming another enrolment are that enrolment's, not refused here
    require(ident == identification(&id), "another enrolment's requests")?;
    // a proof under other algorithms or of another length does not verify with the code either
    let identity = refuse(BadIdentity, "code proof");
    algs::expect(&proof.proof_alg_id, &algs::digest(), "proofAlgID").map_err(&identity)?;
    algs::expect(&proof.mac_alg_id, &algs::kmac(), "macAlgID").map_err(&identity)?;
    let key = proof_key(code, &ident)?;
    let expected = hash::kmac256(key.as_slice(), &data.req_sequence.to_der()?)?;
    let witness: [u8; 32] = asn1::fixed(&proof.witness, "witness").map_err(&identity)?;
    check(
        hash::tags_equal(&expected, &witness),
        BadIdentity,
        "code proof",
    )?;

    // 3. both points valid (5.11)
    let info = &requests.tcr.certification_request.info;
    let pk_sig = keys::point_from_spki(&info.subject_pk_info).map_err(&form)?;
    let pk_enc = keys::point_from_spki(&requests.template.public_key).map_err(&form)?;
    for p in [&pk_sig, &pk_enc] {
        point::validate(curve, p).map_err(refuse(BadRequest, "public key"))?;
    }
    check(pk_sig != pk_enc, BadRequest, "SK_enc is SK_sig (4.1)")?;

    // 4. the PKCS #10 signature and the SignedData signature by PK_sig, sid its SKI
    let signatures = |e: Error| match e {
        Error::Signature => refuse(BadMessageCheck, "signature")(e),
        other => refuse(BadRequest, "request format")(other),
    };
    let (subject, _) = requests
        .tcr
        .certification_request
        .verify(curve)
        .map_err(signatures)?;
    // any failure of the SignedData signature, sid included, is this check
    signed
        .verify_signer(curve, &pk_sig, algs::ID_CCT_PKI_DATA)
        .map_err(refuse(BadMessageCheck, "signature"))?;

    // 5. both subjects UID=<UserID of PK_sig>, CN=<Invite displayName>
    let expected = UserSubject {
        user_id: keys::user_id_of_point(&pk_sig)?,
        display_name: invite.body.display_name.clone(),
    };
    let name = cert::user_name(&expected.user_id, &expected.display_name)?;
    check(
        subject == expected && info.subject == name && requests.template.subject == name,
        BadRequest,
        "subject",
    )?;

    // 6. the rest of the form: no certificates, the crm's SKI
    form_ok(signed.certificates.is_none())?;
    form_ok(requests.template.extensions == vec![cert::ski_extension(&pk_enc)?])?;

    Ok((
        Applicant {
            subject: expected,
            pk_sig,
            pk_enc,
        },
        First {
            exchange,
            requests,
            data,
        },
    ))
}

/// 5.3.5: the checks of the enrolment's one message, the certification requests, for the review.
/// `Ok` with the applicant when all pass; [`Error::Rejected`] with the `failInfo` and the check
/// when one fails.
pub fn review(
    curve: &mut Curve257,
    ca: &Certificate,
    e: Enrolment<'_>,
    now: UnixSeconds,
) -> Result<Applicant> {
    let [request] = e.messages else {
        return Err(Error::Profile("one enrolment message"));
    };
    Ok(review_first(curve, ca, e.code, e.invite, request, now)?.0)
}

/// A `PKIResponse` signed with the CA key that answers `answered` (5.3.5, 5.3.7): `success` when
/// `failure` is `None`, else `failed` with that `failInfo`.
fn respond(
    backend: &mut dyn KeyBackend,
    ca_key: &KeyId,
    answered: &Exchange,
    failure: Option<FailInfo>,
    encrypted_pop: Option<&EncryptedPop>,
    certificates: Option<SetOfVec<Certificate>>,
    now: UnixSeconds,
) -> Result<ContentInfo> {
    let exchange = Exchange::fresh(backend, Some(answered.transaction_id.clone()))?;
    let pop = encrypted_pop
        .map(|pop| cmc::control(cmc::BP_ENCRYPTED_POP, algs::ID_CMC_ENCRYPTED_POP, pop))
        .transpose()?;
    let controls = exchange.controls(
        [
            cmc::recipient_nonce(&answered.sender_nonce)?,
            cmc::status(failure)?,
        ]
        .into_iter()
        .chain(pop),
    )?;
    let response = PkiResponse::new(controls);
    let signed = SignedData::sign(
        backend,
        ca_key,
        algs::ID_CCT_PKI_RESPONSE,
        response.to_der()?,
        now,
        certificates,
    )?;
    ContentInfo::signed(&signed)
}

/// 5.3.5 after the operator's approval: the checks again, then the challenge `y`, encrypted to
/// `PK_enc` as a message is (5.7), in the `PKIResponse` signed with the CA key. Returns the
/// response and `y`, which the CA keeps with the code until 5.3.7.
pub fn challenge(
    backend: &mut dyn KeyBackend,
    curve: &mut Curve257,
    ca: CaKey<'_>,
    e: Enrolment<'_>,
    now: UnixSeconds,
) -> Result<(ContentInfo, Zeroizing<[u8; 32]>)> {
    let [request] = e.messages else {
        return Err(Error::Profile("one enrolment message"));
    };
    let (applicant, first) = review_first(curve, ca.cert, e.code, e.invite, request, now)?;
    let y = Zeroizing::new(random::combined_array::<32>(backend)?);
    let envelope = EnvelopedData::seal_random(
        backend,
        &[Recipient {
            ski: keys::key_id(&applicant.pk_enc)?,
            point: applicant.pk_enc,
        }],
        algs::ID_DATA,
        y.as_slice(),
    )?;
    let pop = EncryptedPop {
        request: first.requests.crm.clone(),
        cms: ContentInfo::enveloped(&envelope)?,
        the_pop_alg_id: algs::kmac(),
        witness_alg_id: algs::digest(),
        witness: OctetString::new(hash::kupyna256(y.as_slice())?.as_slice())?,
    };
    let response = respond(
        backend,
        ca.key,
        &first.exchange,
        Some(FailInfo::PopRequired),
        Some(&pop),
        None,
        now,
    )?;
    Ok((response, y))
}

/// A refusal of the user's last `PKIData` with `info` (5.3.5, 5.3.7), signed with the CA key.
/// Only its exchange controls are read, without verifying it.
pub fn reject(
    backend: &mut dyn KeyBackend,
    ca_key: &KeyId,
    request: &ContentInfo,
    info: FailInfo,
    now: UnixSeconds,
) -> Result<ContentInfo> {
    require(
        info != FailInfo::PopRequired,
        "popRequired is not a refusal",
    )?;
    let exchange = cmc::user_message(request)?.exchange;
    respond(backend, ca_key, &exchange, Some(info), None, None, now)
}

/// How the enrolment ended at the CA (5.3.7).
pub enum Finished {
    /// `Cert_sig` and `Cert_enc`, to list before the response is posted, and the response with
    /// them.
    Issued {
        cert_sig: Box<Certificate>,
        cert_enc: Box<Certificate>,
        response: ContentInfo,
    },
    /// The refusal and why.
    Rejected {
        info: FailInfo,
        response: ContentInfo,
    },
}

/// The checks of 5.3.7 on the second `PKIData`, against the reviewed first one and the CA's own
/// challenge. A failure is [`Error::Rejected`]: `popFailed` for a wrong proof, `badMessageCheck`
/// for the signature, `badRequest` otherwise.
fn check_pop(
    curve: &mut Curve257,
    applicant: &Applicant,
    first: &First,
    challenge: &Response,
    answer: &UserMessage,
    y: &[u8; 32],
) -> Result<()> {
    use FailInfo::{BadMessageCheck, BadRequest, PopFailed};
    let form = refuse(BadRequest, "answer format");
    let form_ok = |ok| check(ok, BadRequest, "answer format");
    let (data, c) = (&answer.data, &answer.data.control_sequence);

    // the form, and the exchange: the same transaction, answering the challenge
    form_ok(c.len() == 4 && data.sequences_empty())?;
    check(
        answer.exchange.transaction_id == first.exchange.transaction_id,
        BadRequest,
        "transactionId",
    )?;
    let recipient_nonce: OctetString = c[2]
        .value(cmc::BP_THIRD, algs::ID_CMC_RECIPIENT_NONCE)
        .map_err(&form)?;
    check(
        recipient_nonce == challenge.exchange.sender_nonce,
        BadRequest,
        "recipientNonce",
    )?;

    // signed by PK_sig, without certificates, over the same requests
    answer
        .signed
        .verify_signer(curve, &applicant.pk_sig, algs::ID_CCT_PKI_DATA)
        .map_err(refuse(BadMessageCheck, "signature"))?;
    form_ok(answer.signed.certificates.is_none())?;
    check(
        data.req_sequence.to_der()? == first.data.req_sequence.to_der()?,
        BadRequest,
        "reqSequence",
    )?;

    // the decrypted challenge: thePOP over the crm under y
    let pop: DecryptedPop = c[3]
        .value(cmc::BP_FOURTH, algs::ID_CMC_DECRYPTED_POP)
        .map_err(&form)?;
    check(pop.body_part_id == cmc::BP_CRM, BadRequest, "decryptedPOP")?;
    algs::expect(&pop.the_pop_alg_id, &algs::kmac(), "thePOPAlgID").map_err(&form)?;
    let the_pop: [u8; 32] = asn1::fixed(&pop.the_pop, "thePOP").map_err(&form)?;
    let expected = hash::kmac256(y, &first.requests.crm.to_der()?)?;
    check(
        hash::tags_equal(&expected, &the_pop),
        PopFailed,
        "proof of possession",
    )
}

/// 5.3.7: the enrolment's three messages (the requests, the CA's challenge, the answer) and the
/// kept `y`. The requests are reviewed again and the challenge must be the CA's own answer to
/// them; then the answer is checked. If it passes, the pair is issued, valid from `now` less the
/// clock skew for `validityDays`, and the success response carries it; else the refusal. A `y`
/// that is not the stored challenge's is an error, not a refusal. The CA posts the bytes it keeps:
/// after a lost answer from the server it posts the same challenge (with its `y`) or the same
/// result again, never a new one.
pub fn finish(
    backend: &mut dyn KeyBackend,
    curve: &mut Curve257,
    ca: CaKey<'_>,
    e: Enrolment<'_>,
    y: &[u8; 32],
    now: UnixSeconds,
) -> Result<Finished> {
    let [request, challenge, answer] = e.messages else {
        return Err(Error::Profile("three enrolment messages"));
    };

    // the requests reviewed again
    let (applicant, first) = review_first(curve, ca.cert, e.code, e.invite, request, now)?;

    // the challenge is ours: signed with the CA key, answering these requests
    let (_, challenge) = read_response(curve, ca.cert, &first.exchange, challenge)?;
    require(
        challenge.failure()? == Some(FailInfo::PopRequired),
        "not the CA's challenge to these requests",
    )?;

    // the kept y must be the one of the stored challenge: a challenge made again after a lost
    // answer from the server has another y, and checking the proof against it would refuse an
    // honest user
    let witness = challenge
        .encrypted_pop
        .as_ref()
        .ok_or(Error::Profile("encryptedPOP absent"))?
        .witness
        .as_bytes();
    require(
        hash::kupyna256(y)?.as_slice() == witness,
        "the kept y is not the stored challenge's",
    )?;

    // the answer read and checked
    let answer = cmc::user_message(answer)?;
    let (failure, certificates, issued) =
        match check_pop(curve, &applicant, &first, &challenge, &answer, y) {
            Ok(()) => {
                let not_before = now.saturating_sub(SKEW_SECS);
                let not_after = not_before.saturating_add(e.invite.validity_secs());
                require(
                    not_after <= ca.cert.not_after(),
                    "certificates would outlive CA_root",
                )?;
                let (cert_sig, cert_enc) =
                    applicant.issue(backend, ca.cert, ca.key, not_before, not_after)?;
                let certificates = SetOfVec::try_from([cert_sig.clone(), cert_enc.clone()])?;
                (None, Some(certificates), Ok((cert_sig, cert_enc)))
            }
            Err(Error::Rejected { info, .. }) => (Some(info), None, Err(info)),
            Err(e) => return Err(e),
        };

    // the pair issued in the success response, or the refusal
    let response = respond(
        backend,
        ca.key,
        &answer.exchange,
        failure,
        None,
        certificates,
        now,
    )?;
    Ok(match issued {
        Ok((cert_sig, cert_enc)) => Finished::Issued {
            cert_sig: Box::new(cert_sig),
            cert_enc: Box::new(cert_enc),
            response,
        },
        Err(info) => Finished::Rejected { info, response },
    })
}
