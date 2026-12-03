//! The user's side of the enrolment: the invitation check (5.3.2), the `PKIData` with the
//! certification requests (5.3.4), the answer to the challenge (5.3.6) and the check of the issued
//! certificates (5.3.7). Between the steps the app keeps the first `PKIData` and the latest
//! [`Exchange`].

use der::asn1::OctetString;
use der::Encode;
use uapkic::dstu4145::{CompressedPoint, Curve257};
use uapkic::hash;
use zeroize::Zeroizing;

use super::cmc::{
    self, CertReqMsg, CertRequest, CertTemplate, DecryptedPop, Exchange, IdentifyProofV2, PkiData,
    Requests, TaggedCertificationRequest, TaggedRequest,
};
use super::{enrolment_id, identification, proof_key, read_response, Code, FailInfo, Invite};
use crate::asn1;
use crate::cms::{ContentInfo, SignedData};
use crate::error::{require, Error, Result};
use crate::keys::backend::{KeyBackend, KeyUsage};
use crate::keys::{self, KeyId, UserId};
use crate::pki::algs;
use crate::pki::cert::{self, Certificate, Kind, UserSubject};
use crate::pki::csr::CertificationRequest;
use crate::time::UnixSeconds;

/// The user's two key pairs after `GenerateKeyPair(sig)` and `GenerateKeyPair(enc)` (5.3.4), and
/// the UserID they define (4.4).
#[derive(Debug, Clone)]
pub struct UserKeys {
    pub user_id: UserId,
    pub sig_key: KeyId,
    pub sig_point: CompressedPoint,
    pub enc_key: KeyId,
    pub enc_point: CompressedPoint,
}

impl UserKeys {
    pub fn generate(backend: &mut dyn KeyBackend) -> Result<UserKeys> {
        let (sig_key, sig_point) = backend.generate(KeyUsage::Sign)?;
        let (enc_key, enc_point) = backend.generate(KeyUsage::Derive)?;
        Ok(UserKeys {
            user_id: keys::user_id_of_point(&sig_point)?,
            sig_key,
            sig_point,
            enc_key,
            enc_point,
        })
    }
}

/// The invitation of `code` (5.3.2): signed by `CA_root`, naming the `enrolmentId` of the code,
/// and not expired at `now`.
pub fn check_invite(
    curve: &mut Curve257,
    ca: &Certificate,
    invite: &Invite,
    code: &Code,
    now: UnixSeconds,
) -> Result<()> {
    invite.verify(curve, ca)?;
    invite.check_id(&enrolment_id(code)?)?;
    require(now < invite.expires_at(), "invitation expired")
}

/// The signed `ContentInfo` of a `PKIData` from `SK_sig` (5.3.3).
fn sign(
    backend: &mut dyn KeyBackend,
    keys: &UserKeys,
    data: &PkiData,
    now: UnixSeconds,
) -> Result<ContentInfo> {
    let signed = SignedData::sign(
        backend,
        &keys.sig_key,
        algs::ID_CCT_PKI_DATA,
        data.to_der()?,
        now,
        None,
    )?;
    ContentInfo::signed(&signed)
}

/// 5.3.4: the `PKIData` with both certification requests and the code proof, signed by `SK_sig`.
/// Returns it with the exchange the CA's answer must echo.
pub fn request(
    backend: &mut dyn KeyBackend,
    keys: &UserKeys,
    invite: &Invite,
    code: &Code,
    now: UnixSeconds,
) -> Result<(ContentInfo, Exchange)> {
    let id = enrolment_id(code)?;
    invite.check_id(&id)?;

    // tcr for PK_sig and crm for PK_enc, both named UID=<UserID>, CN=<Invite displayName>
    let display_name = &invite.body.display_name;
    let tcr = TaggedCertificationRequest {
        body_part_id: cmc::BP_TCR,
        certification_request: CertificationRequest::build(
            backend,
            &keys.sig_key,
            display_name,
            &keys.sig_point,
        )?,
    };
    let crm = CertReqMsg {
        cert_req: CertRequest {
            cert_req_id: cmc::BP_CRM,
            cert_template: CertTemplate {
                subject: cert::user_name(&keys.user_id, display_name)?,
                public_key: keys::spki(&keys.enc_point)?,
                extensions: vec![cert::ski_extension(&keys.enc_point)?],
            },
        },
    };
    let req_sequence = vec![TaggedRequest::Tcr(tcr), TaggedRequest::Crm(crm)];

    // the code proof over the requests, keyed by the code and the identification
    let ident = identification(&id);
    let key = proof_key(code, &ident)?;
    let witness = hash::kmac256(key.as_slice(), &req_sequence.to_der()?)?;
    let proof = IdentifyProofV2 {
        proof_alg_id: algs::digest(),
        mac_alg_id: algs::kmac(),
        witness: OctetString::new(witness.as_slice())?,
    };

    let exchange = Exchange::fresh(backend, None)?;
    let controls = exchange.controls([
        cmc::control(cmc::BP_THIRD, algs::ID_CMC_IDENTIFICATION, &ident)?,
        cmc::control(cmc::BP_FOURTH, algs::ID_CMC_IDENTITY_PROOF_V2, &proof)?,
    ])?;
    let data = PkiData::new(controls, req_sequence);
    Ok((sign(backend, keys, &data, now)?, exchange))
}

/// 5.3.6: decrypts the challenge with `SK_enc` and answers it with the second `PKIData`, signed by
/// `SK_sig`. `messages` are the enrolment's first two: the app's own first `PKIData` and the CA's
/// challenge; `pending` is the exchange the app sent. A refusal by the CA is [`Error::Rejected`].
/// Returns the answer with the exchange it sent.
pub fn answer_challenge(
    backend: &mut dyn KeyBackend,
    curve: &mut Curve257,
    ca: &Certificate,
    keys: &UserKeys,
    messages: &[ContentInfo],
    pending: &Exchange,
    now: UnixSeconds,
) -> Result<(ContentInfo, Exchange)> {
    let [first, challenge] = messages else {
        return Err(Error::Profile("two enrolment messages"));
    };

    // the CA's challenge to the message the app sent
    let (signed, response) = read_response(curve, ca, pending, challenge)?;
    require(
        signed.certificates.is_none(),
        "certificates in the challenge",
    )?;
    let pop = response.challenge()?;

    // for the app's own keys: the first PKIData comes back from the server
    let (_, first_data) = cmc::open::<PkiData>(first, algs::ID_CCT_PKI_DATA)?;
    let requests = Requests::of(&first_data.req_sequence)?;
    let sig_spki = &requests.tcr.certification_request.info.subject_pk_info;
    require(
        keys::point_from_spki(sig_spki)? == keys.sig_point
            && keys::point_from_spki(&requests.template.public_key)? == keys.enc_point,
        "the requests are not for these keys",
    )?;
    require(pop.request == requests.crm, "EncryptedPOP.request")?;

    // y decrypted with SK_enc, and checked against the witness
    algs::expect(&pop.the_pop_alg_id, &algs::kmac(), "thePOPAlgID")?;
    algs::expect(&pop.witness_alg_id, &algs::digest(), "witnessAlgID")?;
    let envelope = pop.cms.enveloped_data()?;
    let y = Zeroizing::new(envelope.open(backend, curve, &keys.enc_key, algs::ID_DATA)?);
    require(y.len() == 32, "challenge length")?;
    let witness: [u8; 32] = asn1::fixed(&pop.witness, "witness length")?;
    require(
        hash::tags_equal(&hash::kupyna256(&y)?, &witness),
        "challenge witness",
    )?;

    // the answer: thePOP over the crm, in the same transaction
    let the_pop = DecryptedPop {
        body_part_id: cmc::BP_CRM,
        the_pop_alg_id: algs::kmac(),
        the_pop: OctetString::new(hash::kmac256(&y, &requests.crm.to_der()?)?.as_slice())?,
    };
    let exchange = Exchange::fresh(backend, Some(pending.transaction_id.clone()))?;
    let controls = exchange.controls([
        cmc::recipient_nonce(&response.exchange.sender_nonce)?,
        cmc::control(cmc::BP_FOURTH, algs::ID_CMC_DECRYPTED_POP, &the_pop)?,
    ])?;
    let data = PkiData::new(controls, first_data.req_sequence);
    Ok((sign(backend, keys, &data, now)?, exchange))
}

/// 5.3.7: the certificates of the CA's last response, checked: issued by `CA_root` with the
/// profile, for `PK_sig` and `PK_enc`, subjects `UID=<own UserID>, CN=<Invite displayName>`, valid
/// for exactly `validityDays` of the invitation, which is verified too. A refusal is
/// [`Error::Rejected`]. Returns `(Cert_sig, Cert_enc)`.
/// The time check is the certificates' own `notBefore`, since the app has no server clock yet.
pub fn read_certificates(
    curve: &mut Curve257,
    ca: &Certificate,
    keys: &UserKeys,
    invite: &Invite,
    pending: &Exchange,
    result: &ContentInfo,
) -> Result<(Certificate, Certificate)> {
    invite.verify(curve, ca)?;
    let (signed, response) = read_response(curve, ca, pending, result)?;
    if let Some(info) = response.failure()? {
        require(
            info != FailInfo::PopRequired,
            "a challenge in place of the result",
        )?;
        require(signed.certificates.is_none(), "certificates in a refusal")?;
        return Err(Error::Rejected {
            info,
            why: "refused by the CA",
        });
    }
    let certs = signed
        .certificates
        .as_ref()
        .ok_or(Error::Profile("certificates absent"))?;
    require(certs.len() == 2, "certificates count")?;
    let pick = |point: &[u8; 33]| -> Result<Certificate> {
        for c in certs.iter() {
            if &c.point()? == point {
                return Ok(c.clone());
            }
        }
        Err(Error::Profile("certificate for the key absent"))
    };
    let cert_sig = pick(&keys.sig_point)?;
    let cert_enc = pick(&keys.enc_point)?;
    let subject = UserSubject {
        user_id: keys.user_id,
        display_name: invite.body.display_name.clone(),
    };
    for (c, kind) in [(&cert_sig, Kind::UserSig), (&cert_enc, Kind::UserEnc)] {
        c.validate_user(curve, kind, ca, c.not_before())?;
        require(c.user_subject()? == subject, "certificate subject")?;
        require(
            c.not_after().checked_sub(c.not_before()) == Some(invite.validity_secs()),
            "certificate validity",
        )?;
    }
    Ok((cert_sig, cert_enc))
}
