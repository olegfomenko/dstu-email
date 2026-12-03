//! The client flows of 5.3, 5.5, 5.7 and 5.8 end to end in local mode.

use std::collections::{HashMap, HashSet};

use der::Encode;
use protocol::auth::Challenge;
use protocol::cms::{ContentInfo, SignedData, SignerIdentifier};
use protocol::keys::backend::{KeyBackend, KeyUsage};
use protocol::keys::soft::{MemoryStore, SoftBackend};
use protocol::keys::{MessageId, UserId};
use protocol::message::receive::{self, Directory, Failure, Receiver, Seen, Unreachable};
use protocol::message::send::{self, Attachment, Draft, Lookup, Sender};
use protocol::pki::algs;
use protocol::pki::cert::{self, Certificate, Kind, Request, TbsCertificate};
use protocol::pki::enrolment::ca::{self as ca_side, Applicant, CaKey, Finished};
use protocol::pki::enrolment::cmc::{self, Exchange};
use protocol::pki::enrolment::user::{self, UserKeys};
use protocol::pki::enrolment::{self, Code, FailInfo, Invite, Status, Viewer};
use protocol::KeyId;
use protocol::{time, Error};
use uapkic::dstu4145::Curve257;

const NOW: u64 = 1_800_000_000;
const TWO_YEARS: u64 = 2 * 365 * 24 * 3600;

fn backend() -> SoftBackend {
    SoftBackend::new(Box::new(MemoryStore::new())).unwrap()
}

struct Ca {
    backend: SoftBackend,
    key: KeyId,
    cert: Certificate,
}

fn new_ca() -> Ca {
    let mut backend = backend();
    let (key, point) = backend.generate(KeyUsage::Sign).unwrap();
    let name = cert::ca_name("Example Mail CA").unwrap();
    let serial: [u8; 16] = uapkic::drbg::random_array().unwrap();
    let cert = TbsCertificate::build(&Request {
        kind: Kind::Ca,
        serial: &serial,
        issuer: &name,
        subject: &name,
        not_before: NOW - 3600,
        not_after: NOW + 5 * TWO_YEARS,
        point: &point,
        issuer_ski: &key,
    })
    .unwrap()
    .issue(&mut backend, &key)
    .unwrap();
    Ca { backend, key, cert }
}

struct User {
    backend: SoftBackend,
    keys: UserKeys,
    cert_sig: Certificate,
    cert_enc: Certificate,
}

const VALIDITY_DAYS: u32 = 730;

/// An enrolment as the CA holds it.
fn held<'a>(
    code: &'a Code,
    invite: &'a Invite,
    messages: &'a [ContentInfo],
) -> ca_side::Enrolment<'a> {
    ca_side::Enrolment {
        code,
        invite,
        messages,
    }
}

/// An invitation from `ca` for `display_name`, valid for an hour.
fn invite(ca: &mut Ca, display_name: &str) -> (Code, Invite) {
    let new = ca_side::invite(
        &mut ca.backend,
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        display_name,
        VALIDITY_DAYS,
        NOW + 3600,
        NOW,
    )
    .unwrap();
    assert_eq!(
        new.enrolment_id,
        enrolment::enrolment_id(&new.code).unwrap()
    );
    (*new.code, new.invite)
}

/// A user's side up to the first `PKIData` (5.3.4).
struct Applying {
    backend: SoftBackend,
    keys: UserKeys,
    first: ContentInfo,
    exchange: Exchange,
}

fn apply(ca: &Ca, code: &Code, invite: &Invite) -> Applying {
    let mut curve = Curve257::new().unwrap();
    user::check_invite(&mut curve, &ca.cert, invite, code, NOW).unwrap();
    let mut backend = backend();
    let keys = UserKeys::generate(&mut backend).unwrap();
    let (first, exchange) = user::request(&mut backend, &keys, invite, code, NOW).unwrap();
    Applying {
        backend,
        keys,
        first,
        exchange,
    }
}

/// The status of an enrolment at `NOW`, also checking every message stays well under the 8 KiB
/// body limit of the enrolment operations.
fn status_of(ca: &Certificate, code: &Code, invite: &Invite, messages: &[ContentInfo]) -> Status {
    for m in messages {
        assert!(m.to_der().unwrap().len() < 4096);
    }
    let mut curve = Curve257::new().unwrap();
    let by_ca = enrolment::status(&mut curve, ca, Viewer::Ca(code), invite, messages, NOW).unwrap();
    let by_user = enrolment::status(
        &mut curve,
        ca,
        Viewer::User {
            id: &invite.enrolment_id().unwrap(),
            first: messages.first(),
        },
        invite,
        messages,
        NOW,
    )
    .unwrap();
    assert_eq!(by_ca, by_user);
    by_ca
}

/// 5.3 in full: invitation, requests, review, challenge, answer, issuance, the user's checks.
fn register(ca: &mut Ca, display_name: &str) -> User {
    let mut curve = Curve257::new().unwrap();
    let (code, invite) = invite(ca, display_name);
    let mut a = apply(ca, &code, &invite);
    assert_eq!(status_of(&ca.cert, &code, &invite, &[]), Status::Invited);
    assert_eq!(
        status_of(&ca.cert, &code, &invite, &[a.first.clone()]),
        Status::Requested
    );

    let applicant = ca_side::review(
        &mut curve,
        &ca.cert,
        held(&code, &invite, std::slice::from_ref(&a.first)),
        NOW,
    )
    .unwrap();
    assert_eq!(applicant.subject.user_id, a.keys.user_id);
    assert_eq!(applicant.subject.display_name, display_name);
    let (challenge, y) = ca_side::challenge(
        &mut ca.backend,
        &mut curve,
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        held(&code, &invite, std::slice::from_ref(&a.first)),
        NOW,
    )
    .unwrap();
    assert_eq!(
        status_of(
            &ca.cert,
            &code,
            &invite,
            &[a.first.clone(), challenge.clone()]
        ),
        Status::Challenged
    );
    let (answer, exchange) = user::answer_challenge(
        &mut a.backend,
        &mut curve,
        &ca.cert,
        &a.keys,
        &[a.first.clone(), challenge.clone()],
        &a.exchange,
        NOW,
    )
    .unwrap();
    let three = [a.first.clone(), challenge.clone(), answer.clone()];
    assert_eq!(
        status_of(&ca.cert, &code, &invite, &three),
        Status::PopSubmitted
    );
    let Finished::Issued {
        cert_sig,
        cert_enc,
        response,
    } = ca_side::finish(
        &mut ca.backend,
        &mut curve,
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        held(&code, &invite, &three),
        &y,
        NOW,
    )
    .unwrap()
    else {
        panic!("not issued");
    };
    let (cert_sig, cert_enc) = (*cert_sig, *cert_enc);
    let four = [a.first.clone(), challenge, answer, response.clone()];
    assert_eq!(status_of(&ca.cert, &code, &invite, &four), Status::Issued);
    let (s, e) =
        user::read_certificates(&mut curve, &ca.cert, &a.keys, &invite, &exchange, &response)
            .unwrap();
    assert_eq!((&s, &e), (&cert_sig, &cert_enc));
    cert_sig
        .validate_user(&mut curve, Kind::UserSig, &ca.cert, NOW)
        .unwrap();
    cert_enc
        .validate_user(&mut curve, Kind::UserEnc, &ca.cert, NOW)
        .unwrap();
    assert_eq!(cert_sig.ski().unwrap(), a.keys.sig_key);
    assert_eq!(cert_enc.ski().unwrap(), a.keys.enc_key);
    assert_eq!(
        cert_sig.not_after() - cert_sig.not_before(),
        u64::from(VALIDITY_DAYS) * 24 * 3600
    );
    assert_eq!(
        cmc::requested_keys(&a.first).unwrap(),
        (a.keys.user_id, a.keys.sig_key, a.keys.enc_key)
    );
    User {
        backend: a.backend,
        keys: a.keys,
        cert_sig,
        cert_enc,
    }
}

fn rejected(r: Result<impl std::fmt::Debug, Error>) -> FailInfo {
    match r {
        Err(Error::Rejected { info, .. }) => info,
        other => panic!("not a refusal: {other:?}"),
    }
}

/// The sender view of a user, borrowing only its certificates so the backend stays free.
fn sender<'a>(keys: &UserKeys, cert_sig: &'a Certificate, cert_enc: &'a Certificate) -> Sender<'a> {
    Sender {
        user_id: keys.user_id,
        cert_sig,
        cert_enc,
    }
}

fn lookup(u: &User) -> Lookup<'_> {
    Lookup {
        user_id: u.keys.user_id,
        cert_sig: &u.cert_sig,
        cert_enc: &u.cert_enc,
    }
}

fn receiver<'a>(keys: &UserKeys, ca: &'a Certificate) -> Receiver<'a> {
    Receiver {
        user_id: keys.user_id,
        enc_key: keys.enc_key,
        ca,
    }
}

// ---- 5.3 ----

#[test]
fn enrolment_issues_a_valid_pair() {
    let mut ca = new_ca();
    register(&mut ca, "Alice");
}

#[test]
fn code_text_and_enrolment_id() {
    let code: Code = [0xa5; 16];
    let text = enrolment::code_text(&code);
    assert_eq!(text.len(), 26);
    let grouped: String = text
        .to_uppercase()
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(enrolment::parse_code(&grouped), Some(code));
    assert_eq!(enrolment::parse_code("not a code"), None);
    assert_ne!(
        enrolment::enrolment_id(&code).unwrap(),
        enrolment::enrolment_id(&[0x5a; 16]).unwrap()
    );
}

#[test]
fn the_invitation_is_checked_by_the_user() {
    let mut ca = new_ca();
    let mut other = new_ca();
    let mut curve = Curve257::new().unwrap();
    let (code, invite) = invite(&mut ca, "Alice");
    // another code, another CA, expiry
    assert!(user::check_invite(&mut curve, &ca.cert, &invite, &[0; 16], NOW).is_err());
    assert!(matches!(
        user::check_invite(&mut curve, &other.cert, &invite, &code, NOW),
        Err(Error::Signature)
    ));
    assert!(user::check_invite(&mut curve, &ca.cert, &invite, &code, NOW + 3600).is_err());
    // the CA refuses lifetimes outside (now, now + 7 days]
    for expires in [NOW, NOW + 7 * 24 * 3600 + 1] {
        let other_key = CaKey {
            cert: &other.cert,
            key: &other.key,
        };
        assert!(ca_side::invite(&mut other.backend, other_key, "A", 1, expires, NOW).is_err());
    }
    // certificates issued by the deadline would outlive CA_root
    let ca_key = CaKey {
        cert: &ca.cert,
        key: &ca.key,
    };
    let days = u32::try_from((ca.cert.not_after() - NOW) / 86_400).unwrap();
    assert!(matches!(
        ca_side::invite(&mut ca.backend, ca_key, "A", days, NOW + 3600, NOW),
        Err(Error::Profile("certificates would outlive CA_root"))
    ));
}

#[test]
fn review_refuses_a_wrong_code_and_a_foreign_signature() {
    let mut ca = new_ca();
    let mut curve = Curve257::new().unwrap();
    let (code, invite) = invite(&mut ca, "Alice");

    // requests of another enrolment (another code's identification): no refusal, an error, so that
    // the CA signs nothing bound to that enrolment's nonces
    let mut b = backend();
    let keys = UserKeys::generate(&mut b).unwrap();
    let mut forged = invite.clone();
    let wrong: Code = [1; 16];
    forged.body.enrolment_id =
        der::asn1::OctetString::new(enrolment::enrolment_id(&wrong).unwrap().as_slice()).unwrap();
    let (first, _) = user::request(&mut b, &keys, &forged, &wrong, NOW).unwrap();
    assert!(matches!(
        ca_side::review(
            &mut curve,
            &ca.cert,
            held(&code, &invite, std::slice::from_ref(&first)),
            NOW
        ),
        Err(Error::Profile("another enrolment's requests"))
    ));
    // and another invitation than the code's
    assert!(matches!(
        ca_side::review(
            &mut curve,
            &ca.cert,
            held(&wrong, &invite, std::slice::from_ref(&first)),
            NOW
        ),
        Err(Error::Profile("another enrolment's invitation"))
    ));

    // this enrolment's requests with a witness the code does not give: badIdentity
    let mut c = apply(&ca, &code, &invite);
    let key = c.keys.sig_key;
    let bad_proof = tampered(&mut c.backend, &key, &c.first, |d| {
        let mut proof: cmc::IdentifyProofV2 = d.control_sequence[3]
            .value(cmc::BP_FOURTH, algs::ID_CMC_IDENTITY_PROOF_V2)
            .unwrap();
        proof.witness = der::asn1::OctetString::new([0u8; 32].as_slice()).unwrap();
        d.control_sequence[3] =
            cmc::control(cmc::BP_FOURTH, algs::ID_CMC_IDENTITY_PROOF_V2, &proof).unwrap();
    });
    assert_eq!(
        rejected(ca_side::review(
            &mut curve,
            &ca.cert,
            held(&code, &invite, std::slice::from_ref(&bad_proof)),
            NOW
        )),
        FailInfo::BadIdentity
    );

    // the right requests under a signature by another key: badMessageCheck
    let a = apply(&ca, &code, &invite);
    let mut signed = a.first.signed_data().unwrap();
    let mut mallory = backend();
    let (mkey, _) = mallory.generate(KeyUsage::Sign).unwrap();
    let content = signed
        .encap_content_info
        .e_content
        .as_ref()
        .unwrap()
        .as_bytes()
        .to_vec();
    let resigned = SignedData::sign(
        &mut mallory,
        &mkey,
        protocol::pki::algs::ID_CCT_PKI_DATA,
        content,
        NOW,
        None,
    )
    .unwrap();
    let mut si = resigned.signer_infos.as_slice()[0].clone();
    si.sid = SignerIdentifier::SubjectKeyIdentifier(
        der::asn1::OctetString::new(a.keys.sig_key.as_slice()).unwrap(),
    );
    signed.signer_infos = der::asn1::SetOfVec::new();
    signed.signer_infos.insert(si).unwrap();
    let tampered = ContentInfo::signed(&signed).unwrap();
    assert_eq!(
        rejected(ca_side::review(
            &mut curve,
            &ca.cert,
            held(&code, &invite, std::slice::from_ref(&tampered)),
            NOW
        )),
        FailInfo::BadMessageCheck
    );

    // the real requests pass, and expire with the invitation
    ca_side::review(
        &mut curve,
        &ca.cert,
        held(&code, &invite, std::slice::from_ref(&a.first)),
        NOW,
    )
    .unwrap();
    assert!(matches!(
        ca_side::review(
            &mut curve,
            &ca.cert,
            held(&code, &invite, std::slice::from_ref(&a.first)),
            NOW + 3600
        ),
        Err(Error::Profile("invitation expired"))
    ));
    assert_eq!(
        enrolment::status(
            &mut curve,
            &ca.cert,
            Viewer::Ca(&code),
            &invite,
            std::slice::from_ref(&a.first),
            NOW + 3600
        )
        .unwrap(),
        Status::Expired
    );
}

#[test]
fn a_refusal_ends_the_enrolment_on_both_sides() {
    let mut ca = new_ca();
    let mut curve = Curve257::new().unwrap();
    let (code, invite) = invite(&mut ca, "Alice");
    let mut a = apply(&ca, &code, &invite);
    let refusal = ca_side::reject(
        &mut ca.backend,
        &ca.key,
        &a.first,
        FailInfo::BadRequest,
        NOW,
    )
    .unwrap();
    assert_eq!(
        enrolment::status(
            &mut curve,
            &ca.cert,
            Viewer::Ca(&code),
            &invite,
            &[a.first.clone(), refusal.clone()],
            NOW
        )
        .unwrap(),
        Status::Rejected(FailInfo::BadRequest)
    );
    assert_eq!(
        rejected(user::answer_challenge(
            &mut a.backend,
            &mut curve,
            &ca.cert,
            &a.keys,
            &[a.first.clone(), refusal.clone()],
            &a.exchange,
            NOW
        )),
        FailInfo::BadRequest
    );
    assert!(ca_side::reject(
        &mut ca.backend,
        &ca.key,
        &a.first,
        FailInfo::PopRequired,
        NOW
    )
    .is_err());

    // an answer stored after the refusal does not reopen the enrolment
    let late = [a.first.clone(), refusal.clone(), a.first.clone()];
    assert_eq!(
        status_of(&ca.cert, &code, &invite, &late),
        Status::Rejected(FailInfo::BadRequest)
    );
    // a refusal not signed by CA_root is no refusal
    let mut other = new_ca();
    let forged = ca_side::reject(
        &mut other.backend,
        &other.key,
        &a.first,
        FailInfo::BadRequest,
        NOW,
    )
    .unwrap();
    assert!(enrolment::status(
        &mut curve,
        &ca.cert,
        Viewer::Ca(&code),
        &invite,
        &[a.first.clone(), forged],
        NOW
    )
    .is_err());
}

#[test]
fn a_wrong_proof_or_a_replayed_challenge_is_refused() {
    let mut ca = new_ca();
    let mut curve = Curve257::new().unwrap();
    let (code, invite) = invite(&mut ca, "Alice");
    let mut a = apply(&ca, &code, &invite);
    let (challenge, y) = ca_side::challenge(
        &mut ca.backend,
        &mut curve,
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        held(&code, &invite, std::slice::from_ref(&a.first)),
        NOW,
    )
    .unwrap();

    // someone without SK_enc cannot answer
    let mut mallory = backend();
    let mkeys = UserKeys::generate(&mut mallory).unwrap();
    let stolen = UserKeys {
        enc_key: mkeys.enc_key,
        ..a.keys.clone()
    };
    assert!(user::answer_challenge(
        &mut mallory,
        &mut curve,
        &ca.cert,
        &stolen,
        &[a.first.clone(), challenge.clone()],
        &a.exchange,
        NOW
    )
    .is_err());

    // a challenge for another exchange is not answered
    let other = Exchange {
        sender_nonce: der::asn1::OctetString::new([0u8; 16].as_slice()).unwrap(),
        ..a.exchange.clone()
    };
    assert!(matches!(
        user::answer_challenge(
            &mut a.backend,
            &mut curve,
            &ca.cert,
            &a.keys,
            &[a.first.clone(), challenge.clone()],
            &other,
            NOW
        ),
        Err(Error::Profile("recipientNonce"))
    ));

    // an answer with a wrong thePOP: popFailed, which the user reads as a refusal
    let (answer, exchange) = user::answer_challenge(
        &mut a.backend,
        &mut curve,
        &ca.cert,
        &a.keys,
        &[a.first.clone(), challenge.clone()],
        &a.exchange,
        NOW,
    )
    .unwrap();
    let answer = tampered(&mut a.backend, &a.keys.sig_key, &answer, |d| {
        d.control_sequence[3] = cmc::control(
            cmc::BP_FOURTH,
            algs::ID_CMC_DECRYPTED_POP,
            &cmc::DecryptedPop {
                body_part_id: cmc::BP_CRM,
                the_pop_alg_id: algs::kmac(),
                the_pop: der::asn1::OctetString::new([0u8; 32].as_slice()).unwrap(),
            },
        )
        .unwrap();
    });
    let three = [a.first.clone(), challenge.clone(), answer.clone()];
    let Finished::Rejected { info, response } = ca_side::finish(
        &mut ca.backend,
        &mut curve,
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        held(&code, &invite, &three),
        &y,
        NOW,
    )
    .unwrap() else {
        panic!("issued for a wrong proof");
    };
    assert_eq!(info, FailInfo::PopFailed);
    assert_eq!(
        rejected(user::read_certificates(
            &mut curve, &ca.cert, &a.keys, &invite, &exchange, &response
        )),
        FailInfo::PopFailed
    );
    let four = [a.first.clone(), challenge, answer, response];
    assert_eq!(
        enrolment::status(&mut curve, &ca.cert, Viewer::Ca(&code), &invite, &four, NOW).unwrap(),
        Status::Rejected(FailInfo::PopFailed)
    );
}

/// The user's `PKIData` of `m`, changed by `change` and signed again with the key under `key`.
fn tampered(
    b: &mut SoftBackend,
    key: &KeyId,
    m: &ContentInfo,
    change: impl FnOnce(&mut cmc::PkiData),
) -> ContentInfo {
    let (_, mut data) = cmc::open::<cmc::PkiData>(m, algs::ID_CCT_PKI_DATA).unwrap();
    change(&mut data);
    let signed = SignedData::sign(
        b,
        key,
        algs::ID_CCT_PKI_DATA,
        data.to_der().unwrap(),
        NOW,
        None,
    )
    .unwrap();
    ContentInfo::signed(&signed).unwrap()
}

/// A `PKIResponse` signed with the CA key that answers `answered`, with `controls` after the first
/// three and `certificates` as given.
fn ca_says(
    ca: &mut Ca,
    answered: &Exchange,
    rest: Vec<cmc::TaggedAttribute>,
    certificates: Option<der::asn1::SetOfVec<Certificate>>,
) -> ContentInfo {
    let ours = Exchange {
        sender_nonce: der::asn1::OctetString::new([5u8; 16].as_slice()).unwrap(),
        ..answered.clone()
    };
    let mut control_sequence = ours
        .controls([cmc::recipient_nonce(&answered.sender_nonce).unwrap()])
        .unwrap();
    control_sequence.extend(rest);
    let response = cmc::PkiResponse {
        control_sequence,
        cms_sequence: Vec::new(),
        other_msg_sequence: Vec::new(),
    };
    let signed = SignedData::sign(
        &mut ca.backend,
        &ca.key,
        algs::ID_CCT_PKI_RESPONSE,
        response.to_der().unwrap(),
        NOW,
        certificates,
    )
    .unwrap();
    ContentInfo::signed(&signed).unwrap()
}

/// An enrolment of "Alice" up to the CA's challenge.
fn challenged(ca: &mut Ca) -> (Code, Invite, Applying, ContentInfo, [u8; 32]) {
    let mut curve = Curve257::new().unwrap();
    let (code, invite) = invite(ca, "Alice");
    let a = apply(ca, &code, &invite);
    let (challenge, y) = ca_side::challenge(
        &mut ca.backend,
        &mut curve,
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        held(&code, &invite, std::slice::from_ref(&a.first)),
        NOW,
    )
    .unwrap();
    (code, invite, a, challenge, *y)
}

#[test]
fn the_ca_checks_the_answer_against_its_challenge_and_the_requests() {
    let mut ca = new_ca();
    let mut curve = Curve257::new().unwrap();
    let (code, invite, mut a, challenge, y) = challenged(&mut ca);
    let (answer, _) = user::answer_challenge(
        &mut a.backend,
        &mut curve,
        &ca.cert,
        &a.keys,
        &[a.first.clone(), challenge.clone()],
        &a.exchange,
        NOW,
    )
    .unwrap();
    let finish = |ca: &mut Ca, challenge: &ContentInfo, answer: ContentInfo, y: &[u8; 32]| {
        let three = [a.first.clone(), challenge.clone(), answer];
        ca_side::finish(
            &mut ca.backend,
            &mut Curve257::new().unwrap(),
            CaKey {
                cert: &ca.cert,
                key: &ca.key,
            },
            held(&code, &invite, &three),
            y,
            NOW,
        )
    };
    let refused = |r: protocol::Result<Finished>| match r {
        Ok(Finished::Rejected { info, .. }) => info,
        _ => panic!("not refused"),
    };

    // a y that is not the stored challenge's (made again after a lost answer) is an error
    assert!(matches!(
        finish(&mut ca, &challenge, answer.clone(), &[7; 32]),
        Err(Error::Profile("the kept y is not the stored challenge's"))
    ));
    // a stale recipientNonce, a changed reqSequence
    let key = a.keys.sig_key;
    let stale = tampered(&mut a.backend, &key, &answer, |d| {
        d.control_sequence[2] =
            cmc::recipient_nonce(&der::asn1::OctetString::new([1u8; 16].as_slice()).unwrap())
                .unwrap();
    });
    assert_eq!(
        refused(finish(&mut ca, &challenge, stale, &y)),
        FailInfo::BadRequest
    );
    let reordered = tampered(&mut a.backend, &key, &answer, |d| d.req_sequence.reverse());
    assert_eq!(
        refused(finish(&mut ca, &challenge, reordered, &y)),
        FailInfo::BadRequest
    );
    // the answer signed by another key
    let mut mallory = backend();
    let (mkey, _) = mallory.generate(KeyUsage::Sign).unwrap();
    let foreign = tampered(&mut mallory, &mkey, &answer, |_| {});
    assert_eq!(
        refused(finish(&mut ca, &challenge, foreign, &y)),
        FailInfo::BadMessageCheck
    );
    // a challenge of another enrolment in the slot
    let (_, _, _, other_challenge, other_y) = challenged(&mut ca);
    assert!(finish(&mut ca, &other_challenge, answer.clone(), &other_y).is_err());
    // and the real answer passes, but not once the invitation expired
    let three = [a.first.clone(), challenge.clone(), answer.clone()];
    let late = ca_side::finish(
        &mut ca.backend,
        &mut Curve257::new().unwrap(),
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        held(&code, &invite, &three),
        &y,
        NOW + 3600,
    );
    assert!(matches!(late, Err(Error::Profile("invitation expired"))));
    assert!(matches!(
        finish(&mut ca, &challenge, answer, &y),
        Ok(Finished::Issued { .. })
    ));
}

/// The CA's challenge to `answered` carrying `pop`, signed with the CA key.
fn challenge_with(ca: &mut Ca, answered: &Exchange, pop: &cmc::EncryptedPop) -> ContentInfo {
    let rest = vec![
        cmc::status(Some(FailInfo::PopRequired)).unwrap(),
        cmc::control(cmc::BP_ENCRYPTED_POP, algs::ID_CMC_ENCRYPTED_POP, pop).unwrap(),
    ];
    ca_says(ca, answered, rest, None)
}

/// The user's answer to `challenge` for the first `PKIData` `first`.
fn answer_to(
    a: &mut Applying,
    ca: &Certificate,
    first: &ContentInfo,
    challenge: &ContentInfo,
) -> protocol::Result<(ContentInfo, Exchange)> {
    user::answer_challenge(
        &mut a.backend,
        &mut Curve257::new().unwrap(),
        ca,
        &a.keys,
        &[first.clone(), challenge.clone()],
        &a.exchange,
        NOW,
    )
}

#[test]
fn the_user_answers_only_its_own_challenge_for_its_own_requests() {
    let mut ca = new_ca();
    let (_, _, mut a, challenge, _) = challenged(&mut ca);
    let (_, response) =
        cmc::open::<cmc::PkiResponse>(&challenge, algs::ID_CCT_PKI_RESPONSE).unwrap();
    let pop: cmc::EncryptedPop = response.control_sequence[4]
        .value(cmc::BP_ENCRYPTED_POP, algs::ID_CMC_ENCRYPTED_POP)
        .unwrap();
    let first = a.first.clone();

    // a witness that is not Kupyna-256(y)
    let mut wrong = pop.clone();
    wrong.witness = der::asn1::OctetString::new([0u8; 32].as_slice()).unwrap();
    let c = challenge_with(&mut ca, &a.exchange, &wrong);
    assert!(matches!(
        answer_to(&mut a, &ca.cert, &first, &c),
        Err(Error::Profile("challenge witness"))
    ));
    // a challenge for another crm
    let (other_code, other_invite) = invite(&mut ca, "Bob");
    let b = apply(&ca, &other_code, &other_invite);
    let (_, other_data) = cmc::open::<cmc::PkiData>(&b.first, algs::ID_CCT_PKI_DATA).unwrap();
    let mut moved = pop.clone();
    moved.request = other_data.req_sequence[1].clone();
    let c = challenge_with(&mut ca, &a.exchange, &moved);
    assert!(matches!(
        answer_to(&mut a, &ca.cert, &first, &c),
        Err(Error::Profile("EncryptedPOP.request"))
    ));
    // a first PKIData from the server that is not the app's own requests
    let key = a.keys.sig_key;
    let swapped = tampered(&mut a.backend, &key, &first, |d| {
        d.req_sequence = other_data.req_sequence.clone();
    });
    assert!(matches!(
        answer_to(&mut a, &ca.cert, &swapped, &challenge),
        Err(Error::Profile("the requests are not for these keys"))
    ));
    // a challenge answering another enrolment does not count in the status either
    let mut curve = Curve257::new().unwrap();
    let both = [b.first.clone(), challenge.clone()];
    assert!(enrolment::status(
        &mut curve,
        &ca.cert,
        Viewer::Ca(&other_code),
        &other_invite,
        &both,
        NOW
    )
    .is_err());
    // the real challenge is answered
    assert!(answer_to(&mut a, &ca.cert, &first, &challenge).is_ok());
}

#[test]
fn the_user_checks_the_issued_certificates() {
    let mut ca = new_ca();
    let mut curve = Curve257::new().unwrap();
    let (code, invite, mut a, challenge, _) = challenged(&mut ca);
    let (_, pending) = user::answer_challenge(
        &mut a.backend,
        &mut curve,
        &ca.cert,
        &a.keys,
        &[a.first.clone(), challenge],
        &a.exchange,
        NOW,
    )
    .unwrap();
    let applicant = ca_side::review(
        &mut curve,
        &ca.cert,
        held(&code, &invite, std::slice::from_ref(&a.first)),
        NOW,
    )
    .unwrap();
    let span = u64::from(VALIDITY_DAYS) * 24 * 3600;
    let issue = |ca: &mut Ca, applicant: &Applicant, span: u64| {
        applicant
            .issue(
                &mut ca.backend,
                &ca.cert,
                &ca.key,
                NOW - 300,
                NOW - 300 + span,
            )
            .unwrap()
    };
    let mut result = |ca: &mut Ca, certs: Vec<Certificate>, failure: Option<FailInfo>| {
        let mut set = der::asn1::SetOfVec::new();
        for c in certs {
            set.insert(c).unwrap();
        }
        let status = cmc::status(failure).unwrap();
        let r = ca_says(ca, &pending, vec![status], Some(set));
        user::read_certificates(&mut curve, &ca.cert, &a.keys, &invite, &pending, &r)
    };
    let (s, e) = issue(&mut ca, &applicant, span);
    assert!(result(&mut ca, vec![s.clone(), e.clone()], None).is_ok());
    // one certificate only, a certificate for another key, another span, another name
    assert!(result(&mut ca, vec![s.clone()], None).is_err());
    let mut bob = applicant.clone();
    bob.pk_enc = UserKeys::generate(&mut backend()).unwrap().enc_point;
    let (_, foreign) = issue(&mut ca, &bob, span);
    assert!(result(&mut ca, vec![s.clone(), foreign], None).is_err());
    let (s2, e2) = issue(&mut ca, &applicant, span + 1);
    assert!(result(&mut ca, vec![s2, e2], None).is_err());
    let mut renamed = applicant.clone();
    renamed.subject.display_name = "Mallory".into();
    let (s3, e3) = issue(&mut ca, &renamed, span);
    assert!(result(&mut ca, vec![s3, e3], None).is_err());
    // certificates inside a refusal
    assert!(matches!(
        result(&mut ca, vec![s, e], Some(FailInfo::PopFailed)),
        Err(Error::Profile("certificates in a refusal"))
    ));
}

#[test]
fn the_status_is_only_for_the_viewers_own_enrolment() {
    let mut ca = new_ca();
    let mut curve = Curve257::new().unwrap();
    let (other_code, other_invite) = invite(&mut ca, "Bob");
    let (code, invite) = invite(&mut ca, "Alice");
    let a = apply(&ca, &code, &invite);
    let b = apply(&ca, &other_code, &other_invite);
    let refusal = ca_side::reject(
        &mut ca.backend,
        &ca.key,
        &b.first,
        FailInfo::BadRequest,
        NOW,
    )
    .unwrap();
    let theirs = [b.first.clone(), refusal];
    // Alice's invitation with Bob's refused requests: for neither Alice's CA view nor her app
    assert!(enrolment::status(
        &mut curve,
        &ca.cert,
        Viewer::Ca(&code),
        &invite,
        &theirs,
        NOW
    )
    .is_err());
    let id = invite.enrolment_id().unwrap();
    let mine = Viewer::User {
        id: &id,
        first: Some(&a.first),
    };
    assert!(enrolment::status(&mut curve, &ca.cert, mine, &invite, &theirs, NOW).is_err());
    assert!(enrolment::status(
        &mut curve,
        &ca.cert,
        Viewer::User {
            id: &id,
            first: None,
        },
        &invite,
        &theirs,
        NOW
    )
    .is_err());
    // a code that is not the invitation's
    let none: [ContentInfo; 0] = [];
    let other = Viewer::Ca(&other_code);
    assert!(enrolment::status(&mut curve, &ca.cert, other, &invite, &none, NOW).is_err());
    // Bob's own view of the same messages
    assert_eq!(
        enrolment::status(
            &mut curve,
            &ca.cert,
            Viewer::Ca(&other_code),
            &other_invite,
            &theirs,
            NOW
        )
        .unwrap(),
        Status::Rejected(FailInfo::BadRequest)
    );
}

// ---- 5.5 ----

#[test]
fn authentication_challenge_is_answered_and_checked() {
    let mut ca = new_ca();
    let mut alice = register(&mut ca, "Alice");
    let mut curve = Curve257::new().unwrap();
    let challenge = Challenge {
        server_id: "mail.example".to_owned(),
        nonce: [7u8; 32],
        issued_at: NOW,
    };
    let cb = [9u8; 32];
    let s = challenge
        .respond(
            &mut alice.backend,
            &alice.keys.sig_key,
            &alice.keys.user_id,
            &cb,
        )
        .unwrap();
    challenge
        .verify_response(
            &mut curve,
            NOW + 5,
            &alice.keys.user_id,
            &alice.cert_sig,
            &cb,
            &s,
        )
        .unwrap();
    // too late
    assert!(matches!(
        challenge.verify_response(
            &mut curve,
            NOW + 61,
            &alice.keys.user_id,
            &alice.cert_sig,
            &cb,
            &s
        ),
        Err(Error::Profile("challenge expired"))
    ));
    // another connection
    assert!(matches!(
        challenge.verify_response(
            &mut curve,
            NOW,
            &alice.keys.user_id,
            &alice.cert_sig,
            &[8u8; 32],
            &s
        ),
        Err(Error::Signature)
    ));
    // another user's certificate
    let bob = register(&mut ca, "Bob");
    assert!(matches!(
        challenge.verify_response(&mut curve, NOW, &alice.keys.user_id, &bob.cert_sig, &cb, &s),
        Err(Error::Profile("Cert_sig is not the user's"))
    ));
}

// ---- 5.7 and 5.8 ----

struct TestDirectory {
    certs: HashMap<UserId, Certificate>,
    reachable: bool,
}

impl Directory for TestDirectory {
    fn cert_sig(&self, user: &UserId) -> Result<Option<Certificate>, Unreachable> {
        if !self.reachable {
            return Err(Unreachable);
        }
        Ok(self.certs.get(user).cloned())
    }
}

#[derive(Default)]
struct SeenSet(HashSet<(UserId, MessageId)>);

impl Seen for SeenSet {
    fn first_time(&mut self, from: &UserId, message_id: &MessageId) -> bool {
        self.0.insert((*from, *message_id))
    }
}

#[test]
fn message_with_attachments_is_sent_and_received_through_the_verification_order() {
    let mut ca = new_ca();
    let mut alice = register(&mut ca, "Alice");
    let mut bob = register(&mut ca, "Bob");
    let mut carol = register(&mut ca, "Carol");
    let mut dave = register(&mut ca, "Dave");
    let mut curve = Curve257::new().unwrap();

    let files = [
        Attachment {
            name: "a.txt",
            media_type: "text/plain",
            data: b"first file",
        },
        Attachment {
            name: "b.bin",
            media_type: "application/octet-stream",
            data: &[0u8; 1000],
        },
    ];
    let draft = Draft {
        subject: "subject",
        body: "body",
        attachments: &files,
    };
    let out = send::compose(
        &mut alice.backend,
        &mut curve,
        &ca.cert,
        NOW,
        &sender(&alice.keys, &alice.cert_sig, &alice.cert_enc),
        &[lookup(&bob), lookup(&carol)],
        &draft,
    )
    .unwrap();
    assert_eq!(out.blobs.len(), 2);
    assert_eq!(out.envelope.header.blob_ids.len(), 2);
    assert_eq!(out.envelope.header.recipients.len(), 3);
    let der = out.envelope.to_der().unwrap();

    let directory = TestDirectory {
        certs: HashMap::from([
            (alice.keys.user_id, alice.cert_sig.clone()),
            (bob.keys.user_id, bob.cert_sig.clone()),
        ]),
        reachable: true,
    };
    let mut seen = SeenSet::default();

    let bob_rx = receiver(&bob.keys, &ca.cert);
    let msg = receive::open(
        &mut bob.backend,
        &mut curve,
        NOW + 60,
        &bob_rx,
        &der,
        &directory,
        &mut seen,
    )
    .unwrap();
    assert_eq!(msg.sender, alice.keys.user_id);
    assert_eq!(msg.sender_name, "Alice");
    assert_eq!(msg.payload.subject, "subject");
    assert_eq!(msg.payload.attachments.len(), 2);
    for (i, (blob_id, blob)) in out.blobs.iter().enumerate() {
        let r = &msg.payload.attachments[i];
        assert_eq!(r.blob_id.as_bytes(), blob_id);
        assert_eq!(receive::open_attachment(r, blob).unwrap(), files[i].data);
        let mut bad = blob.clone();
        bad[0] ^= 1;
        assert!(matches!(
            receive::open_attachment(r, &bad),
            Err(Error::Profile("blobHash"))
        ));
    }

    // the same message again: duplicate
    assert!(matches!(
        receive::open(
            &mut bob.backend,
            &mut curve,
            NOW + 60,
            &bob_rx,
            &der,
            &directory,
            &mut seen
        ),
        Err(Failure::Duplicate)
    ));
    // the sender reads its own copy, with its own duplicate set
    let alice_rx = receiver(&alice.keys, &ca.cert);
    let mut alice_seen = SeenSet::default();
    assert!(receive::open(
        &mut alice.backend,
        &mut curve,
        NOW,
        &alice_rx,
        &der,
        &directory,
        &mut alice_seen
    )
    .is_ok());
    // not a recipient
    let dave_rx = receiver(&dave.keys, &ca.cert);
    assert!(matches!(
        receive::open(
            &mut dave.backend,
            &mut curve,
            NOW,
            &dave_rx,
            &der,
            &directory,
            &mut seen
        ),
        Err(Failure::Rejected(Error::NotARecipient))
    ));
    // carol's directory has no Alice: revoked; or cannot be asked: unknown
    let carol_rx = receiver(&carol.keys, &ca.cert);
    let empty = TestDirectory {
        certs: HashMap::new(),
        reachable: true,
    };
    assert!(matches!(
        receive::open(
            &mut carol.backend,
            &mut curve,
            NOW,
            &carol_rx,
            &der,
            &empty,
            &mut seen
        ),
        Err(Failure::SenderRevoked)
    ));
    let down = TestDirectory {
        certs: HashMap::new(),
        reachable: false,
    };
    assert!(matches!(
        receive::open(
            &mut carol.backend,
            &mut curve,
            NOW,
            &carol_rx,
            &der,
            &down,
            &mut seen
        ),
        Err(Failure::UnknownStatus)
    ));
    // too old for the TTL window
    assert!(matches!(
        receive::open(
            &mut carol.backend,
            &mut curve,
            NOW + 2 * time::TTL_SECS,
            &carol_rx,
            &der,
            &directory,
            &mut seen
        ),
        Err(Failure::Invalid(Error::Profile(
            "Payload.date outside the window"
        )))
    ));
}

#[test]
fn compose_refuses_a_lookup_that_does_not_match_the_requested_user() {
    let mut ca = new_ca();
    let mut alice = register(&mut ca, "Alice");
    let bob = register(&mut ca, "Bob");
    let carol = register(&mut ca, "Carol");
    let mut curve = Curve257::new().unwrap();
    let draft = Draft {
        subject: "s",
        body: "b",
        attachments: &[],
    };
    let mut compose = |to: Lookup<'_>| {
        send::compose(
            &mut alice.backend,
            &mut curve,
            &ca.cert,
            NOW,
            &sender(&alice.keys, &alice.cert_sig, &alice.cert_enc),
            &[to],
            &draft,
        )
    };
    // the server answers Bob's lookup with Carol's genuine pair
    assert!(matches!(
        compose(Lookup {
            user_id: bob.keys.user_id,
            cert_sig: &carol.cert_sig,
            cert_enc: &carol.cert_enc,
        }),
        Err(Error::Profile(
            "Cert_sig does not belong to the requested UserID"
        ))
    ));
    // Bob's Cert_sig with Carol's Cert_enc
    assert!(matches!(
        compose(Lookup {
            user_id: bob.keys.user_id,
            cert_sig: &bob.cert_sig,
            cert_enc: &carol.cert_enc,
        }),
        Err(Error::Profile(
            "Cert_enc subject UID differs from the requested UserID"
        ))
    ));
}
