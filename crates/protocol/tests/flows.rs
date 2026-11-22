//! The client flows of 5.3, 5.5, 5.7 and 5.8 end to end in local mode.

use std::collections::{HashMap, HashSet};

use der::Encode;
use protocol::auth::Challenge;
use protocol::keys::backend::{KeyBackend, KeyUsage};
use protocol::keys::soft::{MemoryStore, SoftBackend};
use protocol::keys::{MessageId, UserId};
use protocol::message::receive::{self, Directory, Failure, Receiver, Seen, Unreachable};
use protocol::message::send::{self, Attachment, Draft, Lookup, Sender};
use protocol::pki::cert::{self, Certificate, Kind, Request, TbsCertificate};
use protocol::pki::registration::{Applicant, Pop, UserKeys};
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

/// 5.3.2 in full: key generation, request, key binding, proof of possession, issuance.
fn register(ca: &mut Ca, display_name: &str) -> User {
    let mut curve = Curve257::new().unwrap();
    let mut ub = backend();
    let keys = UserKeys::generate(&mut ub).unwrap();
    let request = keys.request(&mut ub, display_name).unwrap();
    let (binding, binding_sig) = keys
        .bind_enc_key(&mut ub, time::generalized(NOW).unwrap())
        .unwrap();

    let applicant = Applicant::verify(&mut curve, &request, &binding, &binding_sig).unwrap();
    assert_eq!(applicant.subject.user_id, keys.user_id);
    assert_eq!(applicant.pk_sig, keys.sig_point);
    assert_eq!(applicant.pk_enc, keys.enc_point);

    let (cert_sig, cert_enc) = applicant
        .issue(
            &mut ca.backend,
            &ca.cert,
            &ca.key,
            NOW - 60,
            NOW + TWO_YEARS,
        )
        .unwrap();
    // indirect proof of possession: the challenge is sealed for the issued Cert_enc
    let (pop, env) = Pop::start(&mut ca.backend, &cert_enc).unwrap();
    let v = keys.answer_pop(&mut ub, &curve, &env).unwrap();
    pop.check(&v).unwrap();
    cert_sig
        .validate_user(&mut curve, Kind::UserSig, &ca.cert, NOW)
        .unwrap();
    cert_enc
        .validate_user(&mut curve, Kind::UserEnc, &ca.cert, NOW)
        .unwrap();
    assert_eq!(cert_sig.ski().unwrap(), keys.sig_key);
    assert_eq!(cert_enc.ski().unwrap(), keys.enc_key);
    User {
        backend: ub,
        keys,
        cert_sig,
        cert_enc,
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
fn registration_issues_a_valid_pair_and_refuses_a_bad_binding_or_pop() {
    let mut ca = new_ca();
    let mut alice = register(&mut ca, "Alice");
    let mut curve = Curve257::new().unwrap();

    // a binding signed by someone else fails
    let mut mallory = backend();
    let mkeys = UserKeys::generate(&mut mallory).unwrap();
    let request = alice.keys.request(&mut alice.backend, "Alice").unwrap();
    let (binding, _) = alice
        .keys
        .bind_enc_key(&mut alice.backend, time::generalized(NOW).unwrap())
        .unwrap();
    let (_, msig) = mkeys
        .bind_enc_key(&mut mallory, time::generalized(NOW).unwrap())
        .unwrap();
    assert!(matches!(
        Applicant::verify(&mut curve, &request, &binding, &msig),
        Err(Error::Signature)
    ));

    // a binding for another UserID fails before the signature
    let (mbinding, _) = mkeys
        .bind_enc_key(&mut mallory, time::generalized(NOW).unwrap())
        .unwrap();
    assert!(matches!(
        Applicant::verify(&mut curve, &request, &mbinding, &msig),
        Err(Error::Profile("EncKeyBinding.userId"))
    ));

    // the proof of possession fails for a key holder without SK_enc
    let (pop, env) = Pop::start(&mut ca.backend, &alice.cert_enc).unwrap();
    let wrong = mkeys.answer_pop(&mut mallory, &curve, &env);
    match wrong {
        Err(_) => {}
        Ok(v) => assert!(pop.check(&v).is_err()),
    }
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
