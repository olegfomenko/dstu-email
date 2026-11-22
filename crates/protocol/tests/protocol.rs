use der::{Decode, Encode};
use protocol::auth::{self, AuthTbs, EncKeyBinding, SessionToken, SessionTokenBody};
use protocol::cms::envelope::Recipient;
use protocol::cms::kdf::{SharedInfo, UKM_LEN};
use protocol::cms::signed::Verified;
use protocol::cms::{EnvelopedData, RecipientInfo, SignedData};
use protocol::keys::backend::{KeyBackend, KeyUsage};
use protocol::keys::soft::{MemoryStore, SoftBackend};
use protocol::message::outer::{OuterEnvelope, OuterHeader};
use protocol::message::payload::Payload;
use protocol::pki::cert::{self, Certificate, Kind, Request, TbsCertificate};
use protocol::pki::csr::CertificationRequest;
use protocol::KeyId;
use protocol::{keys, pki::algs, pki::crl, pki::sig, time, Error};
use uapkic::dstu4145::{CompressedPoint, Curve257};
use uapkic::{drbg, hash};
use x509_cert::ext::pkix::CrlReason;

const NOW: u64 = 1_800_000_000; // 2027-01-15
const TWO_YEARS: u64 = 2 * 365 * 24 * 3600;

fn backend() -> SoftBackend {
    SoftBackend::new(Box::new(MemoryStore::new())).unwrap()
}

fn serial() -> [u8; 16] {
    drbg::random_array().unwrap()
}

struct Ca {
    backend: SoftBackend,
    key: KeyId,
    cert: Certificate,
}

fn new_ca() -> Ca {
    ca_named("Example Mail CA")
}

fn ca_named(common_name: &str) -> Ca {
    let mut backend = backend();
    let (key, point) = backend.generate(KeyUsage::Sign).unwrap();
    let name = cert::ca_name(common_name).unwrap();
    let tbs = TbsCertificate::build(&Request {
        kind: Kind::Ca,
        serial: &serial(),
        issuer: &name,
        subject: &name,
        not_before: NOW - 3600,
        not_after: NOW + 5 * TWO_YEARS,
        point: &point,
        issuer_ski: &key,
    })
    .unwrap();
    let cert = tbs.issue(&mut backend, &key).unwrap();
    let mut curve = Curve257::new().unwrap();
    cert.validate_ca(&mut curve, NOW).unwrap();
    assert_eq!(cert.ski().unwrap(), key);
    Ca { backend, key, cert }
}

struct User {
    backend: SoftBackend,
    sig_key: KeyId,
    enc_key: KeyId,
    enc_point: CompressedPoint,
    user_id: keys::UserId,
    cert_sig: Certificate,
    cert_enc: Certificate,
}

fn enroll(ca: &mut Ca, display_name: &str) -> User {
    let mut backend = backend();
    let (sig_key, sig_point) = backend.generate(KeyUsage::Sign).unwrap();
    let (enc_key, enc_point) = backend.generate(KeyUsage::Derive).unwrap();
    let user_id = keys::user_id_of_point(&sig_point).unwrap();
    let subject = cert::user_name(&user_id, display_name).unwrap();
    let mut issue = |kind, point: &CompressedPoint| {
        TbsCertificate::build(&Request {
            kind,
            serial: &serial(),
            issuer: &ca.cert.tbs_certificate.subject,
            subject: &subject,
            not_before: NOW - 60,
            not_after: NOW + TWO_YEARS,
            point,
            issuer_ski: &ca.key,
        })
        .unwrap()
        .issue(&mut ca.backend, &ca.key)
        .unwrap()
    };
    let cert_sig = issue(Kind::UserSig, &sig_point);
    let cert_enc = issue(Kind::UserEnc, &enc_point);
    let mut curve = Curve257::new().unwrap();
    cert_sig
        .validate_user(&mut curve, Kind::UserSig, &ca.cert, NOW)
        .unwrap();
    cert_enc
        .validate_user(&mut curve, Kind::UserEnc, &ca.cert, NOW)
        .unwrap();
    assert_eq!(cert_sig.ski().unwrap(), sig_key);
    assert_eq!(cert_enc.ski().unwrap(), enc_key);
    assert_eq!(cert_sig.user_subject().unwrap().user_id, user_id);
    assert_eq!(cert_enc.user_subject().unwrap().display_name, display_name);
    User {
        backend,
        sig_key,
        enc_key,
        enc_point,
        user_id,
        cert_sig,
        cert_enc,
    }
}

// ---- Constants and encodings of 5.12 ----

#[test]
fn shared_info_der_has_the_lengths_of_5_12_4() {
    let ukm = [0x5Au8; UKM_LEN];
    let with = SharedInfo::der(Some(&ukm)).unwrap();
    let without = SharedInfo::der(None).unwrap();
    assert_eq!(with.len(), 95);
    assert_eq!(without.len(), 27);
    // keyInfo = { id-dstu7624-wrap, NULL }, suppPubInfo = [2] EXPLICIT OCTET STRING 00 00 01 00
    assert_eq!(
        hex::encode(&without),
        "3019300f060b2a8624020101010101030b0500a206040400000100"
    );
}

#[test]
fn algorithm_identifiers_encode_as_the_spec_says() {
    assert_eq!(
        hex::encode(algs::signature().to_der().unwrap()),
        "300e060c2a8624020101010103060101"
    );
    let pk = hex::encode(algs::public_key().unwrap().to_der().unwrap());
    assert!(
        pk.ends_with("3010060e2a86240201010101030601010206"),
        "EC_PARAMS of 5.12.4 inside DSTU4145Params: {pk}"
    );
    let iv = [7u8; 32];
    let ce = algs::content_encryption(&iv).unwrap();
    assert_eq!(algs::content_encryption_iv(&ce).unwrap(), iv);
    let ke = algs::key_encryption().unwrap();
    assert_eq!(
        ke.parameters.unwrap().to_der().unwrap(),
        algs::key_wrap().to_der().unwrap()
    );
}

#[test]
fn spki_ski_user_id_and_base32_round_trip() {
    let mut b = backend();
    let (id, point) = b.generate(KeyUsage::Sign).unwrap();
    let spki = keys::spki(&point).unwrap();
    assert_eq!(keys::point_from_spki(&spki).unwrap(), point);
    assert_eq!(keys::key_id(&point).unwrap(), id);
    // subjectPublicKey content is 04 21 ‖ P, the SKI input of 4.3
    assert_eq!(spki.subject_public_key.raw_bytes()[..2], [0x04, 0x21]);
    assert_eq!(spki.subject_public_key.unused_bits(), 0);
    let uid = keys::user_id(&spki).unwrap();
    assert_eq!(uid, hash::kupyna256(&spki.to_der().unwrap()).unwrap());
    let text = keys::user_id_text(&uid);
    assert_eq!(text.len(), 52);
    assert!(text
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    assert_eq!(keys::user_id_from_text(&text), Some(uid));
    assert_eq!(keys::user_id_from_text(&text.to_uppercase()), None);
}

#[test]
fn signature_encodings_round_trip() {
    let s: [u8; 64] = core::array::from_fn(|i| i as u8);
    let bs = sig::to_bit_string(&s).unwrap();
    assert_eq!(bs.raw_bytes().len(), 66); // 04 40 ‖ 64 bytes
    assert_eq!(sig::from_bit_string(&bs).unwrap(), s);
    let os = sig::to_octet_string(&s).unwrap();
    assert_eq!(os.as_bytes(), s);
    assert_eq!(sig::from_octet_string(&os).unwrap(), s);
}

// ---- Certificates (4.2), CRLs (5.4) and requests (5.3.2) ----

#[test]
fn certificates_are_issued_and_validated() {
    let mut ca = new_ca();
    let user = enroll(&mut ca, "Alice");
    let mut curve = Curve257::new().unwrap();
    // DER round trip keeps everything, for the CA certificate too
    assert_eq!(
        Certificate::from_der(&ca.cert.to_der().unwrap()).unwrap(),
        ca.cert
    );
    let der = user.cert_sig.to_der().unwrap();
    assert_eq!(Certificate::from_der(&der).unwrap(), user.cert_sig);
    // wrong kind
    assert!(matches!(
        user.cert_enc
            .validate_user(&mut curve, Kind::UserSig, &ca.cert, NOW),
        Err(Error::Profile("certificate kind"))
    ));
    // expired
    assert!(matches!(
        user.cert_sig
            .validate_user(&mut curve, Kind::UserSig, &ca.cert, NOW + 3 * TWO_YEARS),
        Err(Error::Profile("certificate validity"))
    ));
    // another CA
    let other = ca_named("Other Mail CA");
    assert!(matches!(
        user.cert_sig
            .validate_user(&mut curve, Kind::UserSig, &other.cert, NOW),
        Err(Error::Profile("issuer"))
    ));
    // a user certificate is not a CA
    assert!(matches!(
        user.cert_sig
            .validate_user(&mut curve, Kind::UserSig, &user.cert_enc, NOW),
        Err(Error::Profile("not a CA certificate"))
    ));
    // tampered signature
    let mut bad = der.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    let bad = Certificate::from_der(&bad).unwrap();
    assert!(matches!(
        bad.validate_user(&mut curve, Kind::UserSig, &ca.cert, NOW),
        Err(Error::Signature)
    ));
    // tampered subject (first byte of the display name) breaks the signature too
    let pos = der.windows(5).position(|w| w == b"Alice").unwrap();
    let mut bad = der.clone();
    bad[pos] = b'B';
    let bad = Certificate::from_der(&bad).unwrap();
    assert!(matches!(
        bad.validate_user(&mut curve, Kind::UserSig, &ca.cert, NOW),
        Err(Error::Signature)
    ));
}

#[test]
fn certificate_with_an_extra_extension_is_refused() {
    let mut ca = new_ca();
    let user = enroll(&mut ca, "Bob");
    let mut tbs = user.cert_sig.tbs_certificate.clone();
    tbs.extensions.push(x509_cert::ext::Extension {
        extn_id: der::asn1::ObjectIdentifier::new_unwrap("2.5.29.37"),
        critical: false,
        extn_value: der::asn1::OctetString::new(vec![0x30, 0x00]).unwrap(),
    });
    let c = tbs.issue(&mut ca.backend, &ca.key).unwrap();
    let curve = Curve257::new().unwrap();
    assert!(matches!(
        c.inspect(&curve),
        Err(Error::Profile("extension not allowed"))
    ));
}

#[test]
fn crl_is_built_verified_and_bound_to_the_ca() {
    let mut ca = new_ca();
    let user = enroll(&mut ca, "Carol");
    let serial_of = |c: &Certificate| c.tbs_certificate.serial_number.as_bytes().to_vec();
    let revoked = vec![
        crl::Revoked {
            serial: serial_of(&user.cert_sig),
            revoked_at: NOW,
            reason: CrlReason::KeyCompromise,
        },
        crl::Revoked {
            serial: serial_of(&user.cert_enc),
            revoked_at: NOW,
            reason: CrlReason::KeyCompromise,
        },
    ];
    let tbs = crl::build(&ca.cert, NOW, 7, &revoked).unwrap();
    let list = crl::issue(&mut ca.backend, &ca.key, tbs).unwrap();
    let der = list.to_der().unwrap();
    let list = x509_cert::crl::CertificateList::from_der(&der).unwrap();
    let mut curve = Curve257::new().unwrap();
    let info = crl::verify(&mut curve, &list, &ca.cert, NOW).unwrap();
    assert_eq!(info.number, 7);
    assert_eq!(info.this_update, NOW);
    assert_eq!(info.revoked, revoked);

    let other = ca_named("Other Mail CA");
    assert!(matches!(
        crl::verify(&mut curve, &list, &other.cert, NOW),
        Err(Error::Profile("CRL issuer"))
    ));
    let mut bad = der.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    let bad = x509_cert::crl::CertificateList::from_der(&bad).unwrap();
    assert!(matches!(
        crl::verify(&mut curve, &bad, &ca.cert, NOW),
        Err(Error::Signature)
    ));
}

#[test]
fn certificate_request_is_built_and_verified() {
    let mut alice = backend();
    let (sig_key, sig_point) = alice.generate(KeyUsage::Sign).unwrap();
    let req = CertificationRequest::build(&mut alice, &sig_key, "Alice", &sig_point).unwrap();
    let der = req.to_der().unwrap();
    let req = CertificationRequest::from_der(&der).unwrap();
    let mut curve = Curve257::new().unwrap();
    let (subject, point) = req.verify(&mut curve).unwrap();
    assert_eq!(point, sig_point);
    assert_eq!(subject.user_id, keys::user_id_of_point(&sig_point).unwrap());
    assert_eq!(subject.display_name, "Alice");

    // a request whose SPKI is another key: the UID no longer matches, before the signature is even
    // checked
    let mut bob = backend();
    let (_, bob_point) = bob.generate(KeyUsage::Sign).unwrap();
    let mut forged = req.clone();
    forged.info.subject_pk_info = keys::spki(&bob_point).unwrap();
    assert!(matches!(
        forged.verify(&mut curve),
        Err(Error::Profile("CertificationRequest subject UID"))
    ));

    // a flipped signature byte
    let mut bad = der.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(matches!(
        CertificationRequest::from_der(&bad)
            .unwrap()
            .verify(&mut curve),
        Err(Error::Signature)
    ));
}

// ---- Messages (5.6, 5.7, 5.8) ----

struct Sent {
    envelope_der: Vec<u8>,
    message_id: keys::MessageId,
}

fn send(sender: &mut User, recipients: &[&User], body: &str) -> Sent {
    let message_id: keys::MessageId = drbg::random_array().unwrap();
    let mut to: Vec<keys::UserId> = recipients.iter().map(|r| r.user_id).collect();
    let p = Payload::new(
        &message_id,
        &sender.user_id,
        &to,
        time::generalized(NOW).unwrap(),
        "hello",
        body,
        &[],
    )
    .unwrap();
    let sd = SignedData::build(&mut sender.backend, &sender.cert_sig, &p, NOW).unwrap();
    let sd_der = sd.to_der().unwrap();

    let mut recips: Vec<Recipient> = recipients
        .iter()
        .map(|r| Recipient::of(&r.cert_enc).unwrap())
        .collect();
    recips.push(Recipient::of(&sender.cert_enc).unwrap());
    let cek = drbg::random_array().unwrap();
    let iv = drbg::random_array().unwrap();
    let ukm = drbg::random_array().unwrap();
    let ed = EnvelopedData::seal(
        &mut sender.backend,
        &recips,
        protocol::pki::algs::ID_SIGNED_DATA,
        &sd_der,
        &cek,
        &iv,
        &ukm,
    )
    .unwrap();

    to.push(sender.user_id);
    let env = OuterEnvelope::new(OuterHeader::new(&message_id, &to, &[]).unwrap(), &ed).unwrap();
    Sent {
        envelope_der: env.to_der().unwrap(),
        message_id,
    }
}

fn receive(me: &mut User, ca: &Certificate, envelope_der: &[u8]) -> protocol::Result<Verified> {
    let mut curve = Curve257::new().unwrap();
    let env = OuterEnvelope::from_der(envelope_der)?;
    let ed = env.enveloped_data()?;
    let sd_der = ed.open(
        &mut me.backend,
        &curve,
        &me.enc_key,
        protocol::pki::algs::ID_SIGNED_DATA,
    )?;
    let sd = SignedData::from_der(&sd_der)?;
    let v = sd.verify(&mut curve, ca, NOW)?;
    let checked = v.payload.check()?;
    checked.matches_header(&env.header)?;
    assert_eq!(checked.from, v.sender, "check 7");
    assert!(
        env.header.check()?.recipients.contains(&me.user_id),
        "check 9"
    );
    Ok(v)
}

#[test]
fn message_round_trip_between_three_users() {
    let mut ca = new_ca();
    let mut alice = enroll(&mut ca, "Alice");
    let mut bob = enroll(&mut ca, "Bob");
    let mut carol = enroll(&mut ca, "Carol");
    let mut dave = enroll(&mut ca, "Dave");

    let sent = send(&mut alice, &[&bob, &carol], "Привіт, Bob and Carol");
    let (alice_id, alice_sig_key) = (alice.user_id, alice.sig_key);
    for me in [&mut bob, &mut carol, &mut alice] {
        let v = receive(me, &ca.cert, &sent.envelope_der).unwrap();
        assert_eq!(v.sender, alice_id);
        assert_eq!(
            v.payload.body.content.as_bytes(),
            "Привіт, Bob and Carol".as_bytes()
        );
        assert_eq!(v.signing_time, NOW);
        assert_eq!(v.payload.check().unwrap().message_id, sent.message_id);
        assert_eq!(v.cert_sig.ski().unwrap(), alice_sig_key);
    }
    assert!(matches!(
        receive(&mut dave, &ca.cert, &sent.envelope_der),
        Err(Error::NotARecipient)
    ));
}

#[test]
fn tampering_with_the_envelope_is_detected() {
    let mut ca = new_ca();
    let mut alice = enroll(&mut ca, "Alice");
    let mut bob = enroll(&mut ca, "Bob");
    let sent = send(&mut alice, &[&bob], "x");
    let env = OuterEnvelope::from_der(&sent.envelope_der).unwrap();
    let curve = Curve257::new().unwrap();

    // a flipped ciphertext byte: the content decrypts to garbage, SignedData does not parse or
    // the digest fails
    let mut ed = env.enveloped_data().unwrap();
    let mut ct = ed
        .encrypted_content_info
        .encrypted_content
        .clone()
        .unwrap()
        .as_bytes()
        .to_vec();
    ct[10] ^= 1;
    ed.encrypted_content_info.encrypted_content = Some(der::asn1::OctetString::new(ct).unwrap());
    let sd_der = ed
        .open(
            &mut bob.backend,
            &curve,
            &bob.enc_key,
            protocol::pki::algs::ID_SIGNED_DATA,
        )
        .unwrap();
    let outcome = SignedData::from_der(&sd_der)
        .map_err(Error::from)
        .and_then(|sd| sd.verify(&mut Curve257::new().unwrap(), &ca.cert, NOW));
    assert!(outcome.is_err());

    // a flipped wrapped-key byte fails the wrap check value
    let mut ed = env.enveloped_data().unwrap();
    let RecipientInfo::Kari(kari) = ed.recipient_infos.as_slice()[0].clone();
    let mut kari = kari;
    let mut w = kari.recipient_encrypted_keys[0]
        .encrypted_key
        .as_bytes()
        .to_vec();
    w[40] ^= 1;
    kari.recipient_encrypted_keys[0].encrypted_key = der::asn1::OctetString::new(w).unwrap();
    let mut infos = der::asn1::SetOfVec::new();
    infos.insert(RecipientInfo::Kari(kari)).unwrap();
    ed.recipient_infos = infos;
    assert!(ed
        .open(
            &mut bob.backend,
            &curve,
            &bob.enc_key,
            protocol::pki::algs::ID_SIGNED_DATA
        )
        .is_err());

    // two senders are told apart by the certificate carried in SignedData
    let mut carol = enroll(&mut ca, "Carol");
    let sent2 = send(&mut carol, &[&bob], "y");
    let v1 = receive(&mut bob, &ca.cert, &sent.envelope_der).unwrap();
    let v2 = receive(&mut bob, &ca.cert, &sent2.envelope_der).unwrap();
    assert_ne!(v1.sender, v2.sender);
}

#[test]
fn signed_attributes_are_a_set_of_and_implicitly_tagged_in_signer_info() {
    let mut ca = new_ca();
    let mut alice = enroll(&mut ca, "Alice");
    let p = Payload::new(
        &[1; 16],
        &alice.user_id,
        &[alice.user_id],
        time::generalized(NOW).unwrap(),
        "s",
        "b",
        &[],
    )
    .unwrap();
    let sd = SignedData::build(&mut alice.backend, &alice.cert_sig, &p, NOW).unwrap();
    let si = &sd.signer_infos.as_slice()[0];
    let attrs = si.signed_attrs.as_ref().unwrap();
    assert_eq!(attrs.len(), 3);
    let set_der = attrs.to_der().unwrap();
    assert_eq!(set_der[0], 0x31);
    let si_der = si.to_der().unwrap();
    // the same bytes appear inside SignerInfo with the tag replaced by A0
    let mut tagged = set_der.clone();
    tagged[0] = 0xA0;
    assert!(si_der.windows(tagged.len()).any(|w| w == tagged.as_slice()));
    // the signature is over the SET OF form
    let s = sig::from_octet_string(&si.signature).unwrap();
    let mut curve = Curve257::new().unwrap();
    let point = alice.cert_sig.point().unwrap();
    sig::verify(&mut curve, &point, &set_der, &s).unwrap();
    assert!(sig::verify(&mut curve, &point, &tagged, &s).is_err());
}

#[test]
fn payload_header_mismatch_is_detected() {
    let mut ca = new_ca();
    let mut alice = enroll(&mut ca, "Alice");
    let mut bob = enroll(&mut ca, "Bob");
    let sent = send(&mut alice, &[&bob], "x");
    let mut env = OuterEnvelope::from_der(&sent.envelope_der).unwrap();
    env.header.recipients.pop(); // drop the sender from recipients
    let mut curve = Curve257::new().unwrap();
    let ed = env.enveloped_data().unwrap();
    let sd_der = ed
        .open(
            &mut bob.backend,
            &curve,
            &bob.enc_key,
            protocol::pki::algs::ID_SIGNED_DATA,
        )
        .unwrap();
    let sd = SignedData::from_der(&sd_der).unwrap();
    let v = sd.verify(&mut curve, &ca.cert, NOW).unwrap();
    let checked = v.payload.check().unwrap();
    assert!(matches!(
        checked.matches_header(&env.header),
        Err(Error::Profile("recipients differ from Payload.to ∪ {from}"))
    ));
}

// ---- Authentication (5.5) ----

#[test]
fn session_token_is_issued_and_verified_statelessly() {
    let k: [u8; 32] = drbg::random_array().unwrap();
    let body = SessionTokenBody::new(
        &[9u8; 32],
        time::generalized(NOW).unwrap(),
        time::generalized(NOW + 3600).unwrap(),
        &[1u8; 16],
    )
    .unwrap();
    assert_eq!(body.context, auth::SESSION_CONTEXT);
    let token = SessionToken::issue(&k, body).unwrap();
    let der = token.to_der().unwrap();
    let token = SessionToken::from_der(&der).unwrap();
    assert_eq!(token.verify(&k, NOW + 10).unwrap(), [9u8; 32]);
    assert!(token.verify(&k, NOW + 3600).is_err());
    let other: [u8; 32] = drbg::random_array().unwrap();
    assert!(matches!(
        token.verify(&other, NOW),
        Err(Error::Profile("SessionToken.mac"))
    ));
}

#[test]
fn auth_tbs_and_enc_key_binding_sign_and_verify() {
    let mut ca = new_ca();
    let mut alice = enroll(&mut ca, "Alice");
    let mut curve = Curve257::new().unwrap();
    let point = alice.cert_sig.point().unwrap();
    let tbs = AuthTbs::new(
        "mail.example",
        &[3u8; 32],
        time::generalized(NOW).unwrap(),
        &alice.user_id,
        &[4u8; 32],
    )
    .unwrap();
    let der = tbs.to_der().unwrap();
    let s = sig::sign(&mut alice.backend, &alice.sig_key, &der).unwrap();
    sig::verify(&mut curve, &point, &der, &s).unwrap();

    let ekb = EncKeyBinding::new(
        &alice.user_id,
        keys::spki(&alice.enc_point).unwrap(),
        time::generalized(NOW).unwrap(),
    )
    .unwrap();
    let der = ekb.to_der().unwrap();
    let s = sig::sign(&mut alice.backend, &alice.sig_key, &der).unwrap();
    sig::verify(&mut curve, &point, &der, &s).unwrap();
    assert_eq!(
        keys::point_from_spki(&ekb.enc_key).unwrap(),
        alice.enc_point
    );
}

// ---- Interoperability ----

#[test]
fn real_dstu_certificate_carries_a_valid_point_in_our_encoding() {
    // A test certificate from the UAPKI repository (Diia test CA). Its signature algorithm is the
    // older DSTU 4145 + GOST 34.311 identifier and its parameters are explicit, so it is not in
    // our profile, but its public key is a compressed little-endian point on the m = 257 curve in
    // exactly the BIT STRING / OCTET STRING layout of 4.2.
    let der = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../third_party/uapki/library/test/data/certs/diia-test-sign-7775603.cer"
    ))
    .unwrap();
    let cert = x509_cert::Certificate::from_der(&der).unwrap();
    let spki = cert.tbs_certificate().subject_public_key_info();
    let point = keys::point_from_bit_string(&spki.subject_public_key).unwrap();
    let curve = Curve257::new().unwrap();
    let q = protocol::keys::point::validate(&curve, &point).unwrap();
    assert_eq!(curve.compress(&q).unwrap(), point);
    assert!(matches!(
        keys::point_from_spki(spki),
        Err(Error::Profile(_))
    ));
}

#[test]
fn our_cms_and_certificate_encodings_are_read_by_rustcrypto_identically() {
    // Our containers declare only the profile's alternatives; RustCrypto's cms and x509-cert declare
    // the full RFC 5652 / RFC 5280 types. The bytes must agree in both directions.
    let mut ca = new_ca();
    let mut alice = enroll(&mut ca, "Alice");
    let mut bob = enroll(&mut ca, "Bob");
    let sent = send(&mut alice, &[&bob], "cross-check");
    let env = OuterEnvelope::from_der(&sent.envelope_der).unwrap();

    // ContentInfo and EnvelopedData with KeyAgreeRecipientInfo / rKeyId
    let ci_der = env.content.to_der().unwrap();
    let ci = cms::content_info::ContentInfo::from_der(&ci_der).unwrap();
    assert_eq!(ci.to_der().unwrap(), ci_der);
    let ed_der = env.enveloped_data().unwrap().to_der().unwrap();
    let ed = cms::enveloped_data::EnvelopedData::from_der(&ed_der).unwrap();
    assert_eq!(ed.to_der().unwrap(), ed_der);
    let cms::enveloped_data::RecipientInfo::Kari(kari) = &ed.recip_infos.0.as_slice()[0] else {
        panic!("kari expected");
    };
    assert_eq!(kari.recipient_enc_keys.len(), 2);
    assert!(matches!(
        kari.recipient_enc_keys[0].rid,
        cms::enveloped_data::KeyAgreeRecipientIdentifier::RKeyId(_)
    ));

    // SignedData with one SignerInfo identified by SKI
    let curve = Curve257::new().unwrap();
    let sd_der = env
        .enveloped_data()
        .unwrap()
        .open(
            &mut bob.backend,
            &curve,
            &bob.enc_key,
            protocol::pki::algs::ID_SIGNED_DATA,
        )
        .unwrap();
    let sd = cms::signed_data::SignedData::from_der(&sd_der).unwrap();
    assert_eq!(sd.to_der().unwrap(), sd_der);
    assert_eq!(sd.signer_infos.0.len(), 1);
    assert!(matches!(
        sd.signer_infos.0.as_slice()[0].sid,
        cms::signed_data::SignerIdentifier::SubjectKeyIdentifier(_)
    ));

    // the certificate
    let cert_der = alice.cert_sig.to_der().unwrap();
    let cert = x509_cert::Certificate::from_der(&cert_der).unwrap();
    assert_eq!(cert.to_der().unwrap(), cert_der);
    assert_eq!(cert.tbs_certificate().extensions().unwrap().len(), 4);
}
