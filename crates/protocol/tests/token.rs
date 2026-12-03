//! The token backend (`keys::token`) on a real DIAMOND 2000, through the 5.3.2 enrolment and the
//! key paths of 5.7 and 5.8, against a CA and a peer in software. It wipes the token: run it only
//! with a spare one plugged in, alone:
//!
//! `cargo test -p protocol --test token -- --ignored`
//!
//! `TOKEN_LIB` defaults to the vendored `libsisp11.dylib`, `TOKEN_USER_PIN` to `12345678`. The SO
//! PIN only moves between `000000` and `111111` and ends at `111111`.

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as Pkcs11Error, RvError};
use cryptoki::object::{Attribute, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use der::Encode;
use protocol::cms::kdf::UKM_LEN;
use protocol::cms::ContentInfo;
use protocol::keys::backend::{KeyBackend, KeyUsage};
use protocol::keys::soft::{MemoryStore, SoftBackend};
use protocol::keys::token::backend::TokenBackend;
use protocol::pki::cert::{self, Certificate, Kind, Request, TbsCertificate};
use protocol::pki::enrolment::ca::{self as ca_side, CaKey, Finished};
use protocol::pki::enrolment::user::{self, UserKeys};
use protocol::pki::enrolment::{Code, Invite};
use protocol::{key_id, Error, KeyId};
use uapkic::dstu4145::Curve257;

const NOW: u64 = 1_800_000_000;
const YEAR: u64 = 365 * 24 * 3600;

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn library() -> String {
    let vendored = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../third_party/sisp11/lib/macos-universal/libsisp11.dylib"
    );
    env("TOKEN_LIB", vendored)
}

/// The only SO PINs the tests use: the factory one and one other. Every `token_init` here moves the
/// SO PIN to the other one, starting from whichever is in force; a wrong SO PIN costs nothing, as
/// the token does not limit its attempts.
const SO_PINS: [&str; 2] = ["000000", "111111"];

/// `token_init` that leaves the SO PIN at `so_new`, one of [`SO_PINS`].
fn init(lib: &str, so_new: &str, pin: &str) {
    assert!(SO_PINS.contains(&so_new));
    for so_old in SO_PINS {
        let r = TokenBackend::token_init(lib.into(), so_old.into(), so_new.into(), pin.into());
        match r {
            Ok(()) => return,
            Err(Error::Token(Pkcs11Error::Pkcs11(RvError::PinIncorrect, _))) => continue,
            Err(e) => panic!("token_init: {e}"),
        }
    }
    panic!("the SO PIN is neither 000000 nor 111111; reset it with the vendor's utility");
}

/// The objects labelled `mail-eph` the user sees; with `leave`, one is added first, as an
/// interrupted `wrap_cek` would leave it. No `TokenBackend` may be open meanwhile.
fn ephemeral_objects(lib: &str, pin: &str, leave: bool) -> usize {
    let pkcs11 = Pkcs11::new(lib).unwrap();
    pkcs11
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let slot = pkcs11.get_slots_with_token().unwrap()[0];
    let count = {
        let session = pkcs11.open_rw_session(slot).unwrap();
        session
            .login(UserType::User, Some(&AuthPin::new(pin.into())))
            .unwrap();
        let label = Attribute::Label(b"mail-eph".to_vec());
        if leave {
            session
                .create_object(&[
                    Attribute::Class(ObjectClass::DATA),
                    Attribute::Token(true),
                    label.clone(),
                    Attribute::Value(vec![0]),
                ])
                .unwrap();
        }
        session.find_objects(&[label]).unwrap().len()
    };
    pkcs11.finalize().unwrap();
    count
}

fn soft() -> SoftBackend {
    SoftBackend::new(Box::new(MemoryStore::new())).unwrap()
}

struct Ca {
    backend: SoftBackend,
    key: KeyId,
    cert: Certificate,
}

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

fn new_ca() -> Ca {
    let mut backend = soft();
    let (key, point) = backend.generate(KeyUsage::Sign).unwrap();
    let name = cert::ca_name("Token Test CA").unwrap();
    let serial: [u8; 16] = uapkic::drbg::random_array().unwrap();
    let cert = TbsCertificate::build(&Request {
        kind: Kind::Ca,
        serial: &serial,
        issuer: &name,
        subject: &name,
        not_before: NOW - 3600,
        not_after: NOW + 5 * YEAR,
        point: &point,
        issuer_ski: &key,
    })
    .unwrap()
    .issue(&mut backend, &key)
    .unwrap();
    Ca { backend, key, cert }
}

#[test]
#[ignore = "needs a spare DIAMOND 2000 token plugged in; wipes it"]
fn token_backend_end_to_end() {
    let lib = library();
    let pin = env("TOKEN_USER_PIN", "12345678");
    let mut ca = new_ca();
    let ca_der = ca.cert.to_der().unwrap();
    let mut curve = Curve257::new().unwrap();

    // 5.3.2: the token is prepared
    init(&lib, "000000", &pin);
    let mut token = TokenBackend::new(lib.clone(), pin.clone()).unwrap();

    // key pairs: IDs are the SKIs, points read back the same; a prepared token holds none of ours
    assert!(!token.has_user_keys().unwrap());
    let keys = UserKeys::generate(&mut token).unwrap();
    assert!(token.has_user_keys().unwrap());
    assert_eq!(key_id(&keys.sig_point).unwrap(), keys.sig_key);
    assert_eq!(key_id(&keys.enc_point).unwrap(), keys.enc_key);
    assert_eq!(
        token.public_point(&keys.sig_key).unwrap(),
        Some(keys.sig_point)
    );
    assert_eq!(
        token.public_point(&keys.enc_key).unwrap(),
        Some(keys.enc_point)
    );

    // 5.3.4 to 5.3.7: the requests signed on the token and checked in software, the challenge
    // opened on the token (derive, KDF, unwrap), the pair issued and checked
    let new = ca_side::invite(
        &mut ca.backend,
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        "Token User",
        365,
        NOW + 3600,
        NOW,
    )
    .unwrap();
    let (first, exchange) = user::request(&mut token, &keys, &new.invite, &new.code, NOW).unwrap();
    let (challenge, y) = ca_side::challenge(
        &mut ca.backend,
        &mut curve,
        CaKey {
            cert: &ca.cert,
            key: &ca.key,
        },
        held(&new.code, &new.invite, std::slice::from_ref(&first)),
        NOW,
    )
    .unwrap();
    let (answer, exchange) = user::answer_challenge(
        &mut token,
        &mut curve,
        &ca.cert,
        &keys,
        &[first.clone(), challenge.clone()],
        &exchange,
        NOW,
    )
    .unwrap();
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
        held(&new.code, &new.invite, &[first, challenge, answer]),
        &y,
        NOW,
    )
    .unwrap()
    else {
        panic!("not issued");
    };
    let (cert_sig, cert_enc) = (*cert_sig, *cert_enc);
    user::read_certificates(
        &mut curve,
        &ca.cert,
        &keys,
        &new.invite,
        &exchange,
        &response,
    )
    .unwrap();

    // certificates stored and found again by kind
    let (sig_der, enc_der) = (cert_sig.to_der().unwrap(), cert_enc.to_der().unwrap());
    token.store_certificate(&sig_der).unwrap();
    token.store_certificate(&enc_der).unwrap();
    assert_eq!(token.certificate(true).unwrap(), (keys.sig_key, sig_der));
    assert_eq!(token.certificate(false).unwrap(), (keys.enc_key, enc_der));
    assert!(token.store_certificate(&ca_der).is_err());

    // key agreement both ways against software peers (two recipients from one ephemeral pair),
    // and a wrong UKM refused
    let mut peer = soft();
    let (peer_key, peer_point) = peer.generate(KeyUsage::Derive).unwrap();
    let mut peer2 = soft();
    let (peer2_key, peer2_point) = peer2.generate(KeyUsage::Derive).unwrap();
    let ukm = [7u8; UKM_LEN];
    let cek = [9u8; 32];
    let (e, wrapped) = token
        .wrap_cek(&[peer_point, peer2_point], &ukm, &cek)
        .unwrap();
    assert_eq!(
        peer.unwrap_cek(&peer_key, &e, &ukm, &wrapped[0]).unwrap(),
        cek
    );
    assert_eq!(
        peer2.unwrap_cek(&peer2_key, &e, &ukm, &wrapped[1]).unwrap(),
        cek
    );
    let (e, wrapped) = peer.wrap_cek(&[keys.enc_point], &ukm, &cek).unwrap();
    assert_eq!(
        token
            .unwrap_cek(&keys.enc_key, &e, &ukm, &wrapped[0])
            .unwrap(),
        cek
    );
    assert!(token
        .unwrap_cek(&keys.enc_key, &e, &[8u8; UKM_LEN], &wrapped[0])
        .is_err());

    let random = token.random(64).unwrap();
    assert_eq!(random.len(), 64);
    assert_ne!(random, vec![0u8; 64]);

    // no ephemeral pair outlives wrap_cek, and a leftover one is cleared when the token opens
    drop(token);
    assert_eq!(ephemeral_objects(&lib, &pin, false), 0);
    assert_eq!(ephemeral_objects(&lib, &pin, true), 1);
    drop(TokenBackend::new(lib.clone(), pin.clone()).unwrap());
    assert_eq!(ephemeral_objects(&lib, &pin, false), 0);
    let mut token = TokenBackend::new(lib.clone(), pin.clone()).unwrap();

    // delete takes the key pair and its certificate
    token.delete(&keys.sig_key).unwrap();
    assert_eq!(token.public_point(&keys.sig_key).unwrap(), None);
    assert!(token.certificate(true).is_err());
    assert!(token.sign(&keys.sig_key, &[1u8; 32]).is_err());
    drop(token);

    // re-initialization wipes what the enrolment left, and leaves the SO PIN at 111111
    init(&lib, "111111", &pin);
    let token = TokenBackend::new(lib, pin).unwrap();
    assert_eq!(token.public_point(&keys.enc_key).unwrap(), None);
    assert!(token.certificate(false).is_err());
}
