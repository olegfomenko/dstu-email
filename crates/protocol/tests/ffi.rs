//! The enrolment of 5.3 through the FFI functions the apps call, over two key stores in files:
//! the record shapes, the message counts, the exchange values round-tripped as bytes, and the
//! `failInfo` a refusal carries. Built only with the feature `ffi`.
#![cfg(feature = "ffi")]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use protocol::ffi::enrolment::{EnrolmentRecord, EnrolmentState, PendingEnrolment};
use protocol::ffi::store::KeyStore;
use protocol::ffi::{self, FfiError};
use protocol::pki::enrolment::FailInfo;

/// A key store in a fresh file under the system's temporary directory.
fn store(name: &str) -> Arc<KeyStore> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ffi-enrolment-{}-{name}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("keys.bin").to_string_lossy().into_owned();
    KeyStore::open(path, ffi::store::random_wrapping_key().unwrap()).unwrap()
}

struct Ca {
    store: Arc<KeyStore>,
    der: Vec<u8>,
    key: Vec<u8>,
}

fn ca() -> Ca {
    let store = store("ca");
    let root = ffi::ca::create_ca_root(store.clone(), "FFI CA".into(), ffi::validity_for_days(365))
        .unwrap();
    Ca {
        store,
        der: root.der,
        key: root.key_id,
    }
}

fn record(id: &[u8], invite: &[u8], messages: &[&[u8]]) -> EnrolmentRecord {
    EnrolmentRecord {
        enrolment_id: id.to_vec(),
        invite: invite.to_vec(),
        messages: messages.iter().map(|m| m.to_vec()).collect(),
    }
}

#[test]
fn enrolment_through_the_ffi() {
    let ca = ca();
    let now = ffi::now_seconds();
    let new = ffi::enrolment::create_invite(
        ca.store.clone(),
        ca.der.clone(),
        ca.key.clone(),
        "Alice".into(),
        30,
        now + 3600,
        now,
    )
    .unwrap();
    // the code as the person types it
    let text = ffi::enrolment::enrolment_code_text(new.code.clone()).unwrap();
    let typed = format!(" {} ", text.to_uppercase());
    let code = ffi::enrolment::parse_enrolment_code(typed).unwrap();
    assert_eq!(code, new.code);
    assert_eq!(
        ffi::enrolment::enrolment_id_of(code.clone()).unwrap(),
        new.enrolment_id
    );
    let info = ffi::enrolment::read_invite(new.invite.clone(), ca.der.clone()).unwrap();
    assert_eq!(
        (info.display_name.as_str(), info.validity_days),
        ("Alice", 30)
    );
    assert_eq!(ffi::ca::ca_fingerprint(ca.der.clone()).unwrap().len(), 52);

    // the user's requests; a record goes through the fetch encoding
    let user = store("user");
    let keys = ffi::enrolment::generate_user_keys(user.clone()).unwrap();
    let first: PendingEnrolment = ffi::enrolment::request_certificates(
        user.clone(),
        keys.clone(),
        ca.der.clone(),
        code.clone(),
        new.invite.clone(),
        now,
    )
    .unwrap();
    let body =
        ffi::enrolment::encode_enrolment_message(new.enrolment_id.clone(), first.message.clone());
    assert!(body.is_ok());
    let r1 = record(&new.enrolment_id, &new.invite, &[&first.message]);
    assert_eq!(
        ffi::enrolment::ca_enrolment_status(r1.clone(), ca.der.clone(), new.code.clone(), now)
            .unwrap(),
        EnrolmentState::Requested
    );
    let applicant =
        ffi::enrolment::review_request(ca.der.clone(), code.clone(), r1.clone(), now).unwrap();
    assert_eq!(applicant.user_id, keys.user_id);

    // a wrong number of messages is the caller's mistake
    assert!(matches!(
        ffi::enrolment::finish_enrolment(
            ca.store.clone(),
            ca.der.clone(),
            ca.key.clone(),
            code.clone(),
            vec![0; 32],
            r1.clone(),
            now
        ),
        Err(FfiError::Argument(_))
    ));

    // challenge, answer, issuance
    let challenge = ffi::enrolment::challenge_request(
        ca.store.clone(),
        ca.der.clone(),
        ca.key.clone(),
        code.clone(),
        r1.clone(),
        now,
    )
    .unwrap();
    let r2 = record(
        &new.enrolment_id,
        &new.invite,
        &[&first.message, &challenge.response],
    );
    let recovered =
        ffi::enrolment::pending_enrolment(new.enrolment_id.clone(), first.message.clone()).unwrap();
    assert_eq!(
        (
            recovered.transaction_id.clone(),
            recovered.sender_nonce.clone()
        ),
        (first.transaction_id.clone(), first.sender_nonce.clone())
    );
    // the stored first message must be the app's own
    let foreign = record(
        &new.enrolment_id,
        &new.invite,
        &[&challenge.response, &challenge.response],
    );
    assert!(ffi::enrolment::answer_challenge(
        user.clone(),
        ca.der.clone(),
        keys.clone(),
        foreign,
        first.clone(),
        now
    )
    .is_err());
    let second = ffi::enrolment::answer_challenge(
        user.clone(),
        ca.der.clone(),
        keys.clone(),
        r2.clone(),
        recovered,
        now,
    )
    .unwrap();
    assert_eq!(second.transaction_id, first.transaction_id);
    let r3 = record(
        &new.enrolment_id,
        &new.invite,
        &[&first.message, &challenge.response, &second.message],
    );
    let finished = ffi::enrolment::finish_enrolment(
        ca.store.clone(),
        ca.der.clone(),
        ca.key.clone(),
        code.clone(),
        challenge.y.clone(),
        r3,
        now,
    )
    .unwrap();
    let issued = finished.pair.unwrap();
    assert!(finished.fail_info.is_none());
    let r4 = record(
        &new.enrolment_id,
        &new.invite,
        &[
            &first.message,
            &challenge.response,
            &second.message,
            &finished.response,
        ],
    );
    assert_eq!(
        ffi::enrolment::ca_enrolment_status(r4.clone(), ca.der.clone(), new.code.clone(), now)
            .unwrap(),
        EnrolmentState::Issued
    );
    assert_eq!(
        ffi::enrolment::user_enrolment_status(
            r4.clone(),
            ca.der.clone(),
            new.enrolment_id.clone(),
            Some(first.message.clone()),
            now,
        )
        .unwrap(),
        EnrolmentState::Issued
    );
    assert!(ffi::enrolment::user_enrolment_status(
        r4.clone(),
        ca.der.clone(),
        new.enrolment_id.clone(),
        None,
        now
    )
    .is_err());
    let read = ffi::enrolment::read_certificates(ca.der.clone(), keys, r4, second).unwrap();
    assert_eq!(
        (read.cert_sig, read.cert_enc),
        (issued.cert_sig, issued.cert_enc)
    );
}

#[test]
fn a_refusal_carries_the_failinfo_of_the_review() {
    let ca = ca();
    let now = ffi::now_seconds();
    let new = ffi::enrolment::create_invite(
        ca.store.clone(),
        ca.der.clone(),
        ca.key.clone(),
        "Bob".into(),
        30,
        now + 3600,
        now,
    )
    .unwrap();
    let user = store("refused");
    let keys = ffi::enrolment::generate_user_keys(user.clone()).unwrap();
    let first = ffi::enrolment::request_certificates(
        user.clone(),
        keys.clone(),
        ca.der.clone(),
        new.code.clone(),
        new.invite.clone(),
        now,
    )
    .unwrap();
    let r1 = record(&new.enrolment_id, &new.invite, &[&first.message]);

    // the operator refuses requests that pass every check: badRequest
    let refusal = ffi::enrolment::reject_request(
        ca.store.clone(),
        ca.der.clone(),
        ca.key.clone(),
        new.code.clone(),
        r1.clone(),
        now,
    )
    .unwrap();
    let r2 = record(&new.enrolment_id, &new.invite, &[&first.message, &refusal]);
    assert_eq!(
        ffi::enrolment::ca_enrolment_status(r2.clone(), ca.der.clone(), new.code.clone(), now)
            .unwrap(),
        EnrolmentState::Rejected {
            info: FailInfo::BadRequest
        }
    );
    assert!(matches!(
        ffi::enrolment::answer_challenge(
            user,
            ca.der.clone(),
            keys,
            r2.clone(),
            first.clone(),
            now
        ),
        Err(FfiError::Rejected(_))
    ));

    // a code that is not this enrolment's: no review and no refusal, an error, so that the CA
    // signs nothing bound to another enrolment's nonces
    let wrong = vec![7u8; 16];
    assert!(matches!(
        ffi::enrolment::review_request(ca.der.clone(), wrong.clone(), r1.clone(), now),
        Err(FfiError::Protocol(_))
    ));
    assert!(
        ffi::enrolment::reject_request(ca.store, ca.der.clone(), ca.key, wrong, r1, now).is_err()
    );
    // the user's own view: another enrolment's id is refused
    assert!(ffi::enrolment::user_enrolment_status(
        r2,
        ca.der,
        vec![9u8; 16],
        Some(first.message),
        now
    )
    .is_err());
}

#[test]
fn a_transaction_id_with_a_leading_zero_round_trips() {
    let bytes = [0u8, 0, 1, 2];
    let id = der::asn1::Uint::new(&bytes).unwrap();
    assert_eq!(id.as_bytes(), &[1, 2]);
    assert_eq!(der::asn1::Uint::new(id.as_bytes()).unwrap(), id);
}
