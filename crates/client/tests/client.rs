//! The client core offline: a CA and a user identity on disk, revocation, the state files. The
//! round trip against the server over pinned TLS is `crates/server/tests/client.rs`.

use std::path::PathBuf;

use client::state::{UserState, T_DUP_SECS};
use client::{Ca, Error, Server, User, Validity};
use protocol::cert::Kind;
use protocol::{crl, time};
use uapkic::dstu4145::Curve257;
use x509_cert::ext::pkix::CrlReason;

const YEAR: u64 = 365 * 24 * 3600;
const CA_KEY: [u8; 32] = [7u8; 32];
const USER_KEY: [u8; 32] = [9u8; 32];

fn temp_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("client-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn some_server() -> Server {
    Server {
        host: "127.0.0.1".to_owned(),
        port: 8443,
        pinned_cert: vec![1, 2, 3],
    }
}

#[test]
fn ca_enrolls_a_user_and_both_reopen() {
    let root = temp_root("enroll");
    let server = some_server();
    let mut ca = Ca::create(
        &root.join("ca"),
        &CA_KEY,
        "Test CA",
        Validity::from_now(10 * YEAR),
        Some(server.clone()),
    )
    .unwrap();
    let profile = ca
        .enroll(
            &root.join("alice"),
            &USER_KEY,
            "Alice",
            Validity::from_now(YEAR),
        )
        .unwrap();
    assert_eq!(&profile.ca_root, ca.root());
    assert_eq!(profile.server, server);
    let mut curve = Curve257::new().unwrap();
    let now = time::now();
    profile
        .cert_sig
        .validate_user(&mut curve, Kind::UserSig, ca.root(), now)
        .unwrap();
    profile
        .cert_enc
        .validate_user(&mut curve, Kind::UserEnc, ca.root(), now)
        .unwrap();

    let ca2 = Ca::open(&root.join("ca"), &CA_KEY).unwrap();
    assert_eq!(ca2.root(), ca.root());
    let user = User::open(&root.join("alice"), &USER_KEY).unwrap();
    assert_eq!(user.profile(), &profile);
    assert_eq!(user.user_id(), &profile.user_id);
    // the wrong wrapping key opens nothing
    assert!(User::open(&root.join("alice"), &CA_KEY).is_err());
    // a CA without a server cannot write a profile
    let mut offline = Ca::create(
        &root.join("offline"),
        &CA_KEY,
        "Offline CA",
        Validity::from_now(YEAR),
        None,
    )
    .unwrap();
    assert!(matches!(
        offline.enroll(
            &root.join("bob"),
            &USER_KEY,
            "Bob",
            Validity::from_now(YEAR)
        ),
        Err(Error::NoServer)
    ));
}

#[test]
fn crls_are_complete_and_numbered_across_reopens() {
    let root = temp_root("crl");
    let mut ca = Ca::create(
        &root.join("ca"),
        &CA_KEY,
        "Test CA",
        Validity::from_now(10 * YEAR),
        Some(some_server()),
    )
    .unwrap();
    let alice = ca
        .enroll(
            &root.join("alice"),
            &USER_KEY,
            "Alice",
            Validity::from_now(YEAR),
        )
        .unwrap();
    let bob = ca
        .enroll(
            &root.join("bob"),
            &USER_KEY,
            "Bob",
            Validity::from_now(YEAR),
        )
        .unwrap();
    let serial = |p: &client::Profile| p.cert_sig.tbs_certificate.serial_number.as_bytes().to_vec();
    let mut curve = Curve257::new().unwrap();
    let now = time::now();

    let first = ca
        .revoke(&[serial(&alice)], CrlReason::KeyCompromise)
        .unwrap();
    let info = crl::verify(&mut curve, &first, ca.root(), now).unwrap();
    assert_eq!(info.number, 1);
    assert_eq!(info.revoked.len(), 1);

    let mut ca = Ca::open(&root.join("ca"), &CA_KEY).unwrap();
    let second = ca
        .revoke(&[serial(&bob)], CrlReason::CessationOfOperation)
        .unwrap();
    let info = crl::verify(&mut curve, &second, ca.root(), now).unwrap();
    assert_eq!(info.number, 2);
    assert_eq!(
        info.revoked.len(),
        2,
        "the CRL carries every revocation so far"
    );
    assert!(Ca::crl_der(&second).unwrap().len() > 100);
}

#[test]
fn user_state_persists_the_cursor_and_the_seen_pairs() {
    let dir = temp_root("state");
    let a = [1u8; 32];
    let m = [2u8; 16];
    let now = time::now();
    let mut state = UserState::load(&dir).unwrap();
    assert_eq!(state.cursor, 0);
    state.cursor = 5;
    assert!(state.record(&a, &m, now));
    assert!(!state.record(&a, &m, now));
    state.save().unwrap();

    let mut again = UserState::load(&dir).unwrap();
    assert_eq!(again.cursor, 5);
    assert!(!again.record(&a, &m, now), "a saved pair is still seen");
    again.prune(now + T_DUP_SECS + 1);
    assert!(again.record(&a, &m, now), "pruned after T_dup");
}
