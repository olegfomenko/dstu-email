//! The client core against the server over pinned TLS: a CA, two users and the server in one
//! process, with the real listener of `server::tls`. Runs only with `DATABASE_URL`, on an emptied
//! database, like the API tests; the TLS certificate is the fixture under `fixtures/`.

use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

use client::{Ca, Error, Server, User, Validity};
use protocol::send::{Attachment, Draft};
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

/// CA, two users and the server in one process over pinned TLS, on an emptied database.
#[test]
fn round_trip_over_pinned_tls() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL not set: client round trip skipped");
        return;
    };
    let root = temp_root("tls");
    let cert_pem = include_bytes!("fixtures/tls-cert.pem");
    let key_pem = include_bytes!("fixtures/tls-key.pem");
    let cert_der = include_bytes!("fixtures/tls-cert.der");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server {
        host: "127.0.0.1".to_owned(),
        port: listener.local_addr().unwrap().port(),
        pinned_cert: cert_der.to_vec(),
    };
    let mut ca = Ca::create(
        &root.join("ca"),
        &CA_KEY,
        "Test CA",
        Validity::from_now(10 * YEAR),
        Some(server.clone()),
    )
    .unwrap();
    let ca_root = ca.root().clone();

    let (ready, started) = mpsc::channel();
    thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let store = server::Store::connect(&url).await.unwrap();
            sqlx::query(
                "TRUNCATE users, revoked_serials, crls, nonces, messages, message_recipients, \
                 message_blobs",
            )
            .execute(store.get_pool())
            .await
            .unwrap();
            let state = server::AppState::new(
                "127.0.0.1".to_owned(),
                zeroize::Zeroizing::new([3u8; 32]),
                ca_root,
                3600,
                store,
                Box::new(server::SystemClock),
            );
            let tls = server::tls::config(cert_pem, key_pem).unwrap();
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            ready.send(()).unwrap();
            server::tls::serve(listener, tls, server::router(state))
                .await
                .unwrap();
        });
    });
    started.recv().unwrap();

    let alice_profile = ca
        .enroll(
            &root.join("alice"),
            &USER_KEY,
            "Alice",
            Validity::from_now(YEAR),
        )
        .unwrap();
    let bob_profile = ca
        .enroll(
            &root.join("bob"),
            &USER_KEY,
            "Bob",
            Validity::from_now(YEAR),
        )
        .unwrap();
    ca.upload_pair(&alice_profile).unwrap();
    ca.upload_pair(&bob_profile).unwrap();

    let mut alice = User::open(&root.join("alice"), &USER_KEY).unwrap();
    let mut bob = User::open(&root.join("bob"), &USER_KEY).unwrap();
    assert!(matches!(bob.fetch_new(), Err(Error::NoSession)));
    alice.login().unwrap();
    bob.login().unwrap();

    let draft = Draft {
        subject: "hi",
        body: "a line of text",
        attachments: &[Attachment {
            name: "a.txt",
            media_type: "text/plain",
            data: b"hello attachment",
        }],
    };
    let id = alice.send(&[*bob.user_id()], &draft).unwrap();

    let got = bob.fetch_new().unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].message_id, id);
    let message = got[0].outcome.as_ref().unwrap();
    assert_eq!(&message.sender, alice.user_id());
    assert_eq!(message.payload.subject, "hi");
    assert_eq!(
        bob.fetch_attachment(message, 0).unwrap(),
        b"hello attachment"
    );
    assert!(bob.fetch_new().unwrap().is_empty(), "the cursor moved on");
    assert_eq!(alice.fetch_new().unwrap().len(), 1, "the sender's own copy");

    // revoke Bob: the server removes him and refuses his session
    let crl = ca
        .revoke(
            &[bob_profile
                .cert_sig
                .tbs_certificate
                .serial_number
                .as_bytes()
                .to_vec()],
            CrlReason::CessationOfOperation,
        )
        .unwrap();
    let removed = ca.upload_crl(&crl).unwrap();
    assert_eq!(removed, vec![*bob.user_id()]);
    assert!(matches!(
        bob.fetch_new(),
        Err(Error::Server { status: 403, .. })
    ));
    // Alice's cache still has Bob within T_dir: the server refuses, and the cache learns
    assert!(matches!(
        alice.send(&[*bob.user_id()], &draft),
        Err(Error::Server { status: 404, .. })
    ));
    assert!(matches!(
        alice.send(&[*bob.user_id()], &draft),
        Err(Error::State("recipient is not listed"))
    ));
}
