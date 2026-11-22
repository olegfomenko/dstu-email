//! The store's statements against Postgres, when `DATABASE_URL` points at a disposable database:
//! what each one reports, and the behaviour only storage can show (uniqueness through the keys,
//! visibility through blobs, paging, expiry and cascade). The decisions built on them are covered
//! by the API tests.

use protocol::keys::backend::{KeyBackend, KeyUsage};
use protocol::keys::soft::{MemoryStore as KeyStore, SoftBackend};
use protocol::pki::cert::{self, Certificate, Kind, Request, TbsCertificate};
use protocol::pki::registration::{Applicant, UserKeys};
use server::store::{self, MessageRow, NewMessage, Store, UserRecord, T_DUP};

const NOW: u64 = 1_800_000_000;

struct Ca {
    backend: SoftBackend,
    key: protocol::KeyId,
    cert: Certificate,
}

fn ca() -> Ca {
    let mut backend = SoftBackend::new(Box::new(KeyStore::new())).unwrap();
    let (key, point) = backend.generate(KeyUsage::Sign).unwrap();
    let name = cert::ca_name("CA").unwrap();
    let serial: [u8; 16] = uapkic::drbg::random_array().unwrap();
    let cert = TbsCertificate::build(&Request {
        kind: Kind::Ca,
        serial: &serial,
        issuer: &name,
        subject: &name,
        not_before: NOW - 1,
        not_after: NOW + 1_000_000,
        point: &point,
        issuer_ski: &key,
    })
    .unwrap()
    .issue(&mut backend, &key)
    .unwrap();
    Ca { backend, key, cert }
}

fn user(ca: &mut Ca, name: &str) -> (UserKeys, UserRecord, [Vec<u8>; 2]) {
    let mut b = SoftBackend::new(Box::new(KeyStore::new())).unwrap();
    let keys = UserKeys::generate(&mut b).unwrap();
    let applicant = Applicant {
        subject: cert::UserSubject {
            user_id: keys.user_id,
            display_name: name.to_owned(),
        },
        pk_sig: keys.sig_point,
        pk_enc: keys.enc_point,
    };
    let (cert_sig, cert_enc) = applicant
        .issue(&mut ca.backend, &ca.cert, &ca.key, NOW - 1, NOW + 1_000_000)
        .unwrap();
    let serials = [
        cert_sig.tbs_certificate.serial_number.as_bytes().to_vec(),
        cert_enc.tbs_certificate.serial_number.as_bytes().to_vec(),
    ];
    (
        keys,
        UserRecord {
            cert_sig,
            cert_enc,
            display_name: name.to_owned(),
        },
        serials,
    )
}

fn message(id: u8, submitter: &UserKeys, recipients: &[&UserKeys], blobs: u8) -> NewMessage {
    let mut m = NewMessage {
        id: [id; 16],
        submitter: submitter.user_id,
        body: vec![id; 100],
        body_hash: [id; 32],
        recipients: recipients.iter().map(|r| r.user_id).collect(),
        blob_ids: (0..blobs).map(|i| [id * 16 + i; 16]).collect(),
        submitted_at: NOW,
    };
    if !m.recipients.contains(&submitter.user_id) {
        m.recipients.push(submitter.user_id);
    }
    m
}

/// Stores a message with its recipients and blobs, as the submit handler does.
async fn store_message(store: &Store, m: &NewMessage) -> bool {
    let mut tx = store.begin_tx().await.unwrap();
    if !store::insert_message(&mut *tx, m).await.unwrap() {
        return false;
    }
    store::insert_recipients(&mut *tx, &m.id, &m.recipients)
        .await
        .unwrap();
    assert!(store::insert_blobs(&mut *tx, &m.id, &m.blob_ids)
        .await
        .unwrap());
    store::set_visible(&mut *tx, &m.id).await.unwrap();
    tx.commit().await.unwrap();
    true
}

async fn upload(store: &Store, blob: &[u8; 16], caller: &UserKeys, data: &[u8]) {
    let mut tx = store.begin_tx().await.unwrap();
    let (message, data_before) = store::get_blob_for_upload(&mut *tx, blob, &caller.user_id, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data_before, None);
    store::set_blob_data(&mut *tx, blob, data).await.unwrap();
    store::set_visible(&mut *tx, &message).await.unwrap();
    tx.commit().await.unwrap();
}

async fn storage(store: &Store) {
    let db = store.get_pool();
    let mut ca = ca();
    let (alice, alice_rec, alice_serials) = user(&mut ca, "Alice");
    let (bob, bob_rec, bob_serials) = user(&mut ca, "Bob");
    let (carol, _, _) = user(&mut ca, "Carol");

    // directory: the key decides a second insert; a row reads back listed
    assert_eq!(store::get_user_row(db, &alice.user_id).await.unwrap(), None);
    assert!(store::insert_user(
        db,
        &alice.user_id,
        &alice_rec,
        &alice_serials,
        &alice_rec.cert_enc.ski().unwrap(),
    )
    .await
    .unwrap());
    assert!(!store::insert_user(
        db,
        &alice.user_id,
        &bob_rec,
        &bob_serials,
        &bob_rec.cert_enc.ski().unwrap(),
    )
    .await
    .unwrap());
    assert_eq!(
        store::get_listed_user(db, &alice.user_id, NOW)
            .await
            .unwrap(),
        Some(alice_rec.clone())
    );
    assert!(store::is_listed(db, &alice.user_id, NOW).await.unwrap());
    assert!(!store::is_listed(db, &bob.user_id, NOW).await.unwrap());
    // once a certificate of the pair has expired, the user is no longer listed (4.6)
    let expired = alice_rec
        .cert_sig
        .not_after()
        .min(alice_rec.cert_enc.not_after());
    assert!(!store::is_listed(db, &alice.user_id, expired).await.unwrap());
    assert_eq!(
        store::get_listed_user(db, &alice.user_id, expired)
            .await
            .unwrap(),
        None
    );
    assert!(store::insert_user(
        db,
        &bob.user_id,
        &bob_rec,
        &bob_serials,
        &bob_rec.cert_enc.ski().unwrap(),
    )
    .await
    .unwrap());

    // nonces: taken once
    store::insert_nonce(db, &[1u8; 32], &alice.user_id, NOW)
        .await
        .unwrap();
    assert_eq!(
        store::take_nonce(db, &[1u8; 32]).await.unwrap(),
        Some((alice.user_id, NOW))
    );
    assert_eq!(store::take_nonce(db, &[1u8; 32]).await.unwrap(), None);

    // messages: the key decides a second insert; the row reports who, what and when
    let m1 = message(1, &alice, &[&bob], 0);
    assert!(store_message(store, &m1).await);
    assert!(!store_message(store, &m1).await);
    assert_eq!(
        store::get_message(db, &m1.id).await.unwrap(),
        Some(MessageRow {
            submitter: alice.user_id,
            body_hash: [1u8; 32],
            submitted_at: NOW,
        })
    );
    assert_eq!(store::get_message(db, &[2u8; 16]).await.unwrap(), None);

    // visibility: hidden while a declared blob is missing, readable by recipients only
    let m4 = message(4, &alice, &[&bob], 2);
    assert!(store_message(store, &m4).await);
    let (items, more) = store::get_mailbox(db, &bob.user_id, 0, 100, NOW)
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].message_id, m1.id);
    assert!(!more);
    assert_eq!(
        store::get_message_body(db, &m4.id, &bob.user_id, NOW)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store::get_blob_for_upload(db, &m4.blob_ids[0], &bob.user_id, NOW)
            .await
            .unwrap(),
        None,
        "only the submitter's blobs"
    );
    assert_eq!(
        store::get_blob_for_upload(db, &[0xEE; 16], &alice.user_id, NOW)
            .await
            .unwrap(),
        None
    );
    upload(store, &m4.blob_ids[0], &alice, &[1, 2, 3]).await;
    assert_eq!(
        store::get_blob_for_upload(db, &m4.blob_ids[0], &alice.user_id, NOW)
            .await
            .unwrap(),
        Some((m4.id, Some(vec![1, 2, 3])))
    );
    assert_eq!(
        store::get_message_body(db, &m4.id, &bob.user_id, NOW)
            .await
            .unwrap(),
        None
    );
    upload(store, &m4.blob_ids[1], &alice, &[4]).await;
    assert_eq!(
        store::get_message_body(db, &m4.id, &bob.user_id, NOW)
            .await
            .unwrap(),
        Some(m4.body.clone())
    );
    assert_eq!(
        store::get_blob(db, &m4.blob_ids[0], &bob.user_id, NOW)
            .await
            .unwrap(),
        Some(vec![1, 2, 3])
    );
    assert_eq!(
        store::get_blob(db, &m4.blob_ids[0], &carol.user_id, NOW)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store::get_message_body(db, &m1.id, &carol.user_id, NOW)
            .await
            .unwrap(),
        None
    );

    // paging in cursor order
    let (items, _) = store::get_mailbox(db, &bob.user_id, 0, 100, NOW)
        .await
        .unwrap();
    assert_eq!(items.len(), 2);
    assert!(items[0].cursor < items[1].cursor);
    let (page, more) = store::get_mailbox(db, &bob.user_id, 0, 1, NOW)
        .await
        .unwrap();
    assert_eq!(page.len(), 1);
    assert!(more);
    let (rest, more) = store::get_mailbox(db, &bob.user_id, page[0].cursor, 1, NOW)
        .await
        .unwrap();
    assert_eq!(rest[0].message_id, m4.id);
    assert!(!more);

    // expiry: unreadable after TTL, the row kept until T_dup, then swept with its children
    let later = NOW + protocol::time::TTL_SECS;
    assert_eq!(
        store::get_message_body(db, &m1.id, &bob.user_id, later)
            .await
            .unwrap(),
        None
    );
    let (items, _) = store::get_mailbox(db, &bob.user_id, 0, 100, later)
        .await
        .unwrap();
    assert!(items.is_empty());
    assert_eq!(
        store::get_blob_for_upload(db, &m4.blob_ids[0], &alice.user_id, later)
            .await
            .unwrap(),
        None
    );
    store::delete_expired(db, later).await.unwrap();
    assert!(store::get_message(db, &m1.id).await.unwrap().is_some());
    store::delete_expired(db, NOW + T_DUP).await.unwrap();
    assert_eq!(store::get_message(db, &m1.id).await.unwrap(), None);
    assert_eq!(
        store::get_blob_for_upload(db, &m4.blob_ids[0], &alice.user_id, NOW)
            .await
            .unwrap(),
        None,
        "cascade removed the declared blobs"
    );
    assert!(store_message(store, &m1).await, "the id is free again");
    store::delete_message(db, &m1.id).await.unwrap();
    assert_eq!(store::get_message(db, &m1.id).await.unwrap(), None);
    assert!(store_message(store, &m1).await);

    // revocation: the number guards the CRL row, users are marked and never deleted, serials kept
    assert!(store::insert_crl(db, 3, NOW).await.unwrap());
    assert!(!store::insert_crl(db, 3, NOW).await.unwrap());
    assert!(!store::insert_crl(db, 2, NOW).await.unwrap());
    assert_eq!(
        store::revoke_users(db, &[bob_serials[0].clone()], 3)
            .await
            .unwrap(),
        vec![bob.user_id]
    );
    assert!(store::revoke_users(db, &[bob_serials[0].clone()], 3)
        .await
        .unwrap()
        .is_empty());
    store::insert_revoked_serials(db, &[bob_serials[0].clone()], 3)
        .await
        .unwrap();
    assert_eq!(
        store::get_listed_user(db, &bob.user_id, NOW).await.unwrap(),
        None
    );
    assert!(
        store::get_user_row(db, &bob.user_id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(!store::insert_user(
        db,
        &bob.user_id,
        &bob_rec,
        &bob_serials,
        &bob_rec.cert_enc.ski().unwrap(),
    )
    .await
    .unwrap());
    assert!(
        store::is_serial_revoked(db, &[alice_serials[0].clone(), bob_serials[0].clone()])
            .await
            .unwrap()
    );
    assert!(!store::is_serial_revoked(db, &alice_serials).await.unwrap());
}

/// Empties every table of the disposable test database.
async fn truncate(store: &Store) {
    sqlx::query(
        "TRUNCATE users, revoked_serials, crls, nonces, messages, message_recipients, \
         message_blobs",
    )
    .execute(store.get_pool())
    .await
    .unwrap();
}

#[tokio::test]
async fn statements_report_what_storage_did() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL not set: store test skipped");
        return;
    };
    let store = Store::connect(&url).await.unwrap();
    truncate(&store).await;
    storage(&store).await;
    truncate(&store).await;
    visibility_order(&store).await;
}

/// A message takes its cursor when it becomes visible: one submitted first but completed last is
/// still listed after a recipient's cursor moved past a later message (server-api Submit message).
async fn visibility_order(store: &Store) {
    let db = store.get_pool();
    let mut ca = ca();
    let (alice, _, _) = user(&mut ca, "Alice");
    let (bob, _, _) = user(&mut ca, "Bob");
    let with_blob = message(6, &alice, &[&bob], 1);
    let plain = message(7, &alice, &[&bob], 0);
    assert!(store_message(store, &with_blob).await);
    assert!(store_message(store, &plain).await);

    let (items, _) = store::get_mailbox(db, &bob.user_id, 0, 100, NOW)
        .await
        .unwrap();
    let ids: Vec<_> = items.iter().map(|i| i.message_id).collect();
    assert_eq!(ids, vec![plain.id]);

    upload(store, &with_blob.blob_ids[0], &alice, &[9]).await;
    let (items, _) = store::get_mailbox(db, &bob.user_id, items[0].cursor, 100, NOW)
        .await
        .unwrap();
    let ids: Vec<_> = items.iter().map(|i| i.message_id).collect();
    assert_eq!(
        ids,
        vec![with_blob.id],
        "listed after the cursor that passed the later message"
    );
}
