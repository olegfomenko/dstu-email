//! The store's statements against Postgres, when `DATABASE_URL` points at a disposable database:
//! what each one reports, and the behaviour only storage can show (uniqueness through the keys,
//! visibility through blobs, paging, expiry and cascade). The decisions built on them are covered
//! by the API tests.

mod common;

use common::{enroll, truncate, Ca, NOW};
use protocol::pki::enrolment::user::UserKeys;
use server::store::{self, serial, MessageRow, NewMessage, Store, UserRecord, T_DUP};

fn user(ca: &mut Ca, name: &str) -> (UserKeys, UserRecord, [Vec<u8>; 2]) {
    let u = enroll(ca, name);
    let serials = [serial(&u.cert_sig), serial(&u.cert_enc)];
    let record = UserRecord {
        cert_sig: u.cert_sig,
        cert_enc: u.cert_enc,
        display_name: name.to_owned(),
    };
    (u.keys, record, serials)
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
    let db = store.pool();
    let mut ca = common::new_ca("CA");
    let (alice, alice_rec, alice_serials) = user(&mut ca, "Alice");
    let (bob, bob_rec, bob_serials) = user(&mut ca, "Bob");
    let (carol, _, _) = user(&mut ca, "Carol");

    // directory: the key decides a second insert; a row reads back listed
    assert_eq!(store::get_user_row(db, &alice.user_id).await.unwrap(), None);
    assert!(store::insert_user(db, &alice.user_id, &alice_rec, NOW)
        .await
        .unwrap());
    assert!(!store::insert_user(db, &alice.user_id, &bob_rec, NOW)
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
    // nor once the user has not authenticated within T_inactive; a success moves that on
    let quiet = NOW + protocol::auth::T_INACTIVE_SECS;
    assert!(quiet < expired);
    assert!(store::is_listed(db, &alice.user_id, quiet - 1)
        .await
        .unwrap());
    assert!(!store::is_listed(db, &alice.user_id, quiet).await.unwrap());
    store::record_success(db, &alice.user_id, quiet - 1)
        .await
        .unwrap();
    assert!(store::is_listed(db, &alice.user_id, quiet).await.unwrap());
    assert!(store::insert_user(db, &bob.user_id, &bob_rec, NOW)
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
    assert!(!store::insert_user(db, &bob.user_id, &bob_rec, NOW)
        .await
        .unwrap());
    assert!(
        store::is_serial_revoked(db, &[alice_serials[0].clone(), bob_serials[0].clone()])
            .await
            .unwrap()
    );
    assert!(!store::is_serial_revoked(db, &alice_serials).await.unwrap());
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
    truncate(&store).await;
    enrolment_turns(&store).await;
    truncate(&store).await;
    sessions_and_cooldowns(&store).await;
}

/// Sessions end by Logout or a CRL and are swept at expiry; failures start a cooldown when
/// `N_fail` come each within `T_fail` of the one before, count again after it, and count each other
/// when concurrent.
async fn sessions_and_cooldowns(store: &Store) {
    use protocol::auth::{N_FAIL, T_COOLDOWN_SECS, T_FAIL_SECS};
    let db = store.pool();
    let (alice, bob) = ([1u8; 32], [2u8; 32]);

    store::insert_session(db, &[1], &alice, NOW, NOW + 100)
        .await
        .unwrap();
    store::insert_session(db, &[2], &alice, NOW, NOW + 100)
        .await
        .unwrap();
    store::insert_session(db, &[3], &bob, NOW, NOW + 100)
        .await
        .unwrap();
    assert!(store::check_session(db, &[1], &alice, NOW).await.unwrap().1);
    assert!(
        !store::check_session(db, &[1], &bob, NOW).await.unwrap().1,
        "another user's"
    );
    store::end_session(db, &[1], NOW).await.unwrap();
    assert!(!store::check_session(db, &[1], &alice, NOW).await.unwrap().1);
    store::end_sessions_of(db, &[bob], NOW).await.unwrap();
    assert!(!store::check_session(db, &[3], &bob, NOW).await.unwrap().1);
    assert!(store::check_session(db, &[2], &alice, NOW).await.unwrap().1);
    assert!(
        !store::check_session(db, &[2], &alice, NOW + 100)
            .await
            .unwrap()
            .1,
        "expired"
    );
    store::delete_expired(db, NOW + 99).await.unwrap();
    let count = |t: &'static str| async move {
        sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {t}"))
            .fetch_one(db)
            .await
            .unwrap()
    };
    assert_eq!(
        count("sessions").await,
        3,
        "kept until expiry, ended or not"
    );
    store::delete_expired(db, NOW + 100).await.unwrap();
    assert_eq!(count("sessions").await, 0);

    // failures are kept on the user's row
    let carol = [3u8; 32];
    for id in [alice, carol] {
        sqlx::query(
            "INSERT INTO users (user_id, cert_sig, cert_enc, display_name, serial_sig, serial_enc, \
             ski_enc, not_after, last_auth_at) \
             VALUES ($1, '', '', '', '', '', '', 9223372036854775807, $2)",
        )
        .bind(id.as_slice())
        .bind(NOW as i64)
        .execute(db)
        .await
        .unwrap();
    }
    assert_eq!(
        store::check_session(db, &[9], &alice, NOW).await.unwrap(),
        (true, false),
        "listed, with no such session"
    );

    // N_fail - 1 failures, each T_fail - 1 after the one before; one a full T_fail later starts
    // the count again
    let gap = T_FAIL_SECS - 1;
    let mut t = NOW;
    for _ in 1..N_FAIL {
        t += gap;
        store::record_failure(db, &alice, t).await.unwrap();
    }
    t += T_FAIL_SECS;
    store::record_failure(db, &alice, t).await.unwrap();
    assert!(!store::in_cooldown(db, &alice, t).await.unwrap());
    // N_fail - 1 more in a row make N_fail: in cooldown for T_cooldown
    for _ in 1..N_FAIL {
        t += gap;
        store::record_failure(db, &alice, t).await.unwrap();
    }
    assert!(store::in_cooldown(db, &alice, t).await.unwrap());
    assert!(!store::in_cooldown(db, &alice, t + T_COOLDOWN_SECS)
        .await
        .unwrap());
    // after the cooldown the count starts again, and a success resets it
    let after = t + T_COOLDOWN_SECS;
    for _ in 1..N_FAIL {
        store::record_failure(db, &alice, after).await.unwrap();
    }
    assert!(!store::in_cooldown(db, &alice, after).await.unwrap());
    store::record_success(db, &alice, after).await.unwrap();
    store::record_failure(db, &alice, after).await.unwrap();
    assert!(!store::in_cooldown(db, &alice, after).await.unwrap());

    // concurrent failures of one user count each other
    let failures: Vec<_> = (0..N_FAIL)
        .map(|_| {
            let db = db.clone();
            tokio::spawn(async move { store::record_failure(&db, &carol, NOW).await })
        })
        .collect();
    for f in failures {
        f.await.unwrap().unwrap();
    }
    assert!(store::in_cooldown(db, &carol, NOW).await.unwrap());
}

/// The enrolment messages go in column order, once each, before `expires_at`; two concurrent
/// writers of one step store exactly one message; a `UserID` is requested under one invitation.
async fn enrolment_turns(store: &Store) {
    use store::{set_message, NewInvite, Requested, SetOutcome, Step};
    let db = store.pool();
    let (a, b) = ([1u8; 16], [2u8; 16]);
    for (id, fresh) in [(&a, true), (&a, false), (&b, true)] {
        let new = NewInvite {
            id,
            invite: b"invite",
            expires_at: NOW + 10,
            display_name: "Alice",
            validity_days: 1,
            registered_at: NOW,
        };
        assert_eq!(store::insert_invite(db, &new).await.unwrap(), fresh);
    }
    let requested = Requested {
        user_id: [3; 32],
        ski_sig: [4; 32],
        ski_enc: [5; 32],
    };
    let r = Some(&requested);

    // out of turn
    let out = set_message(db, &a, Step::Challenge, b"c", None, NOW).await;
    assert_eq!(out.unwrap(), SetOutcome::NotStored);
    // two writers of one step: one stores
    let (one, two) = tokio::join!(
        set_message(db, &a, Step::CertificationRequest, b"r1", r, NOW),
        set_message(db, &a, Step::CertificationRequest, b"r2", r, NOW),
    );
    let stored = [one.unwrap(), two.unwrap()]
        .iter()
        .filter(|o| **o == SetOutcome::Stored)
        .count();
    assert_eq!(stored, 1);
    // the same key pair under the other invitation
    let other = set_message(db, &b, Step::CertificationRequest, b"r3", r, NOW).await;
    assert_eq!(other.unwrap(), SetOutcome::UserIdTaken);
    // expired
    let late = set_message(db, &a, Step::Challenge, b"c", None, NOW + 10).await;
    assert_eq!(late.unwrap(), SetOutcome::NotStored);
    for step in [
        Step::Challenge,
        Step::DecryptedChallenge,
        Step::Certificates,
    ] {
        let done = set_message(db, &a, step, b"m", None, NOW).await;
        assert_eq!(done.unwrap(), SetOutcome::Stored);
    }
    let row = store::get_enrolment(db, &a).await.unwrap().unwrap();
    assert_eq!(row.messages().count(), 4);
    assert_eq!(row.message(Step::Certificates), Some(&b"m"[..]));
    let rows = store::get_enrolments(db, &[a, b, [9; 16]]).await.unwrap();
    assert_eq!(rows.len(), 2);
}

/// A message takes its cursor when it becomes visible: one submitted first but completed last is
/// still listed after a recipient's cursor moved past a later message (server-api Submit message).
async fn visibility_order(store: &Store) {
    let db = store.pool();
    let mut ca = common::new_ca("CA");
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
