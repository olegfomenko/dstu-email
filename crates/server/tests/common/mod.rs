//! What the API and store tests share: the clock reading, a CA, enrolled users and an emptied
//! database. Each test crate uses part of it.
#![allow(dead_code)]

use protocol::keys::backend::{KeyBackend, KeyUsage};
use protocol::keys::soft::{MemoryStore as KeyStore, SoftBackend};
use protocol::pki::cert::{self, Certificate, Kind, Request, TbsCertificate, UserSubject};
use protocol::pki::enrolment::ca::Applicant;
use protocol::pki::enrolment::user::UserKeys;
use protocol::KeyId;
use server::Store;

pub const NOW: u64 = 1_800_000_000;
pub const TWO_YEARS: u64 = 2 * 365 * 24 * 3600;

pub struct Ca {
    pub backend: SoftBackend,
    pub key: KeyId,
    pub cert: Certificate,
}

pub fn new_ca(name: &str) -> Ca {
    let mut backend = SoftBackend::new(Box::new(KeyStore::new())).unwrap();
    let (key, point) = backend.generate(KeyUsage::Sign).unwrap();
    let subject = cert::ca_name(name).unwrap();
    let serial: [u8; 16] = uapkic::drbg::random_array().unwrap();
    let cert = TbsCertificate::build(&Request {
        kind: Kind::Ca,
        serial: &serial,
        issuer: &subject,
        subject: &subject,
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

pub struct User {
    pub backend: SoftBackend,
    pub keys: UserKeys,
    pub cert_sig: Certificate,
    pub cert_enc: Certificate,
}

/// A user with fresh keys and a pair issued by `ca`, valid from a minute ago for two years.
pub fn enroll(ca: &mut Ca, name: &str) -> User {
    let mut backend = SoftBackend::new(Box::new(KeyStore::new())).unwrap();
    let keys = UserKeys::generate(&mut backend).unwrap();
    let applicant = Applicant {
        subject: UserSubject {
            user_id: keys.user_id,
            display_name: name.to_owned(),
        },
        pk_sig: keys.sig_point,
        pk_enc: keys.enc_point,
    };
    let (cert_sig, cert_enc) = applicant
        .issue(
            &mut ca.backend,
            &ca.cert,
            &ca.key,
            NOW - 60,
            NOW + TWO_YEARS,
        )
        .unwrap();
    User {
        backend,
        keys,
        cert_sig,
        cert_enc,
    }
}

/// Empties every table of the disposable test database.
pub async fn truncate(store: &Store) {
    sqlx::query(
        "TRUNCATE users, revoked_serials, crls, nonces, sessions, messages, \
         message_recipients, message_blobs, enrolments",
    )
    .execute(store.pool())
    .await
    .unwrap();
}
