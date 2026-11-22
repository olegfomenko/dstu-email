//! The building blocks of the protocol for the Kotlin apps, through UniFFI (feature `ffi`): the
//! software key store as an object, and the operations of 4, 5.3, 5.4 and the `MailApi` encodings
//! as functions over bytes, text and Unix seconds. The apps put these in order; nothing here
//! decides a flow. Certificates, requests and CMS values cross as DER, identifiers and points as
//! bytes, and small records carry the few facts an app shows or stores.

use std::path::Path;
use std::sync::{Arc, Mutex};

use der::asn1::OctetString;
use der::{Decode, Encode};
use uapkic::dstu4145::Curve257;
use uapkic::hash;
use x509_cert::ext::pkix::CrlReason;

use crate::api::types::{UploadCertificatesResponse, UploadCrlResponse, UserCertificates};
use crate::api::ApiError;
use crate::auth::EncKeyBinding;
use crate::keys::backend::{KeyBackend, KeyUsage};
use crate::keys::soft::{FileStore, SoftBackend};
use crate::keys::{self, UserId};
use crate::pki::cert::{self, Certificate, Kind, Request, TbsCertificate};
use crate::pki::crl::{self, Revoked};
use crate::pki::csr::CertificationRequest;
use crate::pki::registration::{Applicant, Pop, UserKeys};
use crate::time::{self, UnixSeconds};
use crate::{keys::random, KeyId};

/// What a call can fail with; the text is the protocol error's message.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    #[error("{0}")]
    Protocol(String),
    /// A value of the wrong length or form from the caller.
    #[error("{0}")]
    Argument(String),
}

impl From<crate::Error> for FfiError {
    fn from(e: crate::Error) -> FfiError {
        FfiError::Protocol(e.to_string())
    }
}

impl From<der::Error> for FfiError {
    fn from(e: der::Error) -> FfiError {
        FfiError::Protocol(crate::Error::from(e).to_string())
    }
}

impl From<uapkic::Error> for FfiError {
    fn from(e: uapkic::Error) -> FfiError {
        FfiError::Protocol(crate::Error::from(e).to_string())
    }
}

type Res<T> = Result<T, FfiError>;

fn fixed<const N: usize>(bytes: &[u8], what: &str) -> Res<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| FfiError::Argument(format!("{what} must be {N} bytes")))
}

fn lock(store: &KeyStore) -> Res<std::sync::MutexGuard<'_, SoftBackend>> {
    store
        .backend
        .lock()
        .map_err(|_| FfiError::Argument("key store poisoned by an earlier panic".into()))
}

/// A certificate's validity window in Unix seconds.
#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct Validity {
    pub not_before: UnixSeconds,
    pub not_after: UnixSeconds,
}

/// A validity window from an hour ago (clock skew) lasting `days`.
#[uniffi::export]
pub fn validity_for_days(days: u32) -> Validity {
    let now = time::now();
    Validity {
        not_before: now.saturating_sub(3600),
        not_after: now + UnixSeconds::from(days) * 24 * 3600,
    }
}

/// 32 random bytes from the host generator, for the wrapping key of a new key store.
#[uniffi::export]
pub fn random_wrapping_key() -> Res<Vec<u8>> {
    let key: [u8; 32] = uapkic::drbg::random_array()?;
    Ok(key.to_vec())
}

/// Unix seconds now, the clock every time value here is compared with.
#[uniffi::export]
pub fn now_seconds() -> UnixSeconds {
    time::now()
}

/// The software key store of local mode: one encrypted file under a 32-byte wrapping key.
#[derive(uniffi::Object)]
pub struct KeyStore {
    backend: Mutex<SoftBackend>,
}

/// A key the store generated: its identifier (the SKI of 4.3) and its compressed public point.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GeneratedKey {
    pub id: Vec<u8>,
    pub point: Vec<u8>,
}

#[uniffi::export]
impl KeyStore {
    /// Opens `path` under `wrapping_key`, creating the file and its directory when absent.
    #[uniffi::constructor]
    pub fn open(path: String, wrapping_key: Vec<u8>) -> Res<Arc<KeyStore>> {
        let path = Path::new(&path);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| FfiError::Protocol(format!("key store directory: {e}")))?;
        }
        let key: [u8; 32] = fixed(&wrapping_key, "wrapping key")?;
        let backend = SoftBackend::new(Box::new(FileStore::open(path, &key)?))?;
        Ok(Arc::new(KeyStore {
            backend: Mutex::new(backend),
        }))
    }

    /// `GenerateKeyPair` (5.2.3).
    pub fn generate(&self, usage: KeyUsage) -> Res<GeneratedKey> {
        let (id, point) = lock(self)?.generate(usage)?;
        Ok(GeneratedKey {
            id: id.to_vec(),
            point: point.to_vec(),
        })
    }

    /// The compressed point of the key under `id`, if the store has it.
    pub fn public_point(&self, id: Vec<u8>) -> Res<Option<Vec<u8>>> {
        let id: KeyId = fixed(&id, "key id")?;
        Ok(lock(self)?.public_point(&id)?.map(|p| p.to_vec()))
    }

    /// Removes the key under `id`; an absent key is not an error.
    pub fn delete(&self, id: Vec<u8>) -> Res<()> {
        let id: KeyId = fixed(&id, "key id")?;
        Ok(lock(self)?.delete(&id)?)
    }

    /// `n` bytes of the randomness combiner of 5.7.
    pub fn random(&self, n: u32) -> Res<Vec<u8>> {
        Ok(random::combined(&mut *lock(self)?, n as usize)?)
    }
}

// ---- Certificates (4) ----

/// What a certificate says, for display and for the register; `user_id` and `display_name` only
/// for a user certificate.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CertInfo {
    pub subject: String,
    pub serial: Vec<u8>,
    pub not_before: UnixSeconds,
    pub not_after: UnixSeconds,
    pub ski: Vec<u8>,
    pub user_id: Option<Vec<u8>>,
    pub display_name: Option<String>,
}

#[uniffi::export]
pub fn certificate_info(der: Vec<u8>) -> Res<CertInfo> {
    let c = Certificate::from_der(&der)?;
    let subject = c.user_subject().ok();
    Ok(CertInfo {
        subject: c.tbs_certificate.subject.to_string(),
        serial: c.tbs_certificate.serial_number.as_bytes().to_vec(),
        not_before: c.not_before(),
        not_after: c.not_after(),
        ski: c.ski()?.to_vec(),
        user_id: subject.as_ref().map(|s| s.user_id.to_vec()),
        display_name: subject.map(|s| s.display_name),
    })
}

/// A user certificate of `kind` against the pinned CA at `now` (4.2, 5.11).
#[uniffi::export]
pub fn validate_user_certificate(
    der: Vec<u8>,
    kind: Kind,
    ca_der: Vec<u8>,
    now: UnixSeconds,
) -> Res<()> {
    let mut curve = Curve257::new()?;
    let ca = Certificate::from_der(&ca_der)?;
    Ok(Certificate::from_der(&der)?.validate_user(&mut curve, kind, &ca, now)?)
}

/// The base32 text of a `UserID` (4.4), as it appears in the certificate's `UID`.
#[uniffi::export]
pub fn user_id_text(user_id: Vec<u8>) -> Res<String> {
    let id: UserId = fixed(&user_id, "UserID")?;
    Ok(keys::user_id_text(&id))
}

#[uniffi::export]
pub fn user_id_from_text(text: String) -> Res<Vec<u8>> {
    keys::user_id_from_text(&text)
        .map(|id| id.to_vec())
        .ok_or_else(|| FfiError::Argument(format!("bad UserID {text}")))
}

// ---- The CA (4.5, 5.3.2, 5.4) ----

/// `CA_root` and the identifier of its key in the store.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CaRoot {
    pub der: Vec<u8>,
    pub key_id: Vec<u8>,
}

/// A new signing key in `store` and the self-signed `CA_root` (4.5) named `name`.
#[uniffi::export]
pub fn create_ca_root(store: Arc<KeyStore>, name: String, validity: Validity) -> Res<CaRoot> {
    let mut backend = lock(&store)?;
    let (key, point) = backend.generate(KeyUsage::Sign)?;
    let subject = cert::ca_name(&name)?;
    let serial: [u8; 16] = random::combined_array(&mut *backend)?;
    let root = TbsCertificate::build(&Request {
        kind: Kind::Ca,
        serial: &serial,
        issuer: &subject,
        subject: &subject,
        not_before: validity.not_before,
        not_after: validity.not_after,
        point: &point,
        issuer_ski: &key,
    })?
    .issue(&mut *backend, &key)?;
    Ok(CaRoot {
        der: root.to_der()?,
        key_id: key.to_vec(),
    })
}

/// The user's two key pairs (5.3.2) and the `UserID` they define (4.4).
#[derive(Debug, Clone, uniffi::Record)]
pub struct UserKeysInfo {
    pub user_id: Vec<u8>,
    pub sig_key: Vec<u8>,
    pub sig_point: Vec<u8>,
    pub enc_key: Vec<u8>,
    pub enc_point: Vec<u8>,
}

impl UserKeysInfo {
    fn keys(&self) -> Res<UserKeys> {
        Ok(UserKeys {
            user_id: fixed(&self.user_id, "UserID")?,
            sig_key: fixed(&self.sig_key, "sig key id")?,
            sig_point: fixed(&self.sig_point, "sig point")?,
            enc_key: fixed(&self.enc_key, "enc key id")?,
            enc_point: fixed(&self.enc_point, "enc point")?,
        })
    }
}

/// `GenerateKeyPair(sig)`, `GenerateKeyPair(enc)` in `store`.
#[uniffi::export]
pub fn generate_user_keys(store: Arc<KeyStore>) -> Res<UserKeysInfo> {
    let k = UserKeys::generate(&mut *lock(&store)?)?;
    Ok(UserKeysInfo {
        user_id: k.user_id.to_vec(),
        sig_key: k.sig_key.to_vec(),
        sig_point: k.sig_point.to_vec(),
        enc_key: k.enc_key.to_vec(),
        enc_point: k.enc_point.to_vec(),
    })
}

/// Step 1 of 5.3.2: the certificate request for `SK_sig`, signed by it, as DER.
#[uniffi::export]
pub fn certificate_request(
    store: Arc<KeyStore>,
    keys: UserKeysInfo,
    display_name: String,
) -> Res<Vec<u8>> {
    Ok(keys
        .keys()?
        .request(&mut *lock(&store)?, &display_name)?
        .to_der()?)
}

/// `EncKeyBinding` as DER and its signature by `SK_sig`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Binding {
    pub der: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Step 2 of 5.3.2: the binding of `SK_enc` to `SK_sig`, dated `now`.
#[uniffi::export]
pub fn enc_key_binding(store: Arc<KeyStore>, keys: UserKeysInfo, now: UnixSeconds) -> Res<Binding> {
    let (binding, signature) = keys
        .keys()?
        .bind_enc_key(&mut *lock(&store)?, time::generalized(now)?)?;
    Ok(Binding {
        der: binding.to_der()?,
        signature: signature.to_vec(),
    })
}

/// `Cert_sig` and `Cert_enc` as DER.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CertPair {
    pub cert_sig: Vec<u8>,
    pub cert_enc: Vec<u8>,
}

/// Steps 1 to 3 of 5.3.2 on the CA side: the request, the binding and both signatures are
/// verified, then the pair (4.2) is issued with the CA key in `store`. Verification and issuance
/// are one call, so nothing is issued for points or a `UserID` that were not verified.
#[uniffi::export]
pub fn issue_pair(
    store: Arc<KeyStore>,
    ca_der: Vec<u8>,
    ca_key: Vec<u8>,
    csr_der: Vec<u8>,
    binding: Binding,
    validity: Validity,
) -> Res<CertPair> {
    let mut curve = Curve257::new()?;
    let request = CertificationRequest::from_der(&csr_der)?;
    let enc_binding = EncKeyBinding::from_der(&binding.der)?;
    let signature = fixed(&binding.signature, "binding signature")?;
    let applicant = Applicant::verify(&mut curve, &request, &enc_binding, &signature)?;
    let ca = Certificate::from_der(&ca_der)?;
    let key: KeyId = fixed(&ca_key, "CA key id")?;
    let (sig, enc) = applicant.issue(
        &mut *lock(&store)?,
        &ca,
        &key,
        validity.not_before,
        validity.not_after,
    )?;
    Ok(CertPair {
        cert_sig: sig.to_der()?,
        cert_enc: enc.to_der()?,
    })
}

/// Step 1 of the proof of possession (5.3.1): the challenge the CA keeps and the envelope it hands
/// the user.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PopStart {
    pub challenge: Vec<u8>,
    pub envelope: Vec<u8>,
}

#[uniffi::export]
pub fn pop_start(store: Arc<KeyStore>, cert_enc_der: Vec<u8>) -> Res<PopStart> {
    let cert_enc = Certificate::from_der(&cert_enc_der)?;
    let (pop, envelope) = Pop::start(&mut *lock(&store)?, &cert_enc)?;
    Ok(PopStart {
        challenge: pop.challenge().to_vec(),
        envelope: envelope.to_der()?,
    })
}

/// Step 2 of 5.3.1: the user decrypts the envelope with `SK_enc`.
#[uniffi::export]
pub fn pop_answer(store: Arc<KeyStore>, keys: UserKeysInfo, envelope: Vec<u8>) -> Res<Vec<u8>> {
    let curve = Curve257::new()?;
    let envelope = crate::cms::EnvelopedData::from_der(&envelope)?;
    Ok(keys
        .keys()?
        .answer_pop(&mut *lock(&store)?, &curve, &envelope)?
        .to_vec())
}

/// Step 3 of 5.3.1: `v = challenge`, compared in constant time.
#[uniffi::export]
pub fn pop_check(challenge: Vec<u8>, answer: Vec<u8>) -> bool {
    match (fixed::<32>(&challenge, ""), fixed::<32>(&answer, "")) {
        (Ok(c), Ok(a)) => hash::tags_equal(&c, &a),
        _ => false,
    }
}

/// The `reasonCode` of a revocation (5.4).
#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum RevocationReason {
    Unspecified,
    KeyCompromise,
    AffiliationChanged,
    Superseded,
    CessationOfOperation,
}

impl From<RevocationReason> for CrlReason {
    fn from(r: RevocationReason) -> CrlReason {
        match r {
            RevocationReason::Unspecified => CrlReason::Unspecified,
            RevocationReason::KeyCompromise => CrlReason::KeyCompromise,
            RevocationReason::AffiliationChanged => CrlReason::AffiliationChanged,
            RevocationReason::Superseded => CrlReason::Superseded,
            RevocationReason::CessationOfOperation => CrlReason::CessationOfOperation,
        }
    }
}

/// One entry of a CRL.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RevokedEntry {
    pub serial: Vec<u8>,
    pub revoked_at: UnixSeconds,
    pub reason: RevocationReason,
}

/// 5.4: the CRL numbered `number` at `this_update` with every revocation so far, signed by the CA
/// key in `store`; as DER.
#[uniffi::export]
pub fn issue_crl(
    store: Arc<KeyStore>,
    ca_der: Vec<u8>,
    ca_key: Vec<u8>,
    number: u64,
    this_update: UnixSeconds,
    revoked: Vec<RevokedEntry>,
) -> Res<Vec<u8>> {
    let ca = Certificate::from_der(&ca_der)?;
    let key: KeyId = fixed(&ca_key, "CA key id")?;
    let entries: Vec<Revoked> = revoked
        .into_iter()
        .map(|r| Revoked {
            serial: r.serial,
            revoked_at: r.revoked_at,
            reason: r.reason.into(),
        })
        .collect();
    let tbs = crl::build(&ca, this_update, number, &entries)?;
    Ok(crl::issue(&mut *lock(&store)?, &key, tbs)?.to_der()?)
}

// ---- MailApi bodies (docs/server-api.md): DER in and out ----

/// The body of *CA upload certificates*.
#[uniffi::export]
pub fn encode_upload_certificates(cert_sig_der: Vec<u8>, cert_enc_der: Vec<u8>) -> Res<Vec<u8>> {
    Ok(UserCertificates {
        cert_sig: Certificate::from_der(&cert_sig_der)?,
        cert_enc: Certificate::from_der(&cert_enc_der)?,
    }
    .to_der()?)
}

/// The `UserID` the server listed.
#[uniffi::export]
pub fn decode_upload_certificates_response(body: Vec<u8>) -> Res<Vec<u8>> {
    Ok(UploadCertificatesResponse::from_der(&body)?
        .user_id
        .as_bytes()
        .to_vec())
}

/// The answer to *CA upload CRL*: the number applied and the users removed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct UploadCrlResult {
    pub crl_number: u64,
    pub removed: Vec<Vec<u8>>,
}

#[uniffi::export]
pub fn decode_upload_crl_response(body: Vec<u8>) -> Res<UploadCrlResult> {
    let r = UploadCrlResponse::from_der(&body)?;
    Ok(UploadCrlResult {
        crl_number: r.crl_number,
        removed: r
            .removed
            .iter()
            .map(|u: &OctetString| u.as_bytes().to_vec())
            .collect(),
    })
}

/// The body of every non-200 answer (transport rule 7).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ApiErrorInfo {
    pub status: u16,
    pub reason: String,
    pub user_ids: Vec<Vec<u8>>,
}

#[uniffi::export]
pub fn decode_api_error(body: Vec<u8>) -> Res<ApiErrorInfo> {
    let e = ApiError::from_der(&body)?;
    Ok(ApiErrorInfo {
        status: e.status(),
        reason: format!("{:?}", e.reason),
        user_ids: e.user_ids.iter().map(|u| u.as_bytes().to_vec()).collect(),
    })
}
