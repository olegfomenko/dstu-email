//! The building blocks of the protocol for the Kotlin apps, through UniFFI (feature `ffi`): the
//! key store (an encrypted file or a token) as an object, and the operations of 4, 5.3 to 5.8 and the `MailApi` encodings
//! as functions over bytes, text and Unix seconds. The apps put these in order; nothing here
//! decides a flow. Certificates, requests and CMS values cross as DER, identifiers and points as
//! bytes, and small records carry the few facts an app shows or stores.

use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::{Arc, Mutex};

use der::asn1::OctetString;
use der::{Decode, Encode};
use uapkic::dstu4145::Curve257;
use uapkic::hash;
use x509_cert::ext::pkix::CrlReason;

use crate::api::types::{
    AuthenticateRequest, AuthenticateResponse, FetchBlobRequest, FetchMessageRequest,
    GetChallengeRequest, GetChallengeResponse, ListMessagesRequest, ListMessagesResponse,
    LookupCertificatesRequest, LookupCertificatesResponse, UploadCertificatesResponse,
    UploadCrlResponse, UserCertificates,
};
use crate::api::{header_value, ApiError};
use crate::auth::EncKeyBinding;
use crate::keys::backend::{KeyBackend, KeyUsage};
use crate::keys::soft::{FileStore, SoftBackend};
use crate::keys::token::backend::TokenBackend;
use crate::keys::{self, BlobId, MessageId, UserId};
use crate::message::payload::AttachmentRef;
use crate::message::receive::{self, Failure, Receiver};
use crate::message::send::{self, Draft, Lookup, Sender};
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

impl From<crate::api::Error> for FfiError {
    fn from(e: crate::api::Error) -> FfiError {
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

fn lock(store: &KeyStore) -> Res<std::sync::MutexGuard<'_, Backend>> {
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

/// 32 random bytes from the host generator, for the salt of a new key store's `kdf.json`.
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

/// The key holder of an identity or a CA: one encrypted file under a 32-byte wrapping key (local
/// mode), or a DIAMOND 2000 token. Every operation but the token's certificates works on both.
#[derive(uniffi::Object)]
pub struct KeyStore {
    backend: Mutex<Backend>,
}

/// What a [`KeyStore`] holds; it derefs to the [`KeyBackend`] both implement.
enum Backend {
    Soft(SoftBackend),
    Token(TokenBackend),
}

impl Deref for Backend {
    type Target = dyn KeyBackend;
    fn deref(&self) -> &Self::Target {
        match self {
            Backend::Soft(b) => b,
            Backend::Token(b) => b,
        }
    }
}

impl DerefMut for Backend {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Backend::Soft(b) => b,
            Backend::Token(b) => b,
        }
    }
}

impl Backend {
    fn token(&self) -> Res<&TokenBackend> {
        match self {
            Backend::Token(t) => Ok(t),
            Backend::Soft(_) => Err(FfiError::Argument("the key store is not a token".into())),
        }
    }
}

/// A user certificate stored on a token: its `CKA_ID` (the key's SKI) and DER.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TokenCertificate {
    pub id: Vec<u8>,
    pub der: Vec<u8>,
}

/// A token plugged in, as its own `CK_TOKEN_INFO` names it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TokenInfo {
    pub model: String,
    pub serial: String,
    pub label: String,
    /// The user PIN was mistyped, and few attempts are left before the token locks.
    pub pin_count_low: bool,
    /// The next wrong user PIN locks the token.
    pub pin_final_try: bool,
    /// The user PIN is locked; only the CA can reset the token.
    pub pin_locked: bool,
}

/// Every token the sisp11 library at `lib_path` sees; it fails while a token [`KeyStore`] is open.
#[uniffi::export]
pub fn tokens(lib_path: String) -> Res<Vec<TokenInfo>> {
    Ok(TokenBackend::tokens(lib_path)?
        .into_iter()
        .map(|i| TokenInfo {
            model: i.model().trim().to_string(),
            serial: i.serial_number().trim().to_string(),
            label: i.label().trim().to_string(),
            pin_count_low: i.user_pin_count_low(),
            pin_final_try: i.user_pin_final_try(),
            pin_locked: i.user_pin_locked(),
        })
        .collect())
}

/// Prepares the token at `lib_path` (the sisp11 library) for enrolment (5.2.2): the SO PIN goes
/// from `so_old_pin` to `so_new_pin` and the user PIN is set, which wipes the token.
#[uniffi::export]
pub fn token_init(
    lib_path: String,
    so_old_pin: String,
    so_new_pin: String,
    user_pin: String,
) -> Res<()> {
    Ok(TokenBackend::token_init(
        lib_path, so_old_pin, so_new_pin, user_pin,
    )?)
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
            backend: Mutex::new(Backend::Soft(backend)),
        }))
    }

    /// The token in the only occupied slot, through the sisp11 library at `lib_path`, logged in
    /// with the user's `pin`.
    #[uniffi::constructor]
    pub fn token(lib_path: String, pin: String) -> Res<Arc<KeyStore>> {
        Ok(Arc::new(KeyStore {
            backend: Mutex::new(Backend::Token(TokenBackend::new(lib_path, pin)?)),
        }))
    }

    /// Stores a user certificate issued for the token's keys on the token (5.2.14).
    pub fn store_certificate(&self, der: Vec<u8>) -> Res<()> {
        Ok(lock(self)?.token()?.store_certificate(&der)?)
    }

    /// Whether the token is still plugged in; an open token identity closes once it is not.
    pub fn token_present(&self) -> Res<bool> {
        Ok(lock(self)?.token()?.present()?)
    }

    /// The token's signing or encryption certificate (5.2.15).
    pub fn certificate(&self, usage: KeyUsage) -> Res<TokenCertificate> {
        let (id, der) = lock(self)?.token()?.certificate(usage == KeyUsage::Sign)?;
        Ok(TokenCertificate {
            id: id.to_vec(),
            der,
        })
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

    /// `n` bytes of the randomness combiner of 5.7, at most 1 MiB.
    pub fn random(&self, n: u32) -> Res<Vec<u8>> {
        if n > 1 << 20 {
            return Err(FfiError::Argument(
                "at most 1 MiB of randomness per call".into(),
            ));
        }
        Ok(random::combined(&mut **lock(self)?, n as usize)?.to_vec())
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
    let serial: [u8; 16] = random::combined_array(&mut **backend)?;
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
    .issue(&mut **backend, &key)?;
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
    let k = UserKeys::generate(&mut **lock(&store)?)?;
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
        .request(&mut **lock(&store)?, &display_name)?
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
        .bind_enc_key(&mut **lock(&store)?, time::generalized(now)?)?;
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
    ca_key_matches(&store, &key, &ca)?;
    let (sig, enc) = applicant.issue(
        &mut **lock(&store)?,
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
    let (pop, envelope) = Pop::start(&mut **lock(&store)?, &cert_enc)?;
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
        .answer_pop(&mut **lock(&store)?, &curve, &envelope)?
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
    ca_key_matches(&store, &key, &ca)?;
    let entries: Vec<Revoked> = revoked
        .into_iter()
        .map(|r| Revoked {
            serial: r.serial,
            revoked_at: r.revoked_at,
            reason: r.reason.into(),
        })
        .collect();
    let tbs = crl::build(&ca, this_update, number, &entries)?;
    Ok(crl::issue(&mut **lock(&store)?, &key, tbs)?.to_der()?)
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

/// The key under `key` in `store` is the one `CA_root` certifies, so nothing is signed in the
/// CA's name with another key.
fn ca_key_matches(store: &KeyStore, key: &KeyId, ca: &Certificate) -> Res<()> {
    if lock(store)?.public_point(key)? != Some(ca.point()?) {
        return Err(FfiError::Argument(
            "the CA key is not the key of CA_root".into(),
        ));
    }
    Ok(())
}

// ---- The user (5.5 to 5.8) ----

/// A certificate from outside, in strict DER: the decoder accepts an encoded DEFAULT value, the
/// re-encoding drops it.
fn cert(der: &[u8]) -> Res<Certificate> {
    let c = Certificate::from_der(der)?;
    if c.to_der()? != der {
        return Err(FfiError::Protocol("certificate is not DER".into()));
    }
    Ok(c)
}

fn owner(cert_sig: &Certificate) -> Res<UserId> {
    Ok(keys::user_id(
        &cert_sig.tbs_certificate.subject_public_key_info,
    )?)
}

fn ids<const N: usize>(list: &[Vec<u8>], what: &str) -> Res<Vec<[u8; N]>> {
    list.iter().map(|b| fixed(b, what)).collect()
}

/// The body of *Get challenge* for the owner of `Cert_sig`.
#[uniffi::export]
pub fn encode_get_challenge(cert_sig_der: Vec<u8>) -> Res<Vec<u8>> {
    let user = owner(&cert(&cert_sig_der)?)?;
    Ok(GetChallengeRequest::new(&user)?.to_der()?)
}

/// The body of *Submit auth response* (5.5): the challenge in `challenge_body` signed with the key
/// of `Cert_sig`, bound to `channel_binding`, the TLS exporter value of the connection it came on.
/// The challenge must name `server_id`, the verifier the client means to reach.
#[uniffi::export]
pub fn encode_auth_response(
    store: Arc<KeyStore>,
    cert_sig_der: Vec<u8>,
    server_id: String,
    challenge_body: Vec<u8>,
    channel_binding: Vec<u8>,
) -> Res<Vec<u8>> {
    let cert_sig = cert(&cert_sig_der)?;
    let challenge = GetChallengeResponse::from_der(&challenge_body)?.challenge()?;
    if challenge.server_id != server_id {
        return Err(FfiError::Protocol(
            "the challenge names another serverId".into(),
        ));
    }
    let cb: [u8; 32] = fixed(&channel_binding, "channel binding")?;
    let signature = challenge.respond(
        &mut **lock(&store)?,
        &cert_sig.ski()?,
        &owner(&cert_sig)?,
        &cb,
    )?;
    Ok(AuthenticateRequest::new(&challenge.nonce, &signature)?.to_der()?)
}

/// The session from *Submit auth response*: the `Authorization` header value and the server's
/// clock.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Session {
    pub authorization: String,
    pub server_time: UnixSeconds,
}

#[uniffi::export]
pub fn decode_auth_response(body: Vec<u8>) -> Res<Session> {
    let r = AuthenticateResponse::from_der(&body)?;
    Ok(Session {
        authorization: header_value(&r.session_token)?,
        server_time: time::from_generalized(&r.server_time),
    })
}

/// A user whose pair passed `Validate certificates` (5.7).
#[derive(Debug, Clone, uniffi::Record)]
pub struct Contact {
    pub user_id: Vec<u8>,
    pub display_name: String,
    pub cert_sig: Vec<u8>,
    pub cert_enc: Vec<u8>,
}

/// The body of *Lookup certificates*.
#[uniffi::export]
pub fn encode_lookup(user_ids: Vec<Vec<u8>>) -> Res<Vec<u8>> {
    let ids: Vec<UserId> = ids(&user_ids, "UserID")?;
    Ok(LookupCertificatesRequest::new(&ids)?.to_der()?)
}

/// The pairs the directory returned for `user_ids` that pass `Validate certificates` against
/// `CA_root` at `now` (5.7). A user without a valid pair is left out, as if not listed: nothing is
/// sent to them, and a message whose sender is left out fails check 11.
#[uniffi::export]
pub fn decode_lookup(
    body: Vec<u8>,
    user_ids: Vec<Vec<u8>>,
    ca_der: Vec<u8>,
    now: UnixSeconds,
) -> Res<Vec<Contact>> {
    let asked: Vec<UserId> = ids(&user_ids, "UserID")?;
    let ca = cert(&ca_der)?;
    let mut curve = Curve257::new()?;
    let mut valid = |pair: &UserCertificates| -> Res<Contact> {
        let user_id = owner(&pair.cert_sig)?;
        if !asked.contains(&user_id) {
            return Err(FfiError::Protocol("not asked for".into()));
        }
        let lookup = Lookup {
            user_id,
            cert_sig: &pair.cert_sig,
            cert_enc: &pair.cert_enc,
        };
        send::validate_lookup(&mut curve, &ca, now, &lookup)?;
        Ok(Contact {
            user_id: user_id.to_vec(),
            display_name: pair.cert_sig.user_subject()?.display_name,
            cert_sig: pair.cert_sig.to_der()?,
            cert_enc: pair.cert_enc.to_der()?,
        })
    };
    Ok(LookupCertificatesResponse::from_der(&body)?
        .found
        .iter()
        .filter_map(|pair| valid(pair).ok())
        .collect())
}

/// A file to attach, in the clear.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FileData {
    pub name: String,
    pub media_type: String,
    pub data: Vec<u8>,
}

/// One encrypted attachment to upload with *Upload blob*.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Blob {
    pub blob_id: Vec<u8>,
    pub data: Vec<u8>,
}

/// What *Submit message* sends, and the blobs to upload once it is accepted.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Outgoing {
    pub envelope: Vec<u8>,
    pub blobs: Vec<Blob>,
}

/// 5.7: the message from the owner of `cert_sig`/`cert_enc` to the `to` contacts, signed and
/// encrypted with the keys in `store`; the sender is a recipient too.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn compose_message(
    store: Arc<KeyStore>,
    cert_sig_der: Vec<u8>,
    cert_enc_der: Vec<u8>,
    ca_der: Vec<u8>,
    now: UnixSeconds,
    to: Vec<Contact>,
    subject: String,
    body: String,
    attachments: Vec<FileData>,
) -> Res<Outgoing> {
    let (cert_sig, cert_enc, ca) = (cert(&cert_sig_der)?, cert(&cert_enc_der)?, cert(&ca_der)?);
    let pairs = to
        .iter()
        .map(|c| {
            Ok((
                fixed(&c.user_id, "UserID")?,
                cert(&c.cert_sig)?,
                cert(&c.cert_enc)?,
            ))
        })
        .collect::<Res<Vec<(UserId, Certificate, Certificate)>>>()?;
    let lookups: Vec<Lookup<'_>> = pairs
        .iter()
        .map(|(user_id, cert_sig, cert_enc)| Lookup {
            user_id: *user_id,
            cert_sig,
            cert_enc,
        })
        .collect();
    let files: Vec<send::Attachment<'_>> = attachments
        .iter()
        .map(|a| send::Attachment {
            name: &a.name,
            media_type: &a.media_type,
            data: &a.data,
        })
        .collect();
    let sender = Sender {
        user_id: owner(&cert_sig)?,
        cert_sig: &cert_sig,
        cert_enc: &cert_enc,
    };
    let draft = Draft {
        subject: &subject,
        body: &body,
        attachments: &files,
    };
    let mut curve = Curve257::new()?;
    let out = send::compose(
        &mut **lock(&store)?,
        &mut curve,
        &ca,
        now,
        &sender,
        &lookups,
        &draft,
    )?;
    Ok(Outgoing {
        envelope: out.envelope.to_der()?,
        blobs: out
            .blobs
            .into_iter()
            .map(|(id, data)| Blob {
                blob_id: id.to_vec(),
                data,
            })
            .collect(),
    })
}

/// A mailbox entry of *List new messages*.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MailboxEntry {
    pub message_id: Vec<u8>,
    pub submitted_at: UnixSeconds,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MailboxPage {
    pub entries: Vec<MailboxEntry>,
    pub cursor: u64,
    pub more: bool,
}

#[uniffi::export]
pub fn encode_list_messages(cursor: u64) -> Res<Vec<u8>> {
    Ok(ListMessagesRequest { cursor }.to_der()?)
}

#[uniffi::export]
pub fn decode_list_messages(body: Vec<u8>) -> Res<MailboxPage> {
    let r = ListMessagesResponse::from_der(&body)?;
    r.check()?;
    Ok(MailboxPage {
        entries: r
            .messages
            .iter()
            .map(|e| {
                let id: MessageId = keys::fixed(&e.message_id, "messageId length")?;
                Ok(MailboxEntry {
                    message_id: id.to_vec(),
                    submitted_at: time::from_generalized(&e.submitted_at),
                })
            })
            .collect::<Res<_>>()?,
        cursor: r.cursor,
        more: r.more,
    })
}

#[uniffi::export]
pub fn encode_fetch_message(message_id: Vec<u8>) -> Res<Vec<u8>> {
    let id: MessageId = fixed(&message_id, "messageId")?;
    Ok(FetchMessageRequest::new(&id)?.to_der()?)
}

#[uniffi::export]
pub fn encode_fetch_blob(blob_id: Vec<u8>) -> Res<Vec<u8>> {
    let id: BlobId = fixed(&blob_id, "blobId")?;
    Ok(FetchBlobRequest::new(&id)?.to_der()?)
}

/// The path of *Upload blob* for `blob_id`.
#[uniffi::export]
pub fn upload_blob_path(blob_id: Vec<u8>) -> Res<String> {
    let id: BlobId = fixed(&blob_id, "blobId")?;
    Ok(crate::api::Endpoint::upload_blob_path(&id))
}

/// An attachment as the payload declares it, with what decrypts its blob.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AttachmentInfo {
    pub index: u32,
    pub blob_id: Vec<u8>,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub blob_hash: Vec<u8>,
}

/// A message that passed checks 1 to 10 of 5.8.1.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ReceivedMessage {
    pub message_id: Vec<u8>,
    pub sender: Vec<u8>,
    pub sender_name: String,
    /// The sender's `Cert_sig` as carried; check 11 compares it with the directory's.
    pub sender_cert_sig: Vec<u8>,
    pub to: Vec<Vec<u8>>,
    pub date: UnixSeconds,
    pub subject: String,
    pub body: String,
    pub attachments: Vec<AttachmentInfo>,
}

/// Checks 1 to 10 of 5.8.1 on a fetched `OuterEnvelope` for the owner of `cert_enc`, with its key
/// in `store`. Checks 11 (the sender's `Cert_sig` is the directory's) and 12 (not seen before) are
/// the app's.
#[uniffi::export]
pub fn open_message(
    store: Arc<KeyStore>,
    cert_enc_der: Vec<u8>,
    ca_der: Vec<u8>,
    now: UnixSeconds,
    envelope: Vec<u8>,
) -> Res<ReceivedMessage> {
    let cert_enc = cert(&cert_enc_der)?;
    let ca = cert(&ca_der)?;
    let me = Receiver {
        user_id: cert_enc.user_subject()?.user_id,
        enc_key: cert_enc.ski()?,
        ca: &ca,
    };
    let mut curve = Curve257::new()?;
    let m =
        receive::verify(&mut **lock(&store)?, &mut curve, now, &me, &envelope).map_err(|f| {
            FfiError::Protocol(match f {
                Failure::Rejected(e) => format!("rejected: {e}"),
                Failure::Invalid(e) => format!("invalid: {e}"),
                other => format!("{other:?}"),
            })
        })?;
    let p = &m.payload;
    Ok(ReceivedMessage {
        message_id: p.message_id.as_bytes().to_vec(),
        sender: m.sender.to_vec(),
        sender_name: m.sender_name.clone(),
        sender_cert_sig: m.cert_sig.to_der()?,
        to: p.to.iter().map(|u| u.as_bytes().to_vec()).collect(),
        date: time::from_generalized(&p.date),
        subject: p.subject.clone(),
        body: String::from_utf8(p.body.content.as_bytes().to_vec())
            .map_err(|_| FfiError::Protocol("body is not UTF-8".into()))?,
        attachments: p
            .attachments
            .iter()
            .map(|a| AttachmentInfo {
                index: a.index,
                blob_id: a.blob_id.as_bytes().to_vec(),
                name: a.name.clone(),
                media_type: a.media_type.clone(),
                size: a.size,
                key: a.key.as_bytes().to_vec(),
                iv: a.iv.as_bytes().to_vec(),
                blob_hash: a.blob_hash.as_bytes().to_vec(),
            })
            .collect(),
    })
}

/// The file of an attachment: `blobHash` checked, then decrypted (5.8.1).
#[uniffi::export]
pub fn open_attachment(attachment: AttachmentInfo, blob: Vec<u8>) -> Res<Vec<u8>> {
    let a = AttachmentRef {
        index: attachment.index,
        blob_id: OctetString::new(attachment.blob_id)?,
        name: attachment.name,
        media_type: attachment.media_type,
        size: attachment.size,
        key: OctetString::new(attachment.key)?,
        iv: OctetString::new(attachment.iv)?,
        blob_hash: OctetString::new(attachment.blob_hash)?,
    };
    Ok(receive::open_attachment(&a, &blob)?)
}

// ---- Identity files (local mode, docs/implementation-notes.md) ----

const PROFILE_TAG_LABEL: &[u8] = b"MAIL-PROFILE-v1";

/// `Kalyna-CMAC(Kupyna-256(wrapping_key ‖ "MAIL-PROFILE-v1"), profile)`: the tag that binds an
/// identity file's profile (its `CA_root`, server and pin) to the wrapping key of its key store.
#[uniffi::export]
pub fn profile_tag(wrapping_key: Vec<u8>, profile: Vec<u8>) -> Res<Vec<u8>> {
    let key: [u8; 32] = fixed(&wrapping_key, "wrapping key")?;
    let mut input = zeroize::Zeroizing::new(Vec::with_capacity(32 + PROFILE_TAG_LABEL.len()));
    input.extend_from_slice(&key);
    input.extend_from_slice(PROFILE_TAG_LABEL);
    let mac_key = zeroize::Zeroizing::new(hash::kupyna256(&input)?);
    Ok(uapkic::kalyna::cmac(&mac_key, &profile)?.to_vec())
}

/// Whether `tag` is the profile's tag under `wrapping_key`, compared in constant time.
#[uniffi::export]
pub fn profile_tag_matches(wrapping_key: Vec<u8>, profile: Vec<u8>, tag: Vec<u8>) -> Res<bool> {
    let expected: [u8; 32] = fixed(&profile_tag(wrapping_key, profile)?, "tag")?;
    Ok(fixed::<32>(&tag, "")
        .map(|t| hash::tags_equal(&expected, &t))
        .unwrap_or(false))
}

/// PBKDF2 iterations and salt [`derive_wrapping_key`] accepts: a changed identity file can make
/// its key neither cheap to guess nor take minutes to derive.
const MIN_ITERATIONS: u32 = 100_000;
const MAX_ITERATIONS: u32 = 10_000_000;
const MIN_SALT: usize = 16;

/// The 32-byte wrapping key of a key store from its passphrase: PBKDF2-HMAC-Kupyna-256 over
/// `salt` with `iterations` (docs/implementation-notes.md).
#[uniffi::export]
pub fn derive_wrapping_key(passphrase: String, salt: Vec<u8>, iterations: u32) -> Res<Vec<u8>> {
    if salt.len() < MIN_SALT || !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(FfiError::Argument("weak key derivation parameters".into()));
    }
    Ok(uapkic::pbkdf::pbkdf2_kupyna256(&passphrase, &salt, iterations)?.to_vec())
}
