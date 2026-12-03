//! Certificates (4) and the CA (4.5, 5.4): what a certificate says, `CA_root` and its key, the
//! CRL, and the bodies of *CA upload certificates* and *CA upload CRL*.

use std::sync::Arc;

use der::{Decode, Encode};
use uapkic::dstu4145::Curve257;
use x509_cert::ext::pkix::CrlReason;

use super::store::{lock, KeyStore};
use super::{array, cert, to_bytes_list, FfiError, Res, Validity};
use crate::api::types::{UploadCertificatesResponse, UploadCrlResponse, UserCertificates};
use crate::asn1;
use crate::keys::backend::KeyUsage;
use crate::keys::{self, random, KeyId, UserId};
use crate::pki::cert::{self, Certificate, Kind, Request, TbsCertificate};
use crate::pki::crl::{self, Revoked};
use crate::time::UnixSeconds;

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
    let c = cert(&der)?;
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
    Ok(cert(&der)?.validate_user(&mut curve, kind, &cert(&ca_der)?, now)?)
}

/// The base32 text of a `UserID` (4.4), as it appears in the certificate's `UID`.
#[uniffi::export]
pub fn user_id_text(user_id: Vec<u8>) -> Res<String> {
    let id: UserId = array(&user_id, "UserID")?;
    Ok(keys::user_id_text(&id))
}

#[uniffi::export]
pub fn user_id_from_text(text: String) -> Res<Vec<u8>> {
    keys::user_id_from_text(&text)
        .map(|id| id.to_vec())
        .ok_or_else(|| FfiError::Argument(format!("bad UserID {text}")))
}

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

/// `CA_root` and the identifier of its key in `store`, which must be the key it certifies.
pub(super) fn ca_and_key(
    store: &KeyStore,
    ca_der: &[u8],
    ca_key: &[u8],
) -> Res<(Certificate, KeyId)> {
    let ca = cert(ca_der)?;
    let key: KeyId = array(ca_key, "CA key id")?;
    ca_key_matches(store, &key, &ca)?;
    Ok((ca, key))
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

/// The CA fingerprint the apps show: the SKI of `CA_root` (4.3) in base32, 52 characters.
#[uniffi::export]
pub fn ca_fingerprint(ca_der: Vec<u8>) -> Res<String> {
    Ok(asn1::base32(&cert(&ca_der)?.ski()?))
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
    let (ca, key) = ca_and_key(&store, &ca_der, &ca_key)?;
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

/// The body of *CA upload certificates*.
#[uniffi::export]
pub fn encode_upload_certificates(cert_sig_der: Vec<u8>, cert_enc_der: Vec<u8>) -> Res<Vec<u8>> {
    Ok(UserCertificates {
        cert_sig: cert(&cert_sig_der)?,
        cert_enc: cert(&cert_enc_der)?,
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
        removed: to_bytes_list(&r.removed),
    })
}
