//! The CRL profile of 5.4: building `TBSCertList`, signing it with the CA key, and checking a
//! received CRL against the pinned CA.

use const_oid::AssociatedOid;
use der::asn1::Uint;
use uapkic::dstu4145::Curve257;
use x509_cert::certificate::Version;
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, CrlNumber, CrlReason};
use x509_cert::ext::Extensions;
use x509_cert::serial_number::SerialNumber;

use crate::error::{require, Error, Result};
use crate::keys::backend::KeyBackend;
use crate::pki::cert::{self, Certificate};
use crate::pki::{algs, ext, sig};
use crate::time::{self, UnixSeconds};
use crate::KeyId;

/// One revoked certificate: serial number, revocation time, reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    pub serial: Vec<u8>,
    pub revoked_at: UnixSeconds,
    pub reason: CrlReason,
}

/// What a CRL that passed [`verify`] says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlInfo {
    pub number: u64,
    pub this_update: UnixSeconds,
    pub revoked: Vec<Revoked>,
}

/// The `TBSCertList` of 5.4: v2, the CA as issuer, `thisUpdate`, the revoked entries each with a
/// `reasonCode`, and the `cRLNumber` and `authorityKeyIdentifier` extensions. The CRL types are
/// x509-cert's, so these are functions rather than methods.
pub fn build(
    ca: &Certificate,
    this_update: UnixSeconds,
    number: u64,
    revoked: &[Revoked],
) -> Result<TbsCertList> {
    let entries = revoked
        .iter()
        .map(|r| {
            Ok(RevokedCert {
                serial_number: SerialNumber::new(&r.serial)?,
                revocation_date: time::x509(r.revoked_at)?,
                crl_entry_extensions: Some(vec![ext::make(false, &r.reason)?]),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(TbsCertList {
        version: Version::V2,
        signature: algs::signature(),
        issuer: ca.tbs_certificate.subject.clone(),
        this_update: time::x509(this_update)?,
        next_update: None,
        revoked_certificates: (!entries.is_empty()).then_some(entries),
        crl_extensions: Some(vec![
            ext::make(false, &CrlNumber(Uint::new(&number.to_be_bytes())?))?,
            cert::aki_extension(&ca.ski()?)?,
        ]),
    })
}

/// Signs a `TBSCertList` with the CA key (5.4, `Sign(H(TBSCertList))`).
pub fn issue(
    backend: &mut dyn KeyBackend,
    ca_key: &KeyId,
    tbs: TbsCertList,
) -> Result<CertificateList> {
    let signature = sig::sign_bit_string(backend, ca_key, &tbs)?;
    Ok(CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algs::signature(),
        signature,
    })
}

/// Checks a CRL against the pinned CA: the CA itself at `now`, then profile of 5.4, issuer, key
/// identifier and signature. Comparing `number` with the last applied one is the server's job
/// (5.4).
pub fn verify(
    curve: &mut Curve257,
    crl: &CertificateList,
    ca: &Certificate,
    now: UnixSeconds,
) -> Result<CrlInfo> {
    ca.validate_ca(curve, now)?;
    let tbs = &crl.tbs_cert_list;
    require(tbs.version == Version::V2, "CRL version")?;
    algs::expect_signature(&tbs.signature, "tbsCertList.signature")?;
    algs::expect_signature(&crl.signature_algorithm, "CRL signatureAlgorithm")?;
    require(tbs.issuer == ca.tbs_certificate.subject, "CRL issuer")?;
    require(tbs.next_update.is_none(), "CRL nextUpdate")?;
    require(
        time::from_x509(&tbs.this_update) <= now.saturating_add(time::SKEW_SECS),
        "CRL thisUpdate in the future",
    )?;

    let exts = tbs
        .crl_extensions
        .as_ref()
        .ok_or(Error::Profile("CRL extensions absent"))?;
    ext::only(exts, &[CrlNumber::OID, AuthorityKeyIdentifier::OID])?;
    ext::criticality(
        exts,
        &[
            (CrlNumber::OID, false),
            (AuthorityKeyIdentifier::OID, false),
        ],
    )?;
    let number = crl_number(exts)?;
    let aki = cert::authority_key_id_value(ext::get(exts)?)?;
    require(aki == ca.ski()?, "CRL authorityKeyIdentifier")?;

    let revoked = tbs
        .revoked_certificates
        .iter()
        .flatten()
        .map(|r| {
            let exts = r
                .crl_entry_extensions
                .as_ref()
                .ok_or(Error::Profile("reasonCode absent"))?;
            ext::only(exts, &[CrlReason::OID])?;
            ext::criticality(exts, &[(CrlReason::OID, false)])?;
            Ok(Revoked {
                serial: r.serial_number.as_bytes().to_vec(),
                revoked_at: time::from_x509(&r.revocation_date),
                reason: ext::get(exts)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    sig::verify_bit_string(curve, &ca.point()?, tbs, &crl.signature)?;
    Ok(CrlInfo {
        number,
        this_update: time::from_x509(&tbs.this_update),
        revoked,
    })
}

/// The `cRLNumber` extension as a `u64`; a larger number is refused.
fn crl_number(exts: &Extensions) -> Result<u64> {
    let number = ext::get::<CrlNumber>(exts)?.0;
    let b = number.as_bytes();
    require(b.len() <= 8, "cRLNumber range")?;
    let mut v = [0u8; 8];
    v[8 - b.len()..].copy_from_slice(b);
    Ok(u64::from_be_bytes(v))
}
