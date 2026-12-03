//! The PKCS #10 certificate request of 5.3.4 (`tcr`): `CertificationRequestInfo` with the user's
//! subject, the SPKI of `SK_sig` and an `extensionRequest` with its SKI, signed by `SK_sig` over
//! `H(DER(CertificationRequestInfo))`; the CA verifies it before issuing `Cert_sig`. The profile's
//! own type: version v1 and that one attribute are the only values allowed.

use der::asn1::{BitString, SetOfVec};
use der::Sequence;
use spki::{
    AlgorithmIdentifierOwned as AlgorithmIdentifier,
    SubjectPublicKeyInfoOwned as SubjectPublicKeyInfo,
};
use uapkic::dstu4145::{CompressedPoint, Curve257};
use x509_cert::attr::Attribute;
use x509_cert::ext::Extensions;
use x509_cert::name::Name;

use crate::cms::signed;
use crate::error::{require, Result};
use crate::keys::backend::KeyBackend;
use crate::keys::{self, point};
use crate::pki::cert::{self, UserSubject};
use crate::pki::{algs, sig};
use crate::KeyId;

/// PKCS #10 `version` for `CertificationRequestInfo`: v1 is the integer 0.
pub const VERSION: u8 = 0;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CertificationRequest {
    pub info: CertificationRequestInfo,
    pub signature_algorithm: AlgorithmIdentifier,
    pub signature: BitString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CertificationRequestInfo {
    pub version: u8,
    pub subject: Name,
    pub subject_pk_info: SubjectPublicKeyInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    pub attributes: SetOfVec<Attribute>,
}

impl CertificationRequest {
    /// `CertificationRequestInfo { v1, UID=<UserID of point>, CN=<display name>, SPKI(point),
    /// extensionRequest { subjectKeyIdentifier } }`, signed with the key under `sig_key`, which
    /// must be the private key of `point`. The signature is carried as in X.509: a BIT STRING over
    /// the OCTET STRING of the 64 bytes.
    pub fn build(
        backend: &mut dyn KeyBackend,
        sig_key: &KeyId,
        display_name: &str,
        point: &CompressedPoint,
    ) -> Result<CertificationRequest> {
        let subject_pk_info = keys::spki(point)?;
        let user_id = keys::user_id(&subject_pk_info)?;
        let info = CertificationRequestInfo {
            version: VERSION,
            subject: cert::user_name(&user_id, display_name)?,
            subject_pk_info,
            attributes: ski_request(point)?,
        };
        let signature = sig::sign_bit_string(backend, sig_key, &info)?;
        Ok(CertificationRequest {
            info,
            signature_algorithm: algs::signature(),
            signature,
        })
    }

    /// Version v1, the SPKI of the profile with a valid point (5.11), the subject of 4.2 whose UID
    /// is the UserID of that SPKI (4.4), exactly the `extensionRequest` of its SKI, and the
    /// signature by the enclosed key. A failed signature is [`crate::Error::Signature`].
    pub fn verify(&self, curve: &mut Curve257) -> Result<(UserSubject, CompressedPoint)> {
        let info = &self.info;
        require(info.version == VERSION, "CertificationRequest version")?;
        let point = keys::point_from_spki(&info.subject_pk_info)?;
        require(
            info.attributes == ski_request(&point)?,
            "CertificationRequest attributes",
        )?;
        algs::expect_signature(&self.signature_algorithm, "CertificationRequest algorithm")?;
        point::validate(curve, &point)?;
        let subject = cert::user_subject(&info.subject)?;
        require(
            subject.user_id == keys::user_id(&info.subject_pk_info)?,
            "CertificationRequest subject UID",
        )?;
        sig::verify_bit_string(curve, &point, info, &self.signature)?;
        Ok((subject, point))
    }
}

/// The attribute set of the request: one `extensionRequest` whose one value is `Extensions` with
/// the SKI of `point` (5.3.4).
fn ski_request(point: &CompressedPoint) -> Result<SetOfVec<Attribute>> {
    let extensions: Extensions = vec![cert::ski_extension(point)?];
    let request = signed::attribute(algs::EXTENSION_REQUEST, &extensions)?;
    Ok(SetOfVec::try_from(vec![request])?)
}
