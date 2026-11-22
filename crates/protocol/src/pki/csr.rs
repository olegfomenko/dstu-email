//! The PKCS #10 certificate request of 5.3.2 step 1: the CA builds `CertificationRequestInfo` with
//! the user's subject and the SPKI of `SK_sig`, the user's token signs
//! `H(DER(CertificationRequestInfo))`, and the CA verifies the request before issuing `Cert_sig`.
//! The profile's own type: version v1 and an empty attribute set are the only values allowed.

use crate::keys::backend::KeyBackend;
use crate::keys::point;
use crate::KeyId;
use der::asn1::{BitString, SetOfVec};
use der::{Encode, Sequence};
use spki::{
    AlgorithmIdentifierOwned as AlgorithmIdentifier,
    SubjectPublicKeyInfoOwned as SubjectPublicKeyInfo,
};
use uapkic::dstu4145::{CompressedPoint, Curve257};
use x509_cert::attr::Attribute;
use x509_cert::name::Name;

use crate::error::{require, Result};
use crate::pki::cert::{self, UserSubject};
use crate::{keys, pki::algs, pki::sig};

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
    /// `CertificationRequestInfo { v1, UID=<UserID of point>, CN=<display name>, SPKI(point), no
    /// attributes }`, signed with the key under `sig_key`, which must be the private key of
    /// `point`. The signature is carried as in X.509: a BIT STRING over the OCTET STRING of the 64
    /// bytes.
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
            attributes: SetOfVec::new(),
        };
        let signature = sig::sign(backend, sig_key, &info.to_der()?)?;
        Ok(CertificationRequest {
            info,
            signature_algorithm: algs::signature(),
            signature: sig::to_bit_string(&signature)?,
        })
    }

    /// Version v1, the SPKI of the profile with a valid point (5.11), the subject of 4.2 whose UID
    /// is the UserID of that SPKI (4.4), no attributes, and the signature by the enclosed key.
    pub fn verify(&self, curve: &mut Curve257) -> Result<(UserSubject, CompressedPoint)> {
        let info = &self.info;
        require(info.version == VERSION, "CertificationRequest version")?;
        require(
            info.attributes.is_empty(),
            "CertificationRequest attributes",
        )?;
        algs::expect(
            &self.signature_algorithm,
            &algs::signature(),
            "CertificationRequest algorithm",
        )?;
        let point = keys::point_from_spki(&info.subject_pk_info)?;
        point::validate(curve, &point)?;
        let subject = cert::user_subject(&info.subject)?;
        require(
            subject.user_id == keys::user_id(&info.subject_pk_info)?,
            "CertificationRequest subject UID",
        )?;
        let signature = sig::from_bit_string(&self.signature)?;
        sig::verify(curve, &point, &info.to_der()?, &signature)?;
        Ok((subject, point))
    }
}
