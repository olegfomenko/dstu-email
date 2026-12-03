//! Building and verifying the `SignedData` of 5.6.3 with one signer.

use der::asn1::{Any, ObjectIdentifier, OctetString, SetOfVec};
use der::{Decode, Encode, EncodeValue, Tagged};
use uapkic::dstu4145::{CompressedPoint, Curve257};
use uapkic::hash;
use x509_cert::attr::Attribute;
use x509_cert::time::Time;

use crate::asn1;
use crate::cms::{EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo};
use crate::error::{require, Error, Result};
use crate::keys::backend::KeyBackend;
use crate::keys::{self, KeyId, UserId};
use crate::message::payload::Payload;
use crate::pki::cert::{Certificate, Kind};
use crate::pki::{algs, sig};
use crate::time::{self, UnixSeconds};

pub const VERSION: u8 = 3;

/// An `Attribute` with the one value `value`.
pub(crate) fn attribute<T: EncodeValue + Tagged>(
    attr: ObjectIdentifier,
    value: &T,
) -> Result<Attribute> {
    Ok(Attribute {
        oid: attr,
        values: SetOfVec::try_from(vec![Any::encode_from(value)?])?,
    })
}

/// The three signed attributes of 5.6.3: `contentType` (the `eContentType`), `signingTime` and
/// `messageDigest = Kupyna-256(content)`.
fn signed_attributes(
    content_type: ObjectIdentifier,
    content: &[u8],
    signing_time: UnixSeconds,
) -> Result<SetOfVec<Attribute>> {
    let digest = hash::kupyna256(content)?;
    Ok(SetOfVec::try_from(vec![
        attribute(algs::ID_CONTENT_TYPE, &content_type)?,
        attribute(algs::ID_SIGNING_TIME, &time::x509(signing_time)?)?,
        attribute(
            algs::ID_MESSAGE_DIGEST,
            &OctetString::new(digest.as_slice())?,
        )?,
    ])?)
}

/// What a verified `SignedData` carries.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The sender's `Cert_sig` as carried, validated against the CA.
    pub cert_sig: Certificate,
    /// `UserID` of `Cert_sig` (4.4).
    pub sender: UserId,
    pub payload: Payload,
    pub payload_der: Vec<u8>,
    pub signing_time: UnixSeconds,
}

impl SignedData {
    /// `SignedData` of `e_content_type` over `content` with one signer, the key under `key`: `sid`
    /// that SKI, the signature over `Kupyna-256(DER(signedAttrs as SET OF))`, and `certificates`
    /// as given (5.6.3; the enrolment of 5.3.3 uses the same form).
    pub fn sign(
        backend: &mut dyn KeyBackend,
        key: &KeyId,
        e_content_type: ObjectIdentifier,
        content: Vec<u8>,
        signing_time: UnixSeconds,
        certificates: Option<SetOfVec<Certificate>>,
    ) -> Result<SignedData> {
        let attrs = signed_attributes(e_content_type, &content, signing_time)?;
        let signature = sig::sign(backend, key, &attrs.to_der()?)?;
        let signer = SignerInfo {
            version: VERSION,
            sid: SignerIdentifier::SubjectKeyIdentifier(OctetString::new(key.as_slice())?),
            digest_algorithm: algs::digest(),
            signed_attrs: Some(attrs),
            signature_algorithm: algs::signature(),
            signature: sig::to_octet_string(&signature)?,
        };
        Ok(SignedData {
            version: VERSION,
            digest_algorithms: SetOfVec::try_from(vec![algs::digest()])?,
            encap_content_info: EncapsulatedContentInfo {
                e_content_type,
                e_content: Some(OctetString::new(content)?),
            },
            certificates,
            signer_infos: SetOfVec::try_from(vec![signer])?,
        })
    }

    /// `SignedData` over `payload`: the sender's `Cert_sig` in `certificates`, `sid` its SKI, the
    /// signature with the key under that SKI.
    pub fn sign_payload(
        backend: &mut dyn KeyBackend,
        cert_sig: &Certificate,
        payload: &Payload,
        signing_time: UnixSeconds,
    ) -> Result<SignedData> {
        SignedData::sign(
            backend,
            &cert_sig.ski()?,
            algs::ID_DATA,
            payload.to_der()?,
            signing_time,
            Some(SetOfVec::try_from(vec![cert_sig.clone()])?),
        )
    }

    /// Everything of 5.6.3 but `certificates`: the fixed values and algorithms, `eContentType`
    /// `e_content_type`, exactly one signer whose `sid` is the SKI of `point`, the three signed
    /// attributes with `messageDigest` equal to `Kupyna-256(eContent)`, and the signature by
    /// `point` (validated, 5.11) over the attributes as a `SET OF`. Returns `eContent` and the
    /// signing time. A wrong signature is [`Error::Signature`].
    pub fn verify_signer(
        &self,
        curve: &mut Curve257,
        point: &CompressedPoint,
        e_content_type: ObjectIdentifier,
    ) -> Result<(Vec<u8>, UnixSeconds)> {
        require(self.version == VERSION, "SignedData.version")?;
        let digest_algorithm = asn1::single(
            self.digest_algorithms.as_slice(),
            "SignedData.digestAlgorithms",
        )?;
        algs::expect_digest(digest_algorithm, "SignedData.digestAlgorithms")?;

        require(
            self.encap_content_info.e_content_type == e_content_type,
            "eContentType",
        )?;
        let content = self
            .encap_content_info
            .e_content
            .as_ref()
            .ok_or(Error::Profile("eContent absent"))?
            .as_bytes()
            .to_vec();

        let si = asn1::single(self.signer_infos.as_slice(), "signerInfos count")?;
        require(si.version == VERSION, "SignerInfo.version")?;
        let SignerIdentifier::SubjectKeyIdentifier(sid) = &si.sid;
        require(sid.as_bytes() == keys::key_id(point)?, "SignerInfo.sid")?;
        algs::expect_digest(&si.digest_algorithm, "SignerInfo.digestAlgorithm")?;
        algs::expect_signature(&si.signature_algorithm, "SignerInfo.signatureAlgorithm")?;

        let attrs = si
            .signed_attrs
            .as_ref()
            .ok_or(Error::Profile("signedAttrs absent"))?;
        let signing_time = check_attributes(attrs, e_content_type, &content)?;
        let signature = sig::from_octet_string(&si.signature)?;
        sig::verify(curve, point, &attrs.to_der()?, &signature)?;
        Ok((content, signing_time))
    }

    /// Checks 1, 4, 5 and 6 of 5.8.1: exactly one certificate, valid against `ca` at `now`, then
    /// [`SignedData::verify_signer`] for `id-data` with its key.
    pub fn verify_payload(
        &self,
        curve: &mut Curve257,
        ca: &Certificate,
        now: UnixSeconds,
    ) -> Result<Verified> {
        let certs = self
            .certificates
            .as_ref()
            .ok_or(Error::Profile("certificates absent"))?;
        let cert_sig = asn1::single(certs.as_slice(), "certificates count")?;
        cert_sig.validate_user(curve, Kind::UserSig, ca, now)?;
        let (payload_der, signing_time) =
            self.verify_signer(curve, &cert_sig.point()?, algs::ID_DATA)?;
        Ok(Verified {
            cert_sig: cert_sig.clone(),
            sender: cert_sig.user_id()?,
            payload: Payload::from_der(&payload_der)?,
            payload_der,
            signing_time,
        })
    }
}

/// Exactly `contentType = content_type`, `signingTime`, `messageDigest = Kupyna-256(eContent)`,
/// one value each. Returns the signing time.
fn check_attributes(
    attrs: &SetOfVec<Attribute>,
    content_type: ObjectIdentifier,
    content: &[u8],
) -> Result<UnixSeconds> {
    // three attributes and each of the three found: none other, none twice
    require(attrs.len() == 3, "signedAttrs count")?;
    require(
        value(attrs, algs::ID_CONTENT_TYPE)?.decode_as::<ObjectIdentifier>()? == content_type,
        "contentType attribute",
    )?;
    let digest = value(attrs, algs::ID_MESSAGE_DIGEST)?.decode_as::<OctetString>()?;
    require(
        digest.as_bytes() == hash::kupyna256(content)?,
        "messageDigest",
    )?;
    let signing_time = Time::from_der(&value(attrs, algs::ID_SIGNING_TIME)?.to_der()?)?;
    Ok(time::from_x509(&signing_time))
}

/// The one value of the attribute `oid`.
fn value(attrs: &SetOfVec<Attribute>, oid: ObjectIdentifier) -> Result<&Any> {
    let attr = attrs
        .iter()
        .find(|a| a.oid == oid)
        .ok_or(Error::Profile("signedAttrs"))?;
    asn1::single(attr.values.as_slice(), "attrValues count")
}
