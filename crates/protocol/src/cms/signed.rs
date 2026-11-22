//! Building and verifying the `SignedData` of 5.6.3 with one signer.

use crate::keys::backend::KeyBackend;
use der::asn1::{Any, OctetString, SetOfVec};
use der::{Decode, Encode};
use uapkic::dstu4145::Curve257;
use uapkic::hash;
use x509_cert::attr::Attribute;
use x509_cert::time::Time;

use crate::cms::{EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo};
use crate::error::{require, Error, Result};
use crate::keys::{self, UserId};
use crate::message::payload::Payload;
use crate::pki::cert::{Certificate, Kind};
use crate::time::UnixSeconds;
use crate::{pki::algs, pki::sig};

pub const VERSION: u8 = 3;

fn attribute<T: Encode>(attr: der::asn1::ObjectIdentifier, value: &T) -> Result<Attribute> {
    let mut values = SetOfVec::new();
    values.insert(Any::from_der(&value.to_der()?)?)?;
    Ok(Attribute { oid: attr, values })
}

/// The three signed attributes of 5.6.3 for a payload encoding and a signing time.
pub fn signed_attributes(
    payload_der: &[u8],
    signing_time: UnixSeconds,
) -> Result<SetOfVec<Attribute>> {
    let digest = hash::kupyna256(payload_der)?;
    let mut attrs = SetOfVec::new();
    attrs.insert(attribute(algs::ID_CONTENT_TYPE, &algs::ID_DATA)?)?;
    attrs.insert(attribute(
        algs::ID_SIGNING_TIME,
        &crate::time::x509(signing_time)?,
    )?)?;
    attrs.insert(attribute(
        algs::ID_MESSAGE_DIGEST,
        &OctetString::new(digest.as_slice())?,
    )?)?;
    Ok(attrs)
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
    /// `SignedData` over `payload`: the sender's `Cert_sig` in `certificates`, `sid` its SKI, the
    /// signature over `Kupyna-256(DER(signedAttrs as SET OF))` with the key under that SKI.
    pub fn build(
        backend: &mut dyn KeyBackend,
        cert_sig: &Certificate,
        payload: &Payload,
        signing_time: UnixSeconds,
    ) -> Result<SignedData> {
        let ski = cert_sig.ski()?;
        let payload_der = payload.to_der()?;
        let attrs = signed_attributes(&payload_der, signing_time)?;
        let signature = sig::sign(backend, &ski, &attrs.to_der()?)?;
        let mut digest_algorithms = SetOfVec::new();
        digest_algorithms.insert(algs::digest())?;
        let mut certificates = SetOfVec::new();
        certificates.insert(cert_sig.clone())?;
        let mut signer_infos = SetOfVec::new();
        signer_infos.insert(SignerInfo {
            version: VERSION,
            sid: SignerIdentifier::SubjectKeyIdentifier(OctetString::new(ski.as_slice())?),
            digest_algorithm: algs::digest(),
            signed_attrs: Some(attrs),
            signature_algorithm: algs::signature(),
            signature: sig::to_octet_string(&signature)?,
        })?;
        Ok(SignedData {
            version: VERSION,
            digest_algorithms,
            encap_content_info: EncapsulatedContentInfo {
                e_content_type: algs::ID_DATA,
                e_content: Some(OctetString::new(payload_der)?),
            },
            certificates: Some(certificates),
            signer_infos,
        })
    }

    /// Checks 1, 4, 5 and 6 of 5.8.1: the fixed values and algorithms of 5.6.3, exactly one
    /// certificate and one signer whose `sid` is that certificate's SKI, the certificate valid
    /// against `ca` at `now`, the three signed attributes with `messageDigest` equal to
    /// `Kupyna-256(eContent)`, and the signature over the attributes as a `SET OF`.
    pub fn verify(
        &self,
        curve: &mut Curve257,
        ca: &Certificate,
        now: UnixSeconds,
    ) -> Result<Verified> {
        require(self.version == VERSION, "SignedData.version")?;
        require(
            self.digest_algorithms.len() == 1,
            "SignedData.digestAlgorithms",
        )?;
        algs::expect_digest(
            &self.digest_algorithms.as_slice()[0],
            "SignedData.digestAlgorithms",
        )?;
        require(
            self.encap_content_info.e_content_type == algs::ID_DATA,
            "eContentType",
        )?;
        let payload_der = self
            .encap_content_info
            .e_content
            .as_ref()
            .ok_or(Error::Profile("eContent absent"))?
            .as_bytes()
            .to_vec();

        let certs = self
            .certificates
            .as_ref()
            .ok_or(Error::Profile("certificates absent"))?;
        require(certs.len() == 1, "certificates count")?;
        let cert_sig = &certs.as_slice()[0];
        cert_sig.validate_user(curve, Kind::UserSig, ca, now)?;
        let point = cert_sig.point()?;
        let ski = cert_sig.ski()?;

        require(self.signer_infos.len() == 1, "signerInfos count")?;
        let si = &self.signer_infos.as_slice()[0];
        require(si.version == VERSION, "SignerInfo.version")?;
        let SignerIdentifier::SubjectKeyIdentifier(sid) = &si.sid;
        require(sid.as_bytes() == ski, "SignerInfo.sid")?;
        algs::expect_digest(&si.digest_algorithm, "SignerInfo.digestAlgorithm")?;
        algs::expect(
            &si.signature_algorithm,
            &algs::signature(),
            "SignerInfo.signatureAlgorithm",
        )?;
        let attrs = si
            .signed_attrs
            .as_ref()
            .ok_or(Error::Profile("signedAttrs absent"))?;
        let signing_time = check_attributes(attrs, &payload_der)?;

        let signature = sig::from_octet_string(&si.signature)?;
        sig::verify(curve, &point, &attrs.to_der()?, &signature)?;

        let payload = Payload::from_der(&payload_der)?;
        let sender = keys::user_id(&cert_sig.tbs_certificate.subject_public_key_info)?;
        Ok(Verified {
            cert_sig: cert_sig.clone(),
            sender,
            payload,
            payload_der,
            signing_time,
        })
    }
}

/// Exactly `contentType = id-data`, `signingTime`, `messageDigest = Kupyna-256(eContent)`, one
/// value each. Returns the signing time.
fn check_attributes(attrs: &SetOfVec<Attribute>, payload_der: &[u8]) -> Result<UnixSeconds> {
    require(attrs.len() == 3, "signedAttrs count")?;
    let mut signing_time = None;
    let mut seen_type = false;
    let mut seen_digest = false;
    for a in attrs.iter() {
        require(a.values.len() == 1, "attrValues count")?;
        let v = &a.values.as_slice()[0];
        match a.oid {
            algs::ID_CONTENT_TYPE => {
                require(
                    v.decode_as::<der::asn1::ObjectIdentifier>()? == algs::ID_DATA,
                    "contentType attribute",
                )?;
                seen_type = true;
            }
            algs::ID_SIGNING_TIME => {
                signing_time = Some(crate::time::from_x509(&Time::from_der(&v.to_der()?)?));
            }
            algs::ID_MESSAGE_DIGEST => {
                let d = v.decode_as::<OctetString>()?;
                require(
                    d.as_bytes() == hash::kupyna256(payload_der)?,
                    "messageDigest",
                )?;
                seen_digest = true;
            }
            _ => return Err(Error::Profile("signed attribute not allowed")),
        }
    }
    require(seen_type && seen_digest, "signedAttrs")?;
    signing_time.ok_or(Error::Profile("signingTime absent"))
}
