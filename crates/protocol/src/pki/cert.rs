//! The certificate profile of 4.2: the profile's own `Certificate` type, inspection of a received
//! certificate against every row of the profile table, signature verification, validity in time,
//! and the builder the CA uses to issue `Cert_sig`, `Cert_enc` and its own `CA_root` (5.3.2).
//! Names, validity, serial numbers and extensions are x509-cert's types. Nothing is cached: every
//! function that needs the CA validates the CA certificate it is given.

use crate::keys::backend::KeyBackend;
use crate::keys::point;
use const_oid::AssociatedOid;
use der::asn1::{Any, BitString, ObjectIdentifier, OctetString};
use der::{Encode, Sequence, ValueOrd};
use spki::{
    AlgorithmIdentifierOwned as AlgorithmIdentifier,
    SubjectPublicKeyInfoOwned as SubjectPublicKeyInfo,
};
use uapkic::dstu4145::{CompressedPoint, Curve257};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::certificate::Version;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
};
use x509_cert::ext::Extensions;
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;

use crate::error::{require, Error, Result};
use crate::keys::{self, KeyId, UserId};
use crate::time::UnixSeconds;
use crate::{pki::algs, pki::ext, pki::sig};

/// `Certificate` of 4.2. The profile's own type: `version` and `extensions` are required, the
/// unique identifier fields of RFC 5280 are not declared and so are refused.
#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct Certificate {
    pub tbs_certificate: TbsCertificate,
    pub signature_algorithm: AlgorithmIdentifier,
    pub signature: BitString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct TbsCertificate {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub version: Version,
    pub serial_number: SerialNumber,
    pub signature: AlgorithmIdentifier,
    pub issuer: Name,
    pub validity: Validity,
    pub subject: Name,
    pub subject_public_key_info: SubjectPublicKeyInfo,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    pub extensions: Extensions,
}

/// The three certificate types of the profile table, told apart by `basicConstraints` and
/// `keyUsage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
pub enum Kind {
    /// `Cert_sig`: `cA = FALSE`, `digitalSignature`.
    UserSig,
    /// `Cert_enc`: `cA = FALSE`, `keyAgreement`.
    UserEnc,
    /// `CA_root`: `cA = TRUE, pathLen = 0`, `keyCertSign, cRLSign`.
    Ca,
}

/// One row of the profile table of 4.2: the `basicConstraints` and `keyUsage` values that identify
/// the kind, and whether `authorityKeyIdentifier` is present.
pub struct Profile {
    pub basic: BasicConstraints,
    pub usage: KeyUsage,
    pub aki: bool,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::UserSig, Kind::UserEnc, Kind::Ca];

    /// The row of the profile table for this kind.
    pub fn profile(self) -> Profile {
        let user = BasicConstraints {
            ca: false,
            path_len_constraint: None,
        };
        match self {
            Kind::UserSig => Profile {
                basic: user,
                usage: KeyUsage(KeyUsages::DigitalSignature.into()),
                aki: true,
            },
            Kind::UserEnc => Profile {
                basic: user,
                usage: KeyUsage(KeyUsages::KeyAgreement.into()),
                aki: true,
            },
            Kind::Ca => Profile {
                basic: BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                },
                usage: KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
                aki: false,
            },
        }
    }

    /// The kind whose row has exactly these `basicConstraints` and `keyUsage`.
    pub fn detect(basic: &BasicConstraints, usage: &KeyUsage) -> Result<Kind> {
        Kind::ALL
            .into_iter()
            .find(|k| {
                let p = k.profile();
                p.basic == *basic && p.usage == *usage
            })
            .ok_or(Error::Profile("basicConstraints or keyUsage"))
    }
}

/// The subject of a user certificate: `UID=<UserID base32>, CN=<display name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSubject {
    pub user_id: UserId,
    pub display_name: String,
}

impl Certificate {
    /// The compressed point of the subject public key, from an SPKI of the profile. Not validated;
    /// [`Certificate::validate_ca`] and [`Certificate::validate_user`] validate it (5.11).
    pub fn point(&self) -> Result<CompressedPoint> {
        keys::point_from_spki(&self.tbs_certificate.subject_public_key_info)
    }

    /// The SKI recomputed from the point (4.3), the key identifier of the certificate's key.
    pub fn ski(&self) -> Result<KeyId> {
        keys::key_id(&self.point()?)
    }

    /// The user identity in the subject (4.2); an error for a CA subject.
    pub fn user_subject(&self) -> Result<UserSubject> {
        user_subject(&self.tbs_certificate.subject)
    }

    pub fn not_before(&self) -> UnixSeconds {
        crate::time::from_x509(&self.tbs_certificate.validity.not_before)
    }

    pub fn not_after(&self) -> UnixSeconds {
        crate::time::from_x509(&self.tbs_certificate.validity.not_after)
    }

    /// `notBefore ≤ now ≤ notAfter` (4.6: an expired certificate is not valid).
    pub fn check_time(&self, now: UnixSeconds) -> Result<()> {
        require(
            self.not_before() <= now && now <= self.not_after(),
            "certificate validity",
        )
    }

    /// Checks every structural rule of the profile table (4.2), validates the point (5.11), and
    /// returns the kind. Signature and time are checked by the `validate_*` functions.
    pub fn inspect(&self, curve: &Curve257) -> Result<Kind> {
        let tbs = &self.tbs_certificate;
        require(tbs.version == Version::V3, "certificate version")?;
        require(
            (1..=17).contains(&tbs.serial_number.as_bytes().len()),
            "serialNumber length",
        )?;
        algs::expect(
            &tbs.signature,
            &algs::signature(),
            "tbsCertificate.signature",
        )?;
        algs::expect(
            &self.signature_algorithm,
            &algs::signature(),
            "signatureAlgorithm",
        )?;

        let point = self.point()?;
        point::validate(curve, &point)?;
        let ski = keys::key_id(&point)?;

        let exts = &tbs.extensions;
        ext::only(
            exts,
            &[
                BasicConstraints::OID,
                KeyUsage::OID,
                SubjectKeyIdentifier::OID,
                AuthorityKeyIdentifier::OID,
            ],
        )?;
        ext::criticality(
            exts,
            &[
                (BasicConstraints::OID, true),
                (KeyUsage::OID, true),
                (SubjectKeyIdentifier::OID, false),
                (AuthorityKeyIdentifier::OID, false),
            ],
        )?;
        let basic: BasicConstraints = ext::get(exts)?;
        let usage: KeyUsage = ext::get(exts)?;
        let subject_key_id: SubjectKeyIdentifier = ext::get(exts)?;
        require(
            subject_key_id.0.as_bytes() == ski,
            "subjectKeyIdentifier value",
        )?;
        let authority_key_id: Option<AuthorityKeyIdentifier> = ext::find(exts)?;

        let kind = Kind::detect(&basic, &usage)?;
        require(
            authority_key_id.is_some() == kind.profile().aki,
            "authorityKeyIdentifier presence",
        )?;
        if let Some(aki) = authority_key_id {
            authority_key_id_value(aki)?;
        }

        match kind {
            Kind::Ca => {
                let cn = only_attribute(&tbs.subject, algs::CN, "CA subject")?;
                require(!cn.is_empty(), "CA commonName empty")?;
            }
            _ => {
                user_subject(&tbs.subject)?;
            }
        }
        Ok(kind)
    }

    /// `authorityKeyIdentifier.keyIdentifier`, if the extension is present.
    pub fn authority_key_id(&self) -> Result<Option<KeyId>> {
        ext::find::<AuthorityKeyIdentifier>(&self.tbs_certificate.extensions)?
            .map(authority_key_id_value)
            .transpose()
    }

    /// Verifies the CA signature over `tbsCertificate` with the issuer's public point.
    pub fn verify_issued_by(
        &self,
        curve: &mut Curve257,
        issuer_point: &CompressedPoint,
    ) -> Result<()> {
        let tbs = self.tbs_certificate.to_der()?;
        let signature = sig::from_bit_string(&self.signature)?;
        sig::verify(curve, issuer_point, &tbs, &signature)
    }

    /// Full validation of `CA_root`: profile, self-signature, time.
    pub fn validate_ca(&self, curve: &mut Curve257, now: UnixSeconds) -> Result<()> {
        require(self.inspect(curve)? == Kind::Ca, "not a CA certificate")?;
        let tbs = &self.tbs_certificate;
        require(tbs.issuer == tbs.subject, "CA issuer")?;
        self.verify_issued_by(curve, &self.point()?)?;
        self.check_time(now)
    }

    /// Full validation of a user certificate against the pinned CA (4.5, 4.6, 5.8.1 check 5): the
    /// CA itself ([`Certificate::validate_ca`]), then profile, expected kind, issuer name and key
    /// identifier of the CA, CA signature, time.
    pub fn validate_user(
        &self,
        curve: &mut Curve257,
        kind: Kind,
        ca: &Certificate,
        now: UnixSeconds,
    ) -> Result<()> {
        ca.validate_ca(curve, now)?;
        self.validate_issued(curve, kind, ca, now)
    }

    /// [`Certificate::validate_user`] without re-verifying `CA_root` itself, for a caller that
    /// validated it once already (the server at start); the CA's validity time is still checked.
    pub fn validate_issued(
        &self,
        curve: &mut Curve257,
        kind: Kind,
        ca: &Certificate,
        now: UnixSeconds,
    ) -> Result<()> {
        ca.check_time(now)?;
        require(self.inspect(curve)? == kind, "certificate kind")?;
        require(
            self.tbs_certificate.issuer == ca.tbs_certificate.subject,
            "issuer",
        )?;
        require(
            self.authority_key_id()? == Some(ca.ski()?),
            "authorityKeyIdentifier",
        )?;
        self.verify_issued_by(curve, &ca.point()?)?;
        self.check_time(now)
    }
}

/// `keyIdentifier` of an `authorityKeyIdentifier` that carries nothing else.
pub(crate) fn authority_key_id_value(aki: AuthorityKeyIdentifier) -> Result<KeyId> {
    require(
        aki.authority_cert_issuer.is_none() && aki.authority_cert_serial_number.is_none(),
        "authorityKeyIdentifier fields",
    )?;
    let id = aki.key_identifier.ok_or(Error::Profile(
        "authorityKeyIdentifier.keyIdentifier absent",
    ))?;
    keys::fixed(&id, "authorityKeyIdentifier length")
}

/// The single UTF8String attribute `attr` of a name that has exactly one attribute.
fn only_attribute(name: &Name, attr: ObjectIdentifier, what: &'static str) -> Result<String> {
    let mut iter = name.iter();
    let a = iter.next().ok_or(Error::Profile(what))?;
    require(iter.next().is_none() && a.oid == attr, what)?;
    Ok(a.value.decode_as::<String>()?)
}

/// `UID=<UserID base32>, CN=<display name>`: exactly those two attributes, any order.
pub(crate) fn user_subject(name: &Name) -> Result<UserSubject> {
    let mut uid: Option<UserId> = None;
    let mut cn: Option<String> = None;
    for a in name.iter() {
        let slot_taken = match a.oid {
            algs::UID => {
                let text = a.value.decode_as::<String>()?;
                let id = keys::user_id_from_text(&text).ok_or(Error::Profile("subject UID"))?;
                uid.replace(id).is_some()
            }
            algs::CN => cn.replace(a.value.decode_as::<String>()?).is_some(),
            _ => return Err(Error::Profile("subject attribute not allowed")),
        };
        require(!slot_taken, "duplicate subject attribute")?;
    }
    Ok(UserSubject {
        user_id: uid.ok_or(Error::Profile("subject UID absent"))?,
        display_name: cn.ok_or(Error::Profile("subject CN absent"))?,
    })
}

// ---- Building (the CA side, 5.3.2) ----

fn utf8_attribute(attr: ObjectIdentifier, value: &str) -> Result<RelativeDistinguishedName> {
    let mut rdn = RelativeDistinguishedName::default();
    rdn.insert(AttributeTypeAndValue {
        oid: attr,
        value: Any::encode_from(&String::from(value))?,
    })?;
    Ok(rdn)
}

/// `UID=<UserID base32>, CN=<display name>`, as two RDNs in that order.
pub fn user_name(user_id: &UserId, display_name: &str) -> Result<Name> {
    let mut seq = RdnSequence::default();
    seq.push(utf8_attribute(algs::UID, &keys::user_id_text(user_id))?);
    seq.push(utf8_attribute(algs::CN, display_name)?);
    Ok(Name::hazmat_from_rdn_sequence(seq))
}

/// `CN=<common name>`, for the CA.
pub fn ca_name(common_name: &str) -> Result<Name> {
    let mut seq = RdnSequence::default();
    seq.push(utf8_attribute(algs::CN, common_name)?);
    Ok(Name::hazmat_from_rdn_sequence(seq))
}

/// What a certificate is issued for.
pub struct Request<'a> {
    pub kind: Kind,
    /// 128-bit random, big-endian (4.2).
    pub serial: &'a [u8; 16],
    pub issuer: &'a Name,
    pub subject: &'a Name,
    pub not_before: UnixSeconds,
    pub not_after: UnixSeconds,
    pub point: &'a CompressedPoint,
    /// SKI of the CA, for `authorityKeyIdentifier`; ignored for `Kind::Ca`.
    pub issuer_ski: &'a KeyId,
}

impl TbsCertificate {
    /// The `tbsCertificate` of the profile table (4.2) for `request`.
    pub fn build(request: &Request<'_>) -> Result<TbsCertificate> {
        let ski = keys::key_id(request.point)?;
        let Profile { basic, usage, aki } = request.kind.profile();
        let mut extensions = vec![
            ext::make(true, &basic)?,
            ext::make(true, &usage)?,
            ext::make(
                false,
                &SubjectKeyIdentifier(OctetString::new(ski.as_slice())?),
            )?,
        ];
        if aki {
            extensions.push(ext::make(
                false,
                &AuthorityKeyIdentifier {
                    key_identifier: Some(OctetString::new(request.issuer_ski.as_slice())?),
                    authority_cert_issuer: None,
                    authority_cert_serial_number: None,
                },
            )?);
        }
        Ok(TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(request.serial)?,
            signature: algs::signature(),
            issuer: request.issuer.clone(),
            validity: Validity::new(
                crate::time::x509(request.not_before)?,
                crate::time::x509(request.not_after)?,
            ),
            subject: request.subject.clone(),
            subject_public_key_info: keys::spki(request.point)?,
            extensions,
        })
    }

    /// Signs this `tbsCertificate` with the CA key under `ca_key` (5.3.2, `Sign(H(TBSCert))`).
    pub fn issue(self, backend: &mut dyn KeyBackend, ca_key: &KeyId) -> Result<Certificate> {
        let signature = sig::sign(backend, ca_key, &self.to_der()?)?;
        Ok(Certificate {
            tbs_certificate: self,
            signature_algorithm: algs::signature(),
            signature: sig::to_bit_string(&signature)?,
        })
    }
}
