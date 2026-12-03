//! CMS structures restricted to the profile of 5.6. Only the fields and CHOICE alternatives the
//! protocol uses are declared, so an `EnvelopedData` with `originatorInfo`, a `RecipientInfo` other
//! than `kari`, a `SignerInfo` with `unsignedAttrs` and the like fail to decode (5.8.1 check 1).
//! The declarations match RFC 5652 tag for tag; `tests/protocol.rs` cross-checks the encodings
//! against RustCrypto's `cms` crate.

pub mod envelope;
pub mod kdf;
pub mod signed;

use der::asn1::{Any, BitString, ObjectIdentifier, OctetString, SetOfVec};
use der::{Choice, Encode, Sequence, ValueOrd};
use spki::AlgorithmIdentifierOwned as AlgorithmIdentifier;
use x509_cert::attr::Attribute;

use crate::asn1::{self, decode_strict};
use crate::cms::kdf::UKM_LEN;
use crate::error::{require, Error, Result};
use crate::pki::algs;
use crate::pki::cert::Certificate;

/// `ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT ANY }`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ContentInfo {
    pub content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub content: Any,
}

impl ContentInfo {
    /// `ContentInfo { id-signedData, signedData }`.
    pub fn signed(signed: &SignedData) -> Result<ContentInfo> {
        Ok(ContentInfo {
            content_type: algs::ID_SIGNED_DATA,
            content: Any::encode_from(signed)?,
        })
    }

    /// The `SignedData` inside, in strict DER; anything but `id-signedData` is refused.
    pub fn signed_data(&self) -> Result<SignedData> {
        require(
            self.content_type == algs::ID_SIGNED_DATA,
            "ContentInfo.contentType",
        )?;
        decode_strict(&self.content.to_der()?)
    }

    /// `ContentInfo { id-envelopedData, envelopedData }`.
    pub fn enveloped(enveloped: &EnvelopedData) -> Result<ContentInfo> {
        Ok(ContentInfo {
            content_type: algs::ID_ENVELOPED_DATA,
            content: Any::encode_from(enveloped)?,
        })
    }

    /// The `EnvelopedData` inside, in strict DER; anything but `id-envelopedData` is refused.
    pub fn enveloped_data(&self) -> Result<EnvelopedData> {
        require(
            self.content_type == algs::ID_ENVELOPED_DATA,
            "ContentInfo.contentType",
        )?;
        decode_strict(&self.content.to_der()?)
    }
}

// ---- EnvelopedData (5.6.2) ----

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EnvelopedData {
    pub version: u8,
    pub recipient_infos: SetOfVec<RecipientInfo>,
    pub encrypted_content_info: EncryptedContentInfo,
}

/// `RecipientInfo ::= CHOICE { kari [1] KeyAgreeRecipientInfo }`, the other alternatives unused.
#[derive(Clone, Debug, Eq, PartialEq, Choice, ValueOrd)]
pub enum RecipientInfo {
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
    Kari(KeyAgreeRecipientInfo),
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct KeyAgreeRecipientInfo {
    pub version: u8,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub originator: OriginatorIdentifierOrKey,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    pub ukm: Option<OctetString>,
    pub key_encryption_algorithm: AlgorithmIdentifier,
    pub recipient_encrypted_keys: Vec<RecipientEncryptedKey>,
}

/// `OriginatorIdentifierOrKey ::= CHOICE { originatorKey [1] OriginatorPublicKey }`.
#[derive(Clone, Debug, Eq, PartialEq, Choice, ValueOrd)]
pub enum OriginatorIdentifierOrKey {
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
    OriginatorKey(OriginatorPublicKey),
}

impl KeyAgreeRecipientInfo {
    /// The only `originator` alternative, `originatorKey`.
    pub fn originator_key(&self) -> &OriginatorPublicKey {
        let OriginatorIdentifierOrKey::OriginatorKey(key) = &self.originator;
        key
    }

    /// `ukm`, which the profile requires, of its fixed length.
    pub fn ukm(&self) -> Result<[u8; UKM_LEN]> {
        let ukm = self.ukm.as_ref().ok_or(Error::Profile("ukm absent"))?;
        asn1::fixed(ukm, "ukm length")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct OriginatorPublicKey {
    pub algorithm: AlgorithmIdentifier,
    pub public_key: BitString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct RecipientEncryptedKey {
    pub rid: KeyAgreeRecipientIdentifier,
    pub encrypted_key: OctetString,
}

impl RecipientEncryptedKey {
    /// The SKI in `rid`, the only alternative.
    pub fn ski(&self) -> &[u8] {
        let KeyAgreeRecipientIdentifier::RKeyId(rid) = &self.rid;
        rid.subject_key_identifier.as_bytes()
    }
}

/// `KeyAgreeRecipientIdentifier ::= CHOICE { rKeyId [0] IMPLICIT RecipientKeyIdentifier }`.
#[derive(Clone, Debug, Eq, PartialEq, Choice, ValueOrd)]
pub enum KeyAgreeRecipientIdentifier {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", constructed = "true")]
    RKeyId(RecipientKeyIdentifier),
}

/// `RecipientKeyIdentifier` with `subjectKeyIdentifier` only; `date` and `other` unused.
#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct RecipientKeyIdentifier {
    pub subject_key_identifier: OctetString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct EncryptedContentInfo {
    pub content_type: ObjectIdentifier,
    pub content_encryption_algorithm: AlgorithmIdentifier,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub encrypted_content: Option<OctetString>,
}

impl EncryptedContentInfo {
    /// `encryptedContent`, which the profile requires.
    pub fn ciphertext(&self) -> Result<&OctetString> {
        self.encrypted_content
            .as_ref()
            .ok_or(Error::Profile("encryptedContent absent"))
    }
}

// ---- SignedData (5.6.3) ----

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SignedData {
    pub version: u8,
    pub digest_algorithms: SetOfVec<AlgorithmIdentifier>,
    pub encap_content_info: EncapsulatedContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub certificates: Option<SetOfVec<Certificate>>,
    pub signer_infos: SetOfVec<SignerInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct EncapsulatedContentInfo {
    pub e_content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub e_content: Option<OctetString>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct SignerInfo {
    pub version: u8,
    pub sid: SignerIdentifier,
    pub digest_algorithm: AlgorithmIdentifier,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub signed_attrs: Option<SetOfVec<Attribute>>,
    pub signature_algorithm: AlgorithmIdentifier,
    pub signature: OctetString,
}

/// `SignerIdentifier ::= CHOICE { subjectKeyIdentifier [0] SubjectKeyIdentifier }`.
#[derive(Clone, Debug, Eq, PartialEq, Choice, ValueOrd)]
pub enum SignerIdentifier {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    SubjectKeyIdentifier(OctetString),
}
