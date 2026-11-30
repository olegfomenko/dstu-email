//! The object identifiers of 5.12.2 and the exact `AlgorithmIdentifier` values of the profile
//! (5.12.4), built and checked by DER equality so that no variant of an encoding passes.

use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Sequence};
use spki::AlgorithmIdentifierOwned as AlgorithmIdentifier;

use crate::error::{require, Result};

// ---- Object identifiers (5.12.2) ----

/// `Dstu4145WithDstu7564(256)pb`: the signature algorithm and the public key algorithm.
pub const DSTU4145_WITH_KUPYNA256_PB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.6.1.1");
/// DSTU 4145 named curve m = 257, polynomial basis: the registered named-curve OID, which the token
/// also takes in `CKA_EC_PARAMS` (5.12.2).
pub const DSTU4145_CURVE_M257_PB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.1.1.2.6");
/// Kupyna-256, `id-Dstu7564-256`.
pub const KUPYNA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.2.2.1");
/// `id-Dstu7624cfb(256)`, Kalyna-256/256-CFB.
pub const KALYNA256_CFB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.1.3.3.2");
/// `id-dhSinglePass-cofactorDH-Dstu7564kdf-scheme`.
pub const COFACTOR_DH_KUPYNA_KDF: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.7");
/// `id-dstu7624-wrap`, `Dstu7624Wrap`.
pub const KALYNA_WRAP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.1.3.11");

/// The CMS content types and signed-attribute identifiers (RFC 5911 module). `id-data` is the
/// `eContentType` of `SignedData` (5.6.3): the signed bytes are `DER(Payload)`, typed by the
/// payload's own `version` and `suiteId`.
pub use const_oid::db::rfc5911::{
    ID_CONTENT_TYPE, ID_DATA, ID_ENVELOPED_DATA, ID_MESSAGE_DIGEST, ID_SIGNED_DATA, ID_SIGNING_TIME,
};

/// `id-at-commonName` (`CN`) and `userId` (`UID`), RFC 4519.
pub use const_oid::db::rfc4519::{CN, UID};

// ---- Algorithm identifiers (5.12.4) ----

/// `DSTU4145Params ::= SEQUENCE { ellipticCurve DSTUEllipticCurve }` with `namedCurve` only, no
/// `dke` (4.2, 5.12.4).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Dstu4145Params {
    pub named_curve: ObjectIdentifier,
}

/// `Dstu7624Parameters ::= SEQUENCE { iv OCTET STRING (SIZE (32)) }`; `q` is not encoded (5.12.4).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Dstu7624Parameters {
    pub iv: OctetString,
}

fn with_null(algorithm: ObjectIdentifier) -> AlgorithmIdentifier {
    AlgorithmIdentifier {
        oid: algorithm,
        parameters: Some(Any::null()),
    }
}

fn without_params(algorithm: ObjectIdentifier) -> AlgorithmIdentifier {
    AlgorithmIdentifier {
        oid: algorithm,
        parameters: None,
    }
}

fn with_params<T: Encode>(algorithm: ObjectIdentifier, params: &T) -> Result<AlgorithmIdentifier> {
    Ok(AlgorithmIdentifier {
        oid: algorithm,
        parameters: Some(Any::from_der(&params.to_der()?)?),
    })
}

/// Signature algorithm of certificates, CRLs and `SignerInfo`: `Dstu4145WithDstu7564(256)pb`,
/// parameters absent (5.12.4).
pub fn signature() -> AlgorithmIdentifier {
    without_params(DSTU4145_WITH_KUPYNA256_PB)
}

/// Public key algorithm of `SubjectPublicKeyInfo` and `OriginatorPublicKey`:
/// `{ Dstu4145WithDstu7564(256)pb, DSTU4145Params { namedCurve m = 257 pb } }` (4.2).
pub fn public_key() -> Result<AlgorithmIdentifier> {
    with_params(
        DSTU4145_WITH_KUPYNA256_PB,
        &Dstu4145Params {
            named_curve: DSTU4145_CURVE_M257_PB,
        },
    )
}

/// Originator key algorithm of `KeyAgreeRecipientInfo`: `{ Dstu4145WithDstu7564(256)pb, NULL }`
/// (5.6.2, OriginatorIdentifierOrKey).
pub fn originator_key() -> AlgorithmIdentifier {
    with_null(DSTU4145_WITH_KUPYNA256_PB)
}

/// Digest algorithm: `Kupyna-256`, parameters absent (5.12.4).
pub fn digest() -> AlgorithmIdentifier {
    without_params(KUPYNA256)
}

/// Key wrap algorithm: `{ id-dstu7624-wrap, NULL }` (5.9 `keyInfo`, 5.6.2 parameters).
pub fn key_wrap() -> AlgorithmIdentifier {
    with_null(KALYNA_WRAP)
}

/// Key encryption algorithm of `KeyAgreeRecipientInfo`:
/// `{ id-dhSinglePass-cofactorDH-Dstu7564kdf-scheme, { id-dstu7624-wrap, NULL } }`.
pub fn key_encryption() -> Result<AlgorithmIdentifier> {
    with_params(COFACTOR_DH_KUPYNA_KDF, &key_wrap())
}

/// Content encryption algorithm: `{ id-Dstu7624cfb(256), Dstu7624Parameters { iv } }`.
pub fn content_encryption(iv: &[u8; 32]) -> Result<AlgorithmIdentifier> {
    with_params(
        KALYNA256_CFB,
        &Dstu7624Parameters {
            iv: OctetString::new(iv.as_slice())?,
        },
    )
}

/// Requires `actual` to be byte for byte the DER of `expected`.
pub fn expect(
    actual: &AlgorithmIdentifier,
    expected: &AlgorithmIdentifier,
    what: &'static str,
) -> Result<()> {
    require(actual.to_der()? == expected.to_der()?, what)
}

/// Requires the digest algorithm of the profile.
pub fn expect_digest(actual: &AlgorithmIdentifier, what: &'static str) -> Result<()> {
    expect(actual, &digest(), what)
}

/// Requires the content encryption algorithm of the profile and returns its IV.
pub fn content_encryption_iv(actual: &AlgorithmIdentifier) -> Result<[u8; 32]> {
    require(actual.oid == KALYNA256_CFB, "contentEncryptionAlgorithm")?;
    let params = actual.parameters.as_ref().ok_or(crate::Error::Profile(
        "contentEncryptionAlgorithm parameters",
    ))?;
    let params = Dstu7624Parameters::from_der(&params.to_der()?)?;
    params
        .iv
        .as_bytes()
        .try_into()
        .map_err(|_| crate::Error::Profile("contentEncryptionAlgorithm iv length"))
}
