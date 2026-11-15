//! The exact `AlgorithmIdentifier` values of the profile (5.12.2, 5.12.4), built and checked by DER
//! equality so that no variant of an encoding passes.

use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Sequence};
use spki::AlgorithmIdentifierOwned as AlgorithmIdentifier;

use crate::error::{require, Result};
use crate::oid;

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

fn with_params<T: Encode>(algorithm: ObjectIdentifier, params: &T) -> Result<AlgorithmIdentifier> {
    Ok(AlgorithmIdentifier {
        oid: algorithm,
        parameters: Some(Any::from_der(&params.to_der()?)?),
    })
}

/// Signature algorithm of certificates, CRLs and `SignerInfo`: `{ Dstu4145WithDstu7564(256)pb, NULL }`.
pub fn signature() -> AlgorithmIdentifier {
    with_null(oid::DSTU4145_WITH_KUPYNA256_PB)
}

/// Public key algorithm of `SubjectPublicKeyInfo` and `OriginatorPublicKey`:
/// `{ Dstu4145WithDstu7564(256)pb, DSTU4145Params { namedCurve m = 257 pb } }` (4.2).
pub fn public_key() -> Result<AlgorithmIdentifier> {
    with_params(
        oid::DSTU4145_WITH_KUPYNA256_PB,
        &Dstu4145Params {
            named_curve: oid::DSTU4145_CURVE_M257_PB,
        },
    )
}

/// Originator key algorithm of `KeyAgreeRecipientInfo`: `{ Dstu4145WithDstu7564(256)pb, NULL }`
/// (5.6.2, OriginatorIdentifierOrKey).
pub fn originator_key() -> AlgorithmIdentifier {
    with_null(oid::DSTU4145_WITH_KUPYNA256_PB)
}

/// Digest algorithm: `{ Kupyna-256, NULL }`. The specification fixes the OID and leaves the
/// parameters unstated; `NULL` is encoded and either `NULL` or absent parameters are accepted.
pub fn digest() -> AlgorithmIdentifier {
    with_null(oid::KUPYNA256)
}

/// Key wrap algorithm: `{ id-dstu7624-wrap, NULL }` (5.9 `keyInfo`, 5.6.2 parameters).
pub fn key_wrap() -> AlgorithmIdentifier {
    with_null(oid::KALYNA_WRAP)
}

/// Key encryption algorithm of `KeyAgreeRecipientInfo`:
/// `{ id-dhSinglePass-cofactorDH-Dstu7564kdf-scheme, { id-dstu7624-wrap, NULL } }`.
pub fn key_encryption() -> Result<AlgorithmIdentifier> {
    with_params(oid::COFACTOR_DH_KUPYNA_KDF, &key_wrap())
}

/// Content encryption algorithm: `{ id-Dstu7624cfb(256), Dstu7624Parameters { iv } }`.
pub fn content_encryption(iv: &[u8; 32]) -> Result<AlgorithmIdentifier> {
    with_params(
        oid::KALYNA256_CFB,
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

/// Requires the digest algorithm of the profile, with `NULL` or absent parameters.
pub fn expect_digest(actual: &AlgorithmIdentifier, what: &'static str) -> Result<()> {
    require(actual.oid == oid::KUPYNA256, what)?;
    match &actual.parameters {
        None => Ok(()),
        Some(p) if p.is_null() => Ok(()),
        Some(_) => Err(crate::Error::Profile(what)),
    }
}

/// Requires the content encryption algorithm of the profile and returns its IV.
pub fn content_encryption_iv(actual: &AlgorithmIdentifier) -> Result<[u8; 32]> {
    require(
        actual.oid == oid::KALYNA256_CFB,
        "contentEncryptionAlgorithm",
    )?;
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
