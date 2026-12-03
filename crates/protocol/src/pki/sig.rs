//! DSTU 4145 signatures over DER structures: the digest is Kupyna-256 of the encoding, the
//! signature is the 64-byte `r ‖ s` of 5.12.6. X.509 and CRL carry it as a BIT STRING encapsulating
//! an OCTET STRING; CMS and the authentication response carry the 64 bytes directly.

use der::asn1::{BitString, OctetString};
use der::Encode;
use uapkic::dstu4145::{CompressedPoint, Curve257, Signature};
use uapkic::hash;

use crate::asn1;
use crate::error::{Error, Result};
use crate::keys::backend::KeyBackend;
use crate::keys::point;
use crate::KeyId;

/// Signs `Kupyna-256(data)` with the key under `id`.
pub fn sign(backend: &mut dyn KeyBackend, id: &KeyId, data: &[u8]) -> Result<Signature> {
    let digest = hash::kupyna256(data)?;
    backend.sign(id, &digest)
}

/// Verifies `signature` over `Kupyna-256(data)` with the public point `point`, which is validated
/// first (5.11).
pub fn verify(
    curve: &mut Curve257,
    point: &CompressedPoint,
    data: &[u8],
    signature: &Signature,
) -> Result<()> {
    let q = point::validate(curve, point)?;
    let digest = hash::kupyna256(data)?;
    curve
        .verify(&q, &digest, signature)
        .map_err(|_| Error::Signature)
}

/// Signs the DER of `tbs` with the key under `key` and returns the `signatureValue` of a
/// certificate, CRL or request: BIT STRING (0 unused bits) of `DER(OCTET STRING(sig))`.
pub fn sign_bit_string(
    backend: &mut dyn KeyBackend,
    key: &KeyId,
    tbs: &impl Encode,
) -> Result<BitString> {
    asn1::to_bit_string(&sign(backend, key, &tbs.to_der()?)?)
}

/// Verifies a `signatureValue` made as [`sign_bit_string`] over the DER of `tbs` with `point`.
pub fn verify_bit_string(
    curve: &mut Curve257,
    point: &CompressedPoint,
    tbs: &impl Encode,
    signature: &BitString,
) -> Result<()> {
    let signature = asn1::from_bit_string(signature, "signatureValue")?;
    verify(curve, point, &tbs.to_der()?, &signature)
}

/// `SignerInfo.signature` and the authentication response: the 64 bytes as an OCTET STRING.
pub fn to_octet_string(signature: &Signature) -> Result<OctetString> {
    Ok(OctetString::new(signature.as_slice())?)
}

/// Inverse of [`to_octet_string`].
pub fn from_octet_string(value: &OctetString) -> Result<Signature> {
    asn1::fixed(value, "signature length")
}
