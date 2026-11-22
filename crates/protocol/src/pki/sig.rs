//! DSTU 4145 signatures over DER structures: the digest is Kupyna-256 of the encoding, the
//! signature is the 64-byte `r ‖ s` of 5.12.6. X.509 and CRL carry it as a BIT STRING encapsulating
//! an OCTET STRING; CMS and the authentication response carry the 64 bytes directly.

use crate::keys::backend::KeyBackend;
use crate::keys::point;
use crate::KeyId;
use der::asn1::{BitString, OctetString};
use der::{Decode, Encode};
use uapkic::dstu4145::{CompressedPoint, Curve257, Signature};
use uapkic::hash;

use crate::error::{require, Error, Result};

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

/// `signatureValue` of a certificate or CRL: BIT STRING (0 unused bits) of `DER(OCTET
/// STRING(sig))`.
pub fn to_bit_string(signature: &Signature) -> Result<BitString> {
    let inner = OctetString::new(signature.as_slice())?.to_der()?;
    Ok(BitString::from_bytes(&inner)?)
}

/// Inverse of [`to_bit_string`].
pub fn from_bit_string(value: &BitString) -> Result<Signature> {
    require(value.unused_bits() == 0, "signatureValue unused bits")?;
    let inner = OctetString::from_der(value.raw_bytes())?;
    inner
        .as_bytes()
        .try_into()
        .map_err(|_| Error::Profile("signatureValue length"))
}

/// `SignerInfo.signature` and the authentication response: the 64 bytes as an OCTET STRING.
pub fn to_octet_string(signature: &Signature) -> Result<OctetString> {
    Ok(OctetString::new(signature.as_slice())?)
}

/// Inverse of [`to_octet_string`].
pub fn from_octet_string(value: &OctetString) -> Result<Signature> {
    value
        .as_bytes()
        .try_into()
        .map_err(|_| Error::Profile("signature length"))
}
