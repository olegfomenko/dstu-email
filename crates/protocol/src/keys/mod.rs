//! Public keys on the wire: `SubjectPublicKeyInfo` with the compressed point (4.2, 5.12.6), the
//! SKI (4.3), the UserID (4.4) and the fixed-size identifiers of 5.6.

pub mod backend;
pub mod point;
pub mod random;
pub mod soft;
pub mod token;

use der::asn1::{BitString, OctetString};
use der::{Decode, Encode};
use spki::SubjectPublicKeyInfoOwned as SubjectPublicKeyInfo;
use uapkic::dstu4145::{CompressedPoint, FIELD_LEN};
use uapkic::hash;

use crate::error::{require, Error, Result};
use crate::pki::algs;

pub const KEK_LEN: usize = 32;
pub const CEK_LEN: usize = 32;
pub const WRAPPED_CEK_LEN: usize = 96;

pub type KEK = [u8; KEK_LEN];
pub type CEK = [u8; CEK_LEN];
pub type WrappedCEK = [u8; WRAPPED_CEK_LEN];

/// Identifier of a persistent key: the SKI of its public point (4.3).
pub type KeyId = [u8; 32];

/// `SKI = Kupyna-256( 04 21 ‖ P )` over the compressed point (4.3): the identifier a backend
/// gives a generated key, and the one a certificate carries for it.
pub fn key_id(point: &CompressedPoint) -> Result<KeyId> {
    let mut input = [0u8; 2 + FIELD_LEN];
    input[0] = 0x04;
    input[1] = FIELD_LEN as u8;
    input[2..].copy_from_slice(point);
    Ok(hash::kupyna256(&input)?)
}

/// `UserID ::= OCTET STRING (SIZE (32))`.
pub type UserId = [u8; 32];
/// `MessageID ::= OCTET STRING (SIZE (16))`.
pub type MessageId = [u8; 16];
/// `BlobID ::= OCTET STRING (SIZE (16))`.
pub type BlobId = [u8; 16];

/// `subjectPublicKey`: a BIT STRING with no unused bits whose content is the DER OCTET STRING of
/// the 33-byte compressed point.
pub fn subject_public_key(point: &CompressedPoint) -> Result<BitString> {
    let inner = OctetString::new(point.as_slice())?.to_der()?;
    Ok(BitString::from_bytes(&inner)?)
}

/// Builds the `SubjectPublicKeyInfo` of a public point.
pub fn spki(point: &CompressedPoint) -> Result<SubjectPublicKeyInfo> {
    Ok(SubjectPublicKeyInfo {
        algorithm: algs::public_key()?,
        subject_public_key: subject_public_key(point)?,
    })
}

/// The compressed point inside a BIT STRING encoded as [`subject_public_key`].
pub fn point_from_bit_string(key: &BitString) -> Result<CompressedPoint> {
    require(key.unused_bits() == 0, "public key BIT STRING unused bits")?;
    let inner = OctetString::from_der(key.raw_bytes())?;
    inner
        .as_bytes()
        .try_into()
        .map_err(|_| Error::Profile("public key length"))
}

/// The 33-byte compressed point from a byte slice using  DER OCTET STRING
pub fn point_from_bytes(bytes: &[u8]) -> Result<CompressedPoint> {
    OctetString::from_der(bytes)?
        .as_bytes()
        .try_into()
        .map_err(|_| Error::Profile("EC point length"))
}

/// The compressed point of a `SubjectPublicKeyInfo` that matches the profile (4.2). The point is
/// not validated here; see [`crate::keys::point::validate`].
pub fn point_from_spki(spki: &SubjectPublicKeyInfo) -> Result<CompressedPoint> {
    algs::expect(
        &spki.algorithm,
        &algs::public_key()?,
        "subjectPublicKeyInfo.algorithm",
    )?;
    point_from_bit_string(&spki.subject_public_key)
}

/// `UserID = Kupyna-256( DER( SK_sig.subjectPublicKeyInfo ) )` (4.4).
pub fn user_id(sig_spki: &SubjectPublicKeyInfo) -> Result<UserId> {
    Ok(hash::kupyna256(&sig_spki.to_der()?)?)
}

/// [`user_id`] from the signing key's point.
pub fn user_id_of_point(sig_point: &CompressedPoint) -> Result<UserId> {
    user_id(&spki(sig_point)?)
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Text form of a UserID: base32, lowercase, no padding (4.4): 52 characters.
pub fn user_id_text(id: &UserId) -> String {
    let mut out = String::with_capacity(52);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in id {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Parses the text form of a UserID; `None` for anything but 52 lowercase base32 characters whose
/// trailing bits are zero.
pub fn user_id_from_text(text: &str) -> Option<UserId> {
    if text.len() != 52 {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in text.bytes() {
        let v = BASE32.iter().position(|&x| x == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if acc & ((1 << bits) - 1) != 0 {
        return None;
    }
    out.try_into().ok()
}

/// Copies an OCTET STRING of exactly `N` bytes into an array.
pub fn fixed<const N: usize>(s: &OctetString, what: &'static str) -> Result<[u8; N]> {
    s.as_bytes().try_into().map_err(|_| Error::Profile(what))
}

/// Marker so the field length constant is referenced from this module's docs.
pub const POINT_LEN: usize = FIELD_LEN;
