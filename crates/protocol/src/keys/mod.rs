//! Public keys on the wire: `SubjectPublicKeyInfo` with the compressed point (4.2, 5.12.6), the
//! SKI (4.3), the UserID (4.4) and the fixed-size identifiers of 5.6.

pub mod backend;
pub mod point;
pub mod random;
pub mod soft;
pub mod token;

use der::Encode;
use spki::SubjectPublicKeyInfoOwned as SubjectPublicKeyInfo;
use uapkic::dstu4145::{CompressedPoint, FIELD_LEN};
use uapkic::hash;

use crate::asn1;
use crate::error::Result;
use crate::pki::algs;

pub const KEK_LEN: usize = 32;
pub const CEK_LEN: usize = 32;
pub const WRAPPED_CEK_LEN: usize = 96;

pub type KEK = [u8; KEK_LEN];
pub type CEK = [u8; CEK_LEN];
pub type WrappedCEK = [u8; WRAPPED_CEK_LEN];

pub const KEY_ID_LEN: usize = 32;
/// Identifier of a persistent key: the SKI of its public point (4.3).
pub type KeyId = [u8; KEY_ID_LEN];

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

/// Builds the `SubjectPublicKeyInfo` of a public point: `subjectPublicKey` is a BIT STRING with no
/// unused bits whose content is the DER OCTET STRING of the 33-byte compressed point.
pub fn spki(point: &CompressedPoint) -> Result<SubjectPublicKeyInfo> {
    Ok(SubjectPublicKeyInfo {
        algorithm: algs::public_key()?,
        subject_public_key: asn1::to_bit_string(point)?,
    })
}

/// The compressed point of a `SubjectPublicKeyInfo` that matches the profile (4.2). The point is
/// not validated here; see [`crate::keys::point::validate`].
pub fn point_from_spki(spki: &SubjectPublicKeyInfo) -> Result<CompressedPoint> {
    algs::expect(
        &spki.algorithm,
        &algs::public_key()?,
        "subjectPublicKeyInfo.algorithm",
    )?;
    asn1::from_bit_string(&spki.subject_public_key, "subjectPublicKey")
}

/// `UserID = Kupyna-256( DER( SK_sig.subjectPublicKeyInfo ) )` (4.4).
pub fn user_id(sig_spki: &SubjectPublicKeyInfo) -> Result<UserId> {
    Ok(hash::kupyna256(&sig_spki.to_der()?)?)
}

/// [`user_id`] from the signing key's point.
pub fn user_id_of_point(sig_point: &CompressedPoint) -> Result<UserId> {
    user_id(&spki(sig_point)?)
}

/// Text form of a UserID: base32, lowercase, no padding (4.4): 52 characters.
pub fn user_id_text(id: &UserId) -> String {
    asn1::base32(id)
}

/// Parses the text form of a UserID; `None` for anything but 52 lowercase base32 characters whose
/// trailing bits are zero.
pub fn user_id_from_text(text: &str) -> Option<UserId> {
    asn1::from_base32(text)
}
