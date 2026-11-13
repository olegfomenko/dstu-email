//! Key derivation of `docs/spec_v0.1.md` 5.9: `KEK = Kupyna-256(ZZ ‖ 00 00 00 01 ‖ DER(SharedInfo))`.

use crate::error::Result;
use crate::KEK;
use uapkic::dstu4145::FIELD_LEN;
use uapkic::hash;

/// The KDF counter, one 32-bit block.
pub const COUNTER: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// Derives the KEK from the shared point's x-coordinate `z` (33 bytes, little-endian, as returned
/// by `Curve257::ecdh_cofactor`) and the DER encoding of `SharedInfo`.
pub fn kek(z: &[u8; FIELD_LEN], shared_info_der: &[u8]) -> Result<KEK> {
    let mut input = Vec::with_capacity(FIELD_LEN + COUNTER.len() + shared_info_der.len());

    // The software side uses the little-endian form for byte order of `ZZ`,
    // the serialized x-coordinate of the shared point. But the spec leaves it TBD
    // (5.12.6) until the token's own KDF is observed
    input.extend_from_slice(z);
    input.extend_from_slice(&COUNTER);
    input.extend_from_slice(shared_info_der);
    Ok(hash::kupyna256(&input)?)
}
