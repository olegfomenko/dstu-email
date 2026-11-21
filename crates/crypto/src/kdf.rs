//! Key derivation of `docs/spec_v0.1.md` 5.9: `KEK = Kupyna-256(ZZ ‖ 00 00 00 01 ‖ DER(SharedInfo))`.

use zeroize::Zeroizing;

use crate::error::Result;
use crate::KEK;
use uapkic::dstu4145::FIELD_LEN;
use uapkic::hash;

/// The KDF counter, one 32-bit block.
pub const COUNTER: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// Derives the KEK from the shared point's x-coordinate `z` as `Curve257::ecdh_cofactor` returns
/// it (33 bytes, little-endian) and the DER encoding of `SharedInfo`. `ZZ` in the KDF input is the
/// one big-endian value of the protocol (5.12.6): the 33 bytes most significant first.
pub fn kek(z: &[u8; FIELD_LEN], shared_info_der: &[u8]) -> Result<KEK> {
    let mut input = Zeroizing::new(Vec::with_capacity(
        FIELD_LEN + COUNTER.len() + shared_info_der.len(),
    ));
    input.extend(z.iter().rev());
    input.extend_from_slice(&COUNTER);
    input.extend_from_slice(shared_info_der);
    Ok(hash::kupyna256(&input)?)
}
