//! The KDF of 5.9: `SharedInfo`, its context, and `kek`, the derivation itself.

use der::asn1::OctetString;
use der::{Encode, Sequence};
use spki::AlgorithmIdentifierOwned as AlgorithmIdentifier;
use uapkic::dstu4145::FIELD_LEN;
use uapkic::hash;
use zeroize::Zeroizing;

use crate::error::Result;
use crate::pki::algs;
use crate::KEK;

/// `suppPubInfo`: the KEK length in bits, 256, as 4 bytes.
pub const SUPP_PUB_INFO: [u8; 4] = [0x00, 0x00, 0x01, 0x00];
/// `kari.ukm` and `entityUInfo` length.
pub const UKM_LEN: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SharedInfo {
    pub key_info: AlgorithmIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub entity_u_info: Option<OctetString>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT")]
    pub supp_pub_info: OctetString,
}

impl SharedInfo {
    /// `keyInfo = { id-dstu7624-wrap, NULL }`, `entityUInfo = ukm`, `suppPubInfo = 00 00 01 00`.
    /// Its DER is 95 bytes with the 64-byte UKM, 27 without (5.12.4).
    pub fn new(ukm: Option<&[u8; UKM_LEN]>) -> Result<SharedInfo> {
        Ok(SharedInfo {
            key_info: algs::key_wrap(),
            entity_u_info: match ukm {
                Some(u) => Some(OctetString::new(u.as_slice())?),
                None => None,
            },
            supp_pub_info: OctetString::new(SUPP_PUB_INFO.as_slice())?,
        })
    }

    /// `DER(SharedInfo)` for a UKM, the KDF input of 5.9.
    pub fn der(ukm: Option<&[u8; UKM_LEN]>) -> Result<Vec<u8>> {
        Ok(SharedInfo::new(ukm)?.to_der()?)
    }
}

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
