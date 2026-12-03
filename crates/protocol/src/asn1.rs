//! The DER helpers the structures share: strict decoding, OCTET STRINGs of a fixed size and lists
//! of them, the BIT STRING that carries an OCTET STRING (a public key, an X.509 signature), and
//! the base32 text form of identifiers.

use der::asn1::{BitString, OctetString};
use der::{Decode, Encode};

use crate::error::{require, Error, Result};

/// Decodes one DER value of `T` and requires it to re-encode to the same bytes: the decoder
/// accepts an encoded DEFAULT value and the like, which strict DER forbids.
pub fn decode_strict<T>(bytes: &[u8]) -> Result<T>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode,
{
    let value = T::from_der(bytes)?;
    require(value.to_der()? == bytes, "not DER")?;
    Ok(value)
}

/// Copies an OCTET STRING of exactly `N` bytes into an array.
pub fn fixed<const N: usize>(s: &OctetString, what: &'static str) -> Result<[u8; N]> {
    s.as_bytes().try_into().map_err(|_| Error::Profile(what))
}

/// [`fixed`] for every item, in order.
pub fn fixed_all<const N: usize>(
    items: &[OctetString],
    what: &'static str,
) -> Result<Vec<[u8; N]>> {
    items.iter().map(|s| fixed(s, what)).collect()
}

/// One OCTET STRING per item, in order.
pub fn octets<T: AsRef<[u8]>>(items: &[T]) -> Result<Vec<OctetString>> {
    Ok(items
        .iter()
        .map(|i| OctetString::new(i.as_ref()))
        .collect::<der::Result<_>>()?)
}

/// The only item; any other count is `Error::Profile(what)`.
pub(crate) fn single<'a, T>(items: &'a [T], what: &'static str) -> Result<&'a T> {
    match items {
        [one] => Ok(one),
        _ => Err(Error::Profile(what)),
    }
}

/// Whether no two items are equal.
pub(crate) fn distinct<T: Ord + Clone>(items: &[T]) -> bool {
    let mut sorted = items.to_vec();
    sorted.sort_unstable();
    sorted.windows(2).all(|w| w[0] != w[1])
}

/// A BIT STRING with no unused bits whose content is the DER OCTET STRING of `bytes`: the
/// `subjectPublicKey` of a compressed point (4.2) and the `signatureValue` of a certificate, CRL or
/// request.
pub fn to_bit_string(bytes: &[u8]) -> Result<BitString> {
    Ok(BitString::from_bytes(&OctetString::new(bytes)?.to_der()?)?)
}

/// Inverse of [`to_bit_string`] for exactly `N` bytes; anything else is `Error::Profile(what)`.
pub fn from_bit_string<const N: usize>(b: &BitString, what: &'static str) -> Result<[u8; N]> {
    require(b.unused_bits() == 0, what)?;
    fixed(&OctetString::from_der(b.raw_bytes())?, what)
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Base32 text, lowercase, no padding: the text form of a UserID (4.4), of the enrolment code and
/// `enrolmentId` (5.3.2, 5.12.3) and of the CA fingerprint the apps show.
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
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

/// Parses [`base32`] text of exactly `N` bytes; `None` for anything but lowercase base32 of the
/// right length whose trailing bits are zero.
pub fn from_base32<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != (N * 8).div_ceil(5) {
        return None;
    }
    // wiped when dropped: the text may be a secret, such as the enrolment code
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(N));
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in text.bytes() {
        let v = BASE32.iter().position(|&x| x == c)? as u32;
        acc = ((acc << 5) | v) & 0xffff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if acc & ((1 << bits) - 1) != 0 {
        return None;
    }
    out.as_slice().try_into().ok()
}
