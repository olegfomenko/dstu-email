//! Public point validation, `docs/spec_v0.1.md` 5.11, which is DSTU 4145 §10.1: a point `P`
//! received from another party is valid if and only if it is not the point at infinity, its
//! coordinates are field elements, it lies on the curve, and `n · P` is the point at infinity.

use crate::error::{Error, PointRejection, Result};
use uapkic::dstu4145::{CompressedPoint, Curve257, Point, FIELD_LEN};

/// Validates a compressed point and returns it decompressed.
///
/// The encoding checks come first and name their reason: a byte above the field, the all-zero
/// encoding, a failed decompression (the 33 bytes decompress only to a point on the curve), `x =
/// 0`. The order check is the library's own §10.1 check, which after the previous steps can only
/// fail on `n · P ≠ O`: a point with a component in the small subgroup of order `h = 4`.
pub fn validate(curve: &Curve257, compressed: &CompressedPoint) -> Result<Point> {
    if compressed[FIELD_LEN - 1] > 1 {
        return Err(Error::InvalidPoint(PointRejection::NotInField));
    }
    if compressed.iter().all(|&b| b == 0) {
        return Err(Error::InvalidPoint(PointRejection::Infinity));
    }
    let p = curve
        .decompress(compressed)
        .map_err(|_| Error::InvalidPoint(PointRejection::NotOnCurve))?;
    if p.x.iter().all(|&b| b == 0) {
        // x = 0 is the point of order 2, (0, √b)
        return Err(Error::InvalidPoint(PointRejection::SmallSubgroup));
    }
    match curve.check_public_key(&p) {
        Ok(()) => Ok(p),
        Err(uapkic::Error::InvalidPublicKey) => {
            Err(Error::InvalidPoint(PointRejection::SmallSubgroup))
        }
        Err(e) => Err(Error::Primitive(e)),
    }
}
