//! Object identifiers of 5.12.2.

use der::asn1::ObjectIdentifier;

/// `Dstu4145WithDstu7564(256)pb`: the signature algorithm and the public key algorithm.
pub const DSTU4145_WITH_KUPYNA256_PB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.6.1.1");
/// DSTU 4145 named curve m = 257, polynomial basis.
pub const DSTU4145_CURVE_M257_PB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.6.1.1.2.6");
/// Kupyna-256, `id-Dstu7564-256`.
pub const KUPYNA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.2.2.1");
/// `id-Dstu7624cfb(256)`, Kalyna-256/256-CFB.
pub const KALYNA256_CFB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.1.3.3.2");
/// `id-dhSinglePass-cofactorDH-Dstu7564kdf-scheme`.
pub const COFACTOR_DH_KUPYNA_KDF: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.3.7");
/// `id-dstu7624-wrap`, `Dstu7624Wrap`.
pub const KALYNA_WRAP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.1.1.3.11");

/// The CMS content types and signed-attribute identifiers (RFC 5911 module). `id-data` is the
/// `eContentType` of `SignedData` (5.6.3): the signed bytes are `DER(Payload)`, typed by the
/// payload's own `version` and `suiteId`.
pub use const_oid::db::rfc5911::{
    ID_CONTENT_TYPE, ID_DATA, ID_ENVELOPED_DATA, ID_MESSAGE_DIGEST, ID_SIGNED_DATA, ID_SIGNING_TIME,
};

/// `id-at-commonName` (`CN`) and `userId` (`UID`), RFC 4519.
pub use const_oid::db::rfc4519::{CN, UID};
