//! Typed access to X.509 extensions through the OIDs x509-cert attaches to its extension types
//! (`AssociatedOid`), for certificates (4.2) and CRLs (5.4).

use const_oid::AssociatedOid;
use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use x509_cert::ext::{Extension, Extensions};

use crate::error::{require, Error, Result};

/// The extension of type `T`, if present; a second one is an error.
pub fn find<T>(exts: &Extensions) -> Result<Option<T>>
where
    T: for<'a> Decode<'a, Error = der::Error> + AssociatedOid,
{
    let mut found = exts.iter().filter(|e| e.extn_id == T::OID);
    let Some(e) = found.next() else {
        return Ok(None);
    };
    require(found.next().is_none(), "duplicate extension")?;
    Ok(Some(T::from_der(e.extn_value.as_bytes())?))
}

/// The extension of type `T`, which must be present exactly once.
pub fn get<T>(exts: &Extensions) -> Result<T>
where
    T: for<'a> Decode<'a, Error = der::Error> + AssociatedOid,
{
    find(exts)?.ok_or(Error::Profile("required extension absent"))
}

/// Every extension present is one of `allowed` ("other extensions: none allowed", 4.2).
pub fn only(exts: &Extensions, allowed: &[ObjectIdentifier]) -> Result<()> {
    require(
        exts.iter().all(|e| allowed.contains(&e.extn_id)),
        "extension not allowed",
    )
}

/// Every extension listed in `flags` carries the `critical` flag given with it (4.2, 5.4).
pub fn criticality(exts: &Extensions, flags: &[(ObjectIdentifier, bool)]) -> Result<()> {
    require(
        exts.iter().all(|e| {
            flags
                .iter()
                .all(|(oid, c)| e.extn_id != *oid || e.critical == *c)
        }),
        "extension criticality",
    )
}

/// An `Extension` carrying the DER of `value` under `T::OID`.
pub fn make<T: Encode + AssociatedOid>(critical: bool, value: &T) -> Result<Extension> {
    Ok(Extension {
        extn_id: T::OID,
        critical,
        extn_value: OctetString::new(value.to_der()?)?,
    })
}
