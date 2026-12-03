//! The vendor constants and the pieces cryptoki does not provide for the token backend.

use std::ffi::c_ulong;
use std::marker::PhantomData;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::vendor_defined::VendorDefinedMechanism;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, ObjectHandle};
use cryptoki::session::Session;
use cryptoki::slot::Slot;

use crate::error::{Error, Result};

// Values from third_party/sisp11/include/pkcs11t-ua.h: the `*_VENDOR_DEFINED` base
// (0x80000000) plus the vendor offset.
pub(crate) const CKM_DSTU4145_KEY_PAIR_GEN: c_ulong = 0x8042_0042;
/// Signs a ready 32-byte hash.
pub(crate) const CKM_DSTU4145: c_ulong = 0x8042_0031;
pub(crate) const CKM_DSTU4145_ECDH_COFACTOR_DERIVE: c_ulong = 0x8042_0044;
pub(crate) const CKM_KALYNA_WRAP: c_ulong = 0x8042_0017;
pub(crate) const CKK_DSTU4145: c_ulong = 0x8042_0131;
pub(crate) const CKK_KALYNA_BLOCK256: c_ulong = 0x8042_0113;
pub(crate) const CKD_KUPYNA256_KDF: c_ulong = 0x8042_0212;

/// `CK_ECDH1_DERIVE_PARAMS`, laid out as cryptoki's `Ecdh1DeriveParams`, whose `EcKdf` cannot
/// name the vendor KDF.
#[derive(Copy, Debug, Clone)]
#[repr(C)]
pub(crate) struct ECDH1DeriveParams<'a> {
    /// Key derivation function
    kdf: c_ulong,
    /// Length of the optional shared data used by some of the key
    /// derivation functions
    shared_data_len: c_ulong,
    /// Address of the optional data or `std::ptr::null()` if there is
    /// no shared data
    shared_data: *const u8,
    /// Length of the other party's public key
    public_data_len: c_ulong,
    /// Pointer to the other party public key
    public_data: *const u8,
    /// Marker type to ensure we don't outlive shared and public data
    _marker: PhantomData<&'a [u8]>,
}

impl<'a> ECDH1DeriveParams<'a> {
    /// Parameters for a derive with the KDF `kdf` over `shared_data` and the peer's point
    /// `public_data`; both slices must outlive the parameters, which the lifetime enforces.
    pub(crate) fn new(kdf: c_ulong, shared_data: &'a [u8], public_data: &'a [u8]) -> Self {
        // lengths are tens of bytes (SharedInfo, a point), so `as` loses nothing
        Self {
            kdf,
            shared_data_len: shared_data.len() as c_ulong,
            shared_data: shared_data.as_ptr(),
            public_data_len: public_data.len() as c_ulong,
            public_data: public_data.as_ptr(),
            _marker: PhantomData,
        }
    }
}

/// The loaded library, finalized on drop so that the next load starts clean.
pub(crate) struct Library(pub(crate) Pkcs11);

impl Library {
    /// Loads the library at `path` and initializes it for calls from several threads.
    pub(crate) fn load(path: String) -> Result<Self> {
        let pkcs11 = Pkcs11::new(path)?;
        pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
        Ok(Library(pkcs11))
    }

    /// The only slot with a token; none or several is an error.
    pub(crate) fn only_slot(&self) -> Result<Slot> {
        match self.0.get_slots_with_token()?.as_slice() {
            [slot] => Ok(*slot),
            _ => Err(Error::Storage("invalid number of slots".to_string())),
        }
    }
}

impl Drop for Library {
    /// `C_Finalize`, which cryptoki never calls by itself; there is nobody to report a failure to.
    fn drop(&mut self) {
        let _ = self.0.clone().finalize();
    }
}

/// The vendor mechanism `m`, which takes no parameters.
pub(crate) fn mechanism(m: c_ulong) -> Result<Mechanism<'static>> {
    Ok(Mechanism::VendorDefined(VendorDefinedMechanism::new::<()>(
        MechanismType::new_vendor_defined(m)?,
        None,
    )))
}

/// The first object that matches `template`, if any.
pub(crate) fn first(session: &Session, template: &[Attribute]) -> Result<Option<ObjectHandle>> {
    Ok(session.find_objects(template)?.first().copied())
}
