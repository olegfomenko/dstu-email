use std::ffi::c_ulong;
use std::marker::PhantomData;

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

// A copy from cryptoki crate, to be able to access its fields
#[derive(Copy, Debug, Clone)]
#[repr(C)]
pub(crate) struct ECDH1DeriveParams<'a> {
    /// Key derivation function
    kdf: c_ulong,
    /// Length of the optional shared data used by some of the key
    /// derivation functions
    shared_data_len: c_ulong,
    /// Address of the optional data or `std::ptr::null()` of there is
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
