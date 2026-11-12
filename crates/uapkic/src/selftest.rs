//! The library's built-in known-answer self-tests.

use crate::error::{check, Result};
use uapkic_sys as sys;

pub fn dstu4145() -> Result<()> {
    // SAFETY: no arguments.
    check(unsafe { sys::dstu4145_self_test() })
}

pub fn ec_dh() -> Result<()> {
    // SAFETY: no arguments.
    check(unsafe { sys::ec_dh_self_test() })
}

pub fn dstu7564() -> Result<()> {
    // SAFETY: no arguments.
    check(unsafe { sys::dstu7564_self_test() })
}

pub fn dstu7624() -> Result<()> {
    // SAFETY: no arguments.
    check(unsafe { sys::dstu7624_self_test() })
}

pub fn key_wrap() -> Result<()> {
    // SAFETY: no arguments.
    check(unsafe { sys::key_wrap_self_test() })
}

pub fn drbg() -> Result<()> {
    // SAFETY: no arguments.
    check(unsafe { sys::drbg_self_test() })
}

/// Runs every self-test this crate relies on.
pub fn all() -> Result<()> {
    dstu7564()?;
    dstu7624()?;
    key_wrap()?;
    dstu4145()?;
    ec_dh()?;
    drbg()
}
