//! Time values: `GeneralizedTime` at second precision for the protocol's own structures, and the
//! X.509 `Time` choice (UTCTime before 2050, GeneralizedTime after) for certificates, CRLs and the
//! `signingTime` attribute.

use std::time::{Duration, SystemTime};

use der::asn1::{GeneralizedTime, UtcTime};
use x509_cert::time::Time;

use crate::error::{Error, Result};

/// Seconds since the Unix epoch, the clock the protocol works in.
pub type UnixSeconds = u64;

/// Message TTL, 24 h (5.12.1).
pub const TTL_SECS: u64 = 24 * 3600;
/// Clock skew tolerance, 5 min (5.12.1).
pub const SKEW_SECS: u64 = 5 * 60;

/// Current time in whole seconds.
pub fn now() -> UnixSeconds {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn generalized(t: UnixSeconds) -> Result<GeneralizedTime> {
    GeneralizedTime::from_unix_duration(Duration::from_secs(t)).map_err(|_| Error::Time)
}

pub fn from_generalized(t: &GeneralizedTime) -> UnixSeconds {
    t.to_unix_duration().as_secs()
}

/// X.509 `Time` as RFC 5280 §4.1.2.5 requires: UTCTime through 2049, GeneralizedTime from 2050.
pub fn x509(t: UnixSeconds) -> Result<Time> {
    let d = Duration::from_secs(t);
    match UtcTime::from_unix_duration(d) {
        Ok(u) => Ok(Time::UtcTime(u)),
        Err(_) => Ok(Time::GeneralTime(
            GeneralizedTime::from_unix_duration(d).map_err(|_| Error::Time)?,
        )),
    }
}

pub fn from_x509(t: &Time) -> UnixSeconds {
    t.to_unix_duration().as_secs()
}
