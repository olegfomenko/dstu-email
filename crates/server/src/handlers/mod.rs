//! One module per group of operations of the API document.

use uapkic::dstu4145::Curve257;

use crate::error::{Fail, Result};

pub mod auth;
pub mod directory;
pub mod enrolment;
pub mod messages;

/// A curve context for the checks of one request; failing to create one is the server's fault.
fn curve() -> Result<Curve257> {
    Curve257::new().map_err(Fail::fault)
}
