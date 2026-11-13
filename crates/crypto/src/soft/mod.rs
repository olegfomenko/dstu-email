//! Local mode: the software implementation of [`crate::backend::KeyBackend`] and the secret-store
//! interface it persists keys through. Nothing outside this module depends on it; the token
//! implementation of roadmap step 5 will be a sibling module.

mod backend;
mod storage;

pub use backend::SoftBackend;
pub use storage::{MemoryStore, SecretStore};
