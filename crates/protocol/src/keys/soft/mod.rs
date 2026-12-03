//! Local mode: the software implementation of [`crate::keys::backend::KeyBackend`] and the
//! secret-store interface it persists keys through, with two stores: [`MemoryStore`] for tests and
//! [`FileStore`], one encrypted file under a wrapping key the application keeps in the operating
//! system's keychain. Nothing outside this module depends on it; the token implementation is the
//! sibling module [`crate::keys::token`].

mod backend;
mod file;
mod storage;

pub use backend::SoftBackend;
pub use file::FileStore;
pub use storage::{MemoryStore, SecretStore};
