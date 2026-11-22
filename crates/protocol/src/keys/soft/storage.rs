//! Where the software backend keeps persistent secrets. The crate defines only the interface; the
//! app or server that embeds the backend decides the medium and its protection (keychain, encrypted
//! file, database). Identifiers are the 32-byte SKI of the key's public point (4.3), the same value
//! a token stores as `CKA_ID`; a record is the bare 32-byte scalar.

use std::collections::HashMap;

use zeroize::Zeroizing;

use crate::error::Result;

pub trait SecretStore: Send {
    /// The secret stored under `id`, or `None`.
    fn load(&self, id: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>>;

    /// Stores `secret` under `id`, replacing any previous value.
    fn save(&mut self, id: &[u8], secret: &[u8]) -> Result<()>;

    /// Removes the secret under `id`; removing an absent id is not an error.
    fn delete(&mut self, id: &[u8]) -> Result<()>;
}

/// In-memory store for tests and throwaway sessions. Nothing survives the process.
#[derive(Default)]
pub struct MemoryStore {
    entries: HashMap<Vec<u8>, Zeroizing<Vec<u8>>>,
}

impl MemoryStore {
    pub fn new() -> MemoryStore {
        MemoryStore::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl SecretStore for MemoryStore {
    fn load(&self, id: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.entries.get(id).cloned())
    }

    fn save(&mut self, id: &[u8], secret: &[u8]) -> Result<()> {
        self.entries
            .insert(id.to_vec(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn delete(&mut self, id: &[u8]) -> Result<()> {
        self.entries.remove(id);
        Ok(())
    }
}
