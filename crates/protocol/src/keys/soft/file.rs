//! A [`SecretStore`] in one encrypted file, for local mode on every platform. The application
//! supplies a 32-byte wrapping key, normally kept in the operating system's keychain; everything
//! else is this crate's and uses the primitives of `uapkic` only.
//!
//! File layout: `magic ‖ iv (32) ‖ ciphertext ‖ tag (32)` where the ciphertext is
//! `Kalyna-256/256-CFB(K_enc, iv, records)` and the tag is `Kalyna-256/256-CMAC(K_mac, iv ‖
//! ciphertext)`, with `K_enc = Kupyna-256(key ‖ "enc")` and `K_mac = Kupyna-256(key ‖ "mac")`.
//! The records are `len(id) u16 ‖ id ‖ len(secret) u16 ‖ secret`, repeated. The tag is checked
//! before anything is decrypted; the file is replaced atomically on every change, and memory only
//! changes once the new file is in place. An exclusive lock on `<path>.lock`, held while the store
//! is open, keeps a second store on the same file from losing the first one's changes.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use uapkic::{drbg, hash, kalyna};
use zeroize::Zeroizing;

use super::storage::SecretStore;
use crate::error::{Error, Result};

const MAGIC: &[u8; 8] = b"UAMSOFT1";
const IV_LEN: usize = 32;
const TAG_LEN: usize = 32;

pub struct FileStore {
    path: PathBuf,
    /// Held for the store's lifetime; dropping the file releases the lock.
    _lock: fs::File,
    k_enc: Zeroizing<[u8; 32]>,
    k_mac: Zeroizing<[u8; 32]>,
    entries: Entries,
}

type Entries = HashMap<Vec<u8>, Zeroizing<Vec<u8>>>;

/// `path` with `suffix` appended to its file name.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn storage<E: std::fmt::Display>(e: E) -> Error {
    Error::Storage(e.to_string())
}

fn derive(key: &[u8; 32], label: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut input = Zeroizing::new(Vec::with_capacity(32 + label.len()));
    input.extend_from_slice(key);
    input.extend_from_slice(label);
    Ok(Zeroizing::new(hash::kupyna256(&input)?))
}

impl FileStore {
    /// Opens `path` under `key`, creating an empty store if the file does not exist. A file that
    /// fails the tag, which includes one written under another key, is refused.
    pub fn open(path: impl Into<PathBuf>, key: &[u8; 32]) -> Result<FileStore> {
        let path = path.into();
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(sibling(&path, ".lock"))
            .map_err(storage)?;
        lock.try_lock()
            .map_err(|_| Error::Storage("the key store is open elsewhere".into()))?;
        let mut store = FileStore {
            path,
            _lock: lock,
            k_enc: derive(key, b"enc")?,
            k_mac: derive(key, b"mac")?,
            entries: HashMap::new(),
        };
        match fs::read(&store.path) {
            Ok(bytes) => store.entries = store.decode(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(storage(e)),
        }
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn decode(&self, bytes: &[u8]) -> Result<HashMap<Vec<u8>, Zeroizing<Vec<u8>>>> {
        let min = MAGIC.len() + IV_LEN + TAG_LEN;
        if bytes.len() < min || &bytes[..MAGIC.len()] != MAGIC {
            return Err(Error::Storage("not a key store file".into()));
        }
        let (body, tag) = bytes.split_at(bytes.len() - TAG_LEN);
        let expected = kalyna::cmac(&self.k_mac, &body[MAGIC.len()..])?;
        let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| storage("tag length"))?;
        if !hash::tags_equal(&expected, &tag) {
            return Err(Error::Storage(
                "key store tag mismatch: wrong key or damaged file".into(),
            ));
        }
        let iv: [u8; IV_LEN] = body[MAGIC.len()..MAGIC.len() + IV_LEN]
            .try_into()
            .map_err(|_| storage("iv length"))?;
        let plain = Zeroizing::new(kalyna::cfb_decrypt(
            &self.k_enc,
            &iv,
            &body[MAGIC.len() + IV_LEN..],
        )?);
        let mut entries = HashMap::new();
        let mut rest: &[u8] = &plain;
        while !rest.is_empty() {
            let (id, after) = take(rest)?;
            let (secret, after) = take(after)?;
            entries.insert(id.to_vec(), Zeroizing::new(secret.to_vec()));
            rest = after;
        }
        Ok(entries)
    }

    fn encode(entries: &Entries, k_enc: &[u8; 32], k_mac: &[u8; 32]) -> Result<Vec<u8>> {
        // sized once, so no reallocation leaves a copy of the secrets behind
        let size = entries.iter().map(|(id, s)| 4 + id.len() + s.len()).sum();
        let mut plain = Zeroizing::new(Vec::with_capacity(size));
        let mut ids: Vec<&Vec<u8>> = entries.keys().collect();
        ids.sort();
        for id in ids {
            put(&mut plain, id)?;
            put(&mut plain, &entries[id])?;
        }
        let iv: [u8; IV_LEN] = drbg::random_array()?;
        let ciphertext = kalyna::cfb_encrypt(k_enc, &iv, &plain)?;
        let mut out = Vec::with_capacity(MAGIC.len() + IV_LEN + ciphertext.len() + TAG_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);
        let tag = kalyna::cmac(k_mac, &out[MAGIC.len()..])?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Writes `entries` to a temporary file next to `path` (owner-only), renames it into place
    /// and syncs the directory; then they become the store's entries.
    fn persist(&mut self, entries: Entries) -> Result<()> {
        let bytes = Self::encode(&entries, &self.k_enc, &self.k_mac)?;
        let tmp = sibling(&self.path, ".tmp");
        let written = (|| {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, &self.path)?;
            if let Some(dir) = self.path.parent() {
                fs::File::open(if dir.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    dir
                })?
                .sync_all()?;
            }
            Ok::<(), std::io::Error>(())
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(storage(e));
        }
        self.entries = entries;
        Ok(())
    }
}

fn put(out: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    let len = u16::try_from(field.len()).map_err(|_| storage("record field too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

fn take(input: &[u8]) -> Result<(&[u8], &[u8])> {
    if input.len() < 2 {
        return Err(Error::Storage("key store record truncated".into()));
    }
    let len = u16::from_be_bytes([input[0], input[1]]) as usize;
    let rest = &input[2..];
    if rest.len() < len {
        return Err(Error::Storage("key store record truncated".into()));
    }
    Ok(rest.split_at(len))
}

impl SecretStore for FileStore {
    fn load(&self, id: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.entries.get(id).cloned())
    }

    fn save(&mut self, id: &[u8], secret: &[u8]) -> Result<()> {
        let mut entries = self.entries.clone();
        entries.insert(id.to_vec(), Zeroizing::new(secret.to_vec()));
        self.persist(entries)
    }

    fn delete(&mut self, id: &[u8]) -> Result<()> {
        if !self.entries.contains_key(id) {
            return Ok(());
        }
        let mut entries = self.entries.clone();
        entries.remove(id);
        self.persist(entries)
    }
}
