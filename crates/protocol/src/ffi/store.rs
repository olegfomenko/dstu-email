//! The key store: an encrypted file under a wrapping key or a DIAMOND 2000 token, the tokens
//! plugged in, and the wrapping key with the profile tag of an identity file (local mode).

use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use uapkic::hash;

use super::{array, secret, FfiError, Res};
use crate::keys::backend::{KeyBackend, KeyUsage};
use crate::keys::soft::{FileStore, SoftBackend};
use crate::keys::token::backend::TokenBackend;
use crate::keys::{random, KeyId};
use crate::pki::enrolment::kupyna256_concat;

/// The key holder of an identity or a CA: one encrypted file under a 32-byte wrapping key (local
/// mode), or a DIAMOND 2000 token. Every operation but the token's certificates works on both.
#[derive(uniffi::Object)]
pub struct KeyStore {
    backend: Mutex<Backend>,
}

/// What a [`KeyStore`] holds; it derefs to the [`KeyBackend`] both implement.
pub(super) enum Backend {
    Soft(SoftBackend),
    Token(TokenBackend),
}

impl Deref for Backend {
    type Target = dyn KeyBackend;
    fn deref(&self) -> &Self::Target {
        match self {
            Backend::Soft(b) => b,
            Backend::Token(b) => b,
        }
    }
}

impl DerefMut for Backend {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Backend::Soft(b) => b,
            Backend::Token(b) => b,
        }
    }
}

impl Backend {
    fn token(&self) -> Res<&TokenBackend> {
        match self {
            Backend::Token(t) => Ok(t),
            Backend::Soft(_) => Err(FfiError::Argument("the key store is not a token".into())),
        }
    }

    fn soft_mut(&mut self) -> Res<&mut SoftBackend> {
        match self {
            Backend::Soft(s) => Ok(s),
            Backend::Token(_) => Err(FfiError::Argument("the key store is not a file".into())),
        }
    }
}

pub(super) fn lock(store: &KeyStore) -> Res<MutexGuard<'_, Backend>> {
    store
        .backend
        .lock()
        .map_err(|_| FfiError::Argument("key store poisoned by an earlier panic".into()))
}

/// A user certificate stored on a token: its `CKA_ID` (the key's SKI) and DER.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TokenCertificate {
    pub id: Vec<u8>,
    pub der: Vec<u8>,
}

/// A token plugged in, as its own `CK_TOKEN_INFO` names it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TokenInfo {
    pub model: String,
    pub serial: String,
    pub label: String,
    /// The user PIN was mistyped, and few attempts are left before the token locks.
    pub pin_count_low: bool,
    /// The next wrong user PIN locks the token.
    pub pin_final_try: bool,
    /// The user PIN is locked; only the CA can reset the token.
    pub pin_locked: bool,
}

/// Every token the sisp11 library at `lib_path` sees; it fails while a token [`KeyStore`] is open.
#[uniffi::export]
pub fn tokens(lib_path: String) -> Res<Vec<TokenInfo>> {
    Ok(TokenBackend::tokens(lib_path)?
        .into_iter()
        .map(|i| TokenInfo {
            model: i.model().trim().to_string(),
            serial: i.serial_number().trim().to_string(),
            label: i.label().trim().to_string(),
            pin_count_low: i.user_pin_count_low(),
            pin_final_try: i.user_pin_final_try(),
            pin_locked: i.user_pin_locked(),
        })
        .collect())
}

/// Prepares the token at `lib_path` (the sisp11 library) for enrolment (5.2.2): the SO PIN goes
/// from `so_old_pin` to `so_new_pin` and the user PIN is set, which wipes the token.
#[uniffi::export]
pub fn token_init(
    lib_path: String,
    so_old_pin: String,
    so_new_pin: String,
    user_pin: String,
) -> Res<()> {
    Ok(TokenBackend::token_init(
        lib_path, so_old_pin, so_new_pin, user_pin,
    )?)
}

/// A key the store generated: its identifier (the SKI of 4.3) and its compressed public point.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GeneratedKey {
    pub id: Vec<u8>,
    pub point: Vec<u8>,
}

#[uniffi::export]
impl KeyStore {
    /// Opens `path` under `wrapping_key`, creating the file and its directory when absent.
    #[uniffi::constructor]
    pub fn open(path: String, wrapping_key: Vec<u8>) -> Res<Arc<KeyStore>> {
        let path = Path::new(&path);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| FfiError::Protocol(format!("key store directory: {e}")))?;
        }
        let key = secret::<32>(wrapping_key, "wrapping key")?;
        let backend = SoftBackend::new(Box::new(FileStore::open(path, &key)?))?;
        Ok(Arc::new(KeyStore {
            backend: Mutex::new(Backend::Soft(backend)),
        }))
    }

    /// The token in the only occupied slot, through the sisp11 library at `lib_path`, logged in
    /// with the user's `pin`.
    #[uniffi::constructor]
    pub fn token(lib_path: String, pin: String) -> Res<Arc<KeyStore>> {
        Ok(Arc::new(KeyStore {
            backend: Mutex::new(Backend::Token(TokenBackend::new(lib_path, pin)?)),
        }))
    }

    /// Stores a user certificate issued for the token's keys on the token (5.2.14).
    pub fn store_certificate(&self, der: Vec<u8>) -> Res<()> {
        Ok(lock(self)?.token()?.store_certificate(&der)?)
    }

    /// Whether the token is still plugged in; an open token identity closes once it is not.
    pub fn token_present(&self) -> Res<bool> {
        Ok(lock(self)?.token()?.present()?)
    }

    /// The token's signing or encryption certificate (5.2.15).
    pub fn certificate(&self, usage: KeyUsage) -> Res<TokenCertificate> {
        let (id, der) = lock(self)?.token()?.certificate(usage == KeyUsage::Sign)?;
        Ok(TokenCertificate {
            id: id.to_vec(),
            der,
        })
    }

    /// `GenerateKeyPair` (5.2.3).
    pub fn generate(&self, usage: KeyUsage) -> Res<GeneratedKey> {
        let (id, point) = lock(self)?.generate(usage)?;
        Ok(GeneratedKey {
            id: id.to_vec(),
            point: point.to_vec(),
        })
    }

    /// The compressed point of the key under `id`, if the store has it.
    pub fn public_point(&self, id: Vec<u8>) -> Res<Option<Vec<u8>>> {
        let id: KeyId = array(&id, "key id")?;
        Ok(lock(self)?.public_point(&id)?.map(|p| p.to_vec()))
    }

    /// Removes the key under `id`; an absent key is not an error.
    pub fn delete(&self, id: Vec<u8>) -> Res<()> {
        let id: KeyId = array(&id, "key id")?;
        Ok(lock(self)?.delete(&id)?)
    }

    /// Whether the token already holds a key or certificate of ours (`mail-sig`, `mail-enc`): a
    /// token prepared for an enrolment holds none (5.3.4).
    pub fn has_user_keys(&self) -> Res<bool> {
        Ok(lock(self)?.token()?.has_user_keys()?)
    }

    /// Keeps `value` under `name` in the encrypted file, beside the keys: the CA's code and `y`
    /// of an open enrolment (5.3.2). A file store only.
    pub fn put_secret(&self, name: Vec<u8>, value: Vec<u8>) -> Res<()> {
        let value = zeroize::Zeroizing::new(value);
        Ok(lock(self)?.soft_mut()?.put_secret(&name, &value)?)
    }

    /// The value under `name`, if any.
    pub fn secret(&self, name: Vec<u8>) -> Res<Option<Vec<u8>>> {
        Ok(lock(self)?.soft_mut()?.secret(&name)?.map(|v| v.to_vec()))
    }

    /// Removes the value under `name`; an absent one is not an error.
    pub fn delete_secret(&self, name: Vec<u8>) -> Res<()> {
        Ok(lock(self)?.soft_mut()?.delete_secret(&name)?)
    }

    /// `n` bytes of the randomness combiner of 5.7, at most 1 MiB.
    pub fn random(&self, n: u32) -> Res<Vec<u8>> {
        if n > 1 << 20 {
            return Err(FfiError::Argument(
                "at most 1 MiB of randomness per call".into(),
            ));
        }
        Ok(random::combined(&mut **lock(self)?, n as usize)?.to_vec())
    }
}

/// 32 random bytes from the host generator, for the salt of a new key store's `kdf.json`.
#[uniffi::export]
pub fn random_wrapping_key() -> Res<Vec<u8>> {
    let key: [u8; 32] = uapkic::drbg::random_array()?;
    Ok(key.to_vec())
}

/// PBKDF2 iterations and salt [`derive_wrapping_key`] accepts: a changed identity file can make
/// its key neither cheap to guess nor take minutes to derive.
const MIN_ITERATIONS: u32 = 100_000;
const MAX_ITERATIONS: u32 = 10_000_000;
const MIN_SALT: usize = 16;

/// The 32-byte wrapping key of a key store from its passphrase: PBKDF2-HMAC-Kupyna-256 over
/// `salt` with `iterations` (docs/implementation-notes.md).
#[uniffi::export]
pub fn derive_wrapping_key(passphrase: String, salt: Vec<u8>, iterations: u32) -> Res<Vec<u8>> {
    if salt.len() < MIN_SALT || !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(FfiError::Argument("weak key derivation parameters".into()));
    }
    Ok(uapkic::pbkdf::pbkdf2_kupyna256(&passphrase, &salt, iterations)?.to_vec())
}

const PROFILE_TAG_LABEL: &[u8] = b"MAIL-PROFILE-v1";

/// `Kalyna-CMAC(Kupyna-256(wrapping_key ‖ "MAIL-PROFILE-v1"), profile)`: the tag that binds an
/// identity file's profile (its `CA_root`, server and pin) to the wrapping key of its key store.
#[uniffi::export]
pub fn profile_tag(wrapping_key: Vec<u8>, profile: Vec<u8>) -> Res<Vec<u8>> {
    Ok(tag(wrapping_key, &profile)?.to_vec())
}

/// Whether `tag` is the profile's tag under `wrapping_key`, compared in constant time.
#[uniffi::export]
pub fn profile_tag_matches(wrapping_key: Vec<u8>, profile: Vec<u8>, tag: Vec<u8>) -> Res<bool> {
    let expected = self::tag(wrapping_key, &profile)?;
    Ok(<[u8; 32]>::try_from(tag.as_slice()).is_ok_and(|t| hash::tags_equal(&expected, &t)))
}

fn tag(wrapping_key: Vec<u8>, profile: &[u8]) -> Res<[u8; 32]> {
    let key = secret::<32>(wrapping_key, "wrapping key")?;
    let mac_key = kupyna256_concat(key.as_slice(), PROFILE_TAG_LABEL)?;
    Ok(uapkic::kalyna::cmac(&mac_key, profile)?)
}
