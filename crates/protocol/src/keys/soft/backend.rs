//! Software key backend for local mode. It holds nothing but the curve context and the
//! [`SecretStore`] the embedding app or server provides. A stored record is the bare 32-byte scalar
//! under the key's SKI; it is read on every use and wiped afterwards. Ephemeral keys and KEKs exist
//! only inside `wrap_cek` and `unwrap_cek`.

use zeroize::Zeroizing;

use super::storage::SecretStore;
use crate::cms::kdf::{self, SharedInfo, UKM_LEN};
use crate::error::{Error, Result};
use crate::keys::backend::{KeyBackend, KeyUsage};
use crate::{key_id, KeyId, WrappedCEK, CEK, KEK};
use uapkic::dstu4145::{CompressedPoint, Curve257, PrivateKey, Signature, SCALAR_LEN};
use uapkic::{drbg, wrap};

pub struct SoftBackend {
    curve: Curve257,
    store: Box<dyn SecretStore>,
}

impl SoftBackend {
    pub fn new(store: Box<dyn SecretStore>) -> Result<SoftBackend> {
        Ok(SoftBackend {
            curve: Curve257::new()?,
            store,
        })
    }

    /// Keeps an application secret under `name`, beside the keys but in its own namespace, so no
    /// name can reach a key record.
    pub fn put_secret(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        self.store.save(&secret_id(name)?, value)
    }

    /// The application secret under `name`, if any.
    pub fn secret(&self, name: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.store.load(&secret_id(name)?)
    }

    /// Removes the application secret under `name`; an absent one is not an error.
    pub fn delete_secret(&mut self, name: &[u8]) -> Result<()> {
        self.store.delete(&secret_id(name)?)
    }

    /// Loads the scalar of the key under `id`.
    fn load(&self, id: &KeyId) -> Result<Option<Zeroizing<PrivateKey>>> {
        let Some(record) = self.store.load(id)? else {
            return Ok(None);
        };
        if record.len() != SCALAR_LEN {
            return Ok(None);
        }
        let mut d = Zeroizing::new([0u8; SCALAR_LEN]);
        d.copy_from_slice(&record);
        Ok(Some(d))
    }

    fn scalar(&self, id: &KeyId) -> Result<Zeroizing<PrivateKey>> {
        self.load(id)?.ok_or(Error::UnknownKey)
    }

    /// The compressed public point of the scalar `d`.
    fn point_of(&self, d: &PrivateKey) -> Result<CompressedPoint> {
        Ok(self.curve.compress(&self.curve.public_key(d)?)?)
    }

    /// Cofactor DH with `peer`, then the KDF of 5.9 over the `SharedInfo` of `ukm`.
    fn kek(
        &self,
        d: &PrivateKey,
        peer: &CompressedPoint,
        ukm: &[u8; UKM_LEN],
    ) -> Result<Zeroizing<KEK>> {
        let peer = self.curve.decompress(peer)?;
        let z = Zeroizing::new(self.curve.ecdh_cofactor(d, &peer)?);
        Ok(Zeroizing::new(kdf::kek(&z, &SharedInfo::der(Some(ukm))?)?))
    }
}

/// The store id of an application secret: `s:` and the Kupyna-256 hash of the name, 34 bytes, so
/// that it can never be a key record's id, the bare 32-byte SKI, in either direction.
fn secret_id(name: &[u8]) -> Result<Vec<u8>> {
    let mut id = b"s:".to_vec();
    id.extend_from_slice(&uapkic::hash::kupyna256(name)?);
    Ok(id)
}

impl KeyBackend for SoftBackend {
    fn generate(&mut self, _usage: KeyUsage) -> Result<(KeyId, CompressedPoint)> {
        let d = Zeroizing::new(self.curve.generate_private_key()?);
        let point = self.point_of(&d)?;
        let id = key_id(&point)?;
        self.store.save(&id, d.as_slice())?;
        Ok((id, point))
    }

    fn public_point(&self, id: &KeyId) -> Result<Option<CompressedPoint>> {
        self.load(id)?.map(|d| self.point_of(&d)).transpose()
    }

    fn delete(&mut self, id: &KeyId) -> Result<()> {
        self.store.delete(id)
    }

    fn sign(&mut self, id: &KeyId, digest: &[u8; 32]) -> Result<Signature> {
        let d = self.scalar(id)?;
        Ok(self.curve.sign(&d, digest)?)
    }

    fn wrap_cek(
        &mut self,
        recipients: &[CompressedPoint],
        ukm: &[u8; UKM_LEN],
        cek: &CEK,
    ) -> Result<(CompressedPoint, Vec<WrappedCEK>)> {
        let e = Zeroizing::new(self.curve.generate_private_key()?);
        let originator = self.point_of(&e)?;
        let mut wrapped = Vec::with_capacity(recipients.len());
        for peer in recipients {
            let kek = self.kek(&e, peer, ukm)?;
            wrapped.push(wrap::wrap_cek(&kek, cek)?);
        }
        Ok((originator, wrapped))
    }

    fn unwrap_cek(
        &mut self,
        id: &KeyId,
        originator: &CompressedPoint,
        ukm: &[u8; UKM_LEN],
        wrapped: &[u8],
    ) -> Result<CEK> {
        let d = self.scalar(id)?;
        let kek = self.kek(&d, originator, ukm)?;
        Ok(wrap::unwrap_cek(&kek, wrapped)?)
    }

    fn random(&mut self, n: usize) -> Result<Vec<u8>> {
        Ok(drbg::random(n)?)
    }
}
