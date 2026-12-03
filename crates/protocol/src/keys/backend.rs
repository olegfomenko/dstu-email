//! The operations a key holder performs, after `docs/spec_v0.1.md` 5.2, as plain functions on key
//! identifiers and bytes. Nothing is held between calls on either side: a persistent key is
//! addressed by its [`KeyId`], the SKI of its public point (4.3, the token's `CKA_ID`), and the
//! per-message objects of 5.7 and 5.8 (ephemeral key, KEK) are created, used and wiped inside the
//! call that needs them. Private material never crosses the trait.
//!
//! The trait carries no permission model. The caller names the signing key or the key-agreement key
//! by identifier; a token enforces its own attributes on top of that, the software backend enforces
//! nothing.
//!
//! [`crate::keys::soft::SoftBackend`] implements it in software,
//! [`crate::keys::token::backend::TokenBackend`] on a DIAMOND 2000 token.

use uapkic::dstu4145::{CompressedPoint, Signature};

use crate::cms::kdf::UKM_LEN;
use crate::error::Result;
use crate::keys::{KeyId, WrappedCEK, CEK};

/// What a key pair is generated for (5.2.3). A token sets `CKA_SIGN` or `CKA_DERIVE` on the new
/// key; the software backend does not record it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
pub enum KeyUsage {
    Sign,
    Derive,
}

pub trait KeyBackend {
    /// Generates a persistent key pair for `usage` and returns its identifier and public point
    /// (`GenerateKeyPair` and the `CKA_ID` step, 5.2.3).
    fn generate(&mut self, usage: KeyUsage) -> Result<(KeyId, CompressedPoint)>;

    /// Compressed public point of the key under `id`, or `None` if there is none (`FindKey` +
    /// `PublicPoint`, 5.2.5, 5.2.6).
    fn public_point(&self, id: &KeyId) -> Result<Option<CompressedPoint>>;

    /// Removes the key under `id`; an absent id is not an error (`Destroy`, 5.2.7).
    fn delete(&mut self, id: &KeyId) -> Result<()>;

    /// DSTU 4145 signature of a 32-byte digest with the key under `id` (`Sign`, 5.2.8).
    fn sign(&mut self, id: &KeyId, digest: &[u8; 32]) -> Result<Signature>;

    /// The sender's key path of 5.7: one ephemeral key pair, then for every recipient the cofactor
    /// DH, the KDF of 5.9 over the `SharedInfo` of `ukm` and `Dstu7624Wrap` of `cek`. Returns the
    /// ephemeral public point for `originatorKey` and one wrapped CEK per recipient, in order.
    /// Every `recipients[i]` must already have passed [`crate::keys::point::validate`]. The
    /// ephemeral key and the KEKs are wiped before returning.
    fn wrap_cek(
        &mut self,
        recipients: &[CompressedPoint],
        ukm: &[u8; UKM_LEN],
        cek: &CEK,
    ) -> Result<(CompressedPoint, Vec<WrappedCEK>)>;

    /// The recipient's key path of 5.8: cofactor DH between the key under `id` and the sender's
    /// ephemeral point, the KDF of 5.9 over the `SharedInfo` of `ukm`, then unwrap with the CMAC
    /// check. `originator` must already have passed [`crate::keys::point::validate`].
    fn unwrap_cek(
        &mut self,
        id: &KeyId,
        originator: &CompressedPoint,
        ukm: &[u8; UKM_LEN],
        wrapped: &[u8],
    ) -> Result<CEK>;

    /// `n` random bytes from the backend's generator (`Random`, 5.2.10).
    fn random(&mut self, n: usize) -> Result<Vec<u8>>;
}
