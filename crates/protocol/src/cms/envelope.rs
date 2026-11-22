//! Sealing and opening the `EnvelopedData` of 5.6.2: the key path of 5.7 and 5.8 over the backend,
//! the content encryption of `EncryptedContentInfo`, and checks 1 and 2 of 5.8.1 on their own, for
//! the server, which has no key.

use crate::keys::backend::KeyBackend;
use crate::keys::point;
use crate::{WrappedCEK, CEK};
use der::asn1::{ObjectIdentifier, OctetString, SetOfVec};
use uapkic::dstu4145::{CompressedPoint, Curve257};
use uapkic::kalyna;
use zeroize::Zeroizing;

use crate::cms::kdf::{SharedInfo, UKM_LEN};
use crate::cms::{
    EncryptedContentInfo, EnvelopedData, KeyAgreeRecipientIdentifier, KeyAgreeRecipientInfo,
    OriginatorIdentifierOrKey, OriginatorPublicKey, RecipientEncryptedKey, RecipientInfo,
    RecipientKeyIdentifier,
};
use crate::error::{require, Error, Result};
use crate::keys::{self, KeyId};
use crate::pki::algs;
use crate::pki::cert::Certificate;

pub const VERSION: u8 = 2;
pub const KARI_VERSION: u8 = 3;

/// A recipient of a message: the SKI of its `Cert_enc` and the point inside, which must have passed
/// validation (5.11), as [`crate::pki::cert::Certificate::validate_user`] does.
pub struct Recipient {
    pub ski: KeyId,
    pub point: CompressedPoint,
}

impl Recipient {
    /// From a validated `Cert_enc`.
    pub fn of(cert_enc: &Certificate) -> Result<Recipient> {
        Ok(Recipient {
            ski: cert_enc.ski()?,
            point: cert_enc.point()?,
        })
    }
}

impl EnvelopedData {
    /// The sender's key path of 5.7: one ephemeral key, one KEK and one wrapped CEK per recipient,
    /// the content encrypted under `cek` and `iv`. `recipients` keep their order in
    /// `recipientEncryptedKeys`; their points must have passed validation (5.11). `content_type` is
    /// `id-signedData` for a message and `id-data` for the proof of possession (5.3.1).
    pub fn seal(
        backend: &mut dyn KeyBackend,
        recipients: &[Recipient],
        content_type: ObjectIdentifier,
        content: &[u8],
        cek: &CEK,
        iv: &[u8; 32],
        ukm: &[u8; UKM_LEN],
    ) -> Result<EnvelopedData> {
        require(!recipients.is_empty(), "recipients empty")?;
        let shared_info = SharedInfo::der(Some(ukm))?;
        let points: Vec<CompressedPoint> = recipients.iter().map(|r| r.point).collect();
        let (originator, wrapped) = backend.wrap_cek(&points, &shared_info, cek)?;
        require(
            wrapped.len() == recipients.len(),
            "one wrapped CEK per recipient",
        )?;
        let recipient_encrypted_keys = recipients
            .iter()
            .zip(wrapped.iter())
            .map(|(r, w)| {
                Ok(RecipientEncryptedKey {
                    rid: KeyAgreeRecipientIdentifier::RKeyId(RecipientKeyIdentifier {
                        subject_key_identifier: OctetString::new(r.ski.as_slice())?,
                    }),
                    encrypted_key: OctetString::new(w.as_slice())?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut recipient_infos = SetOfVec::new();
        recipient_infos.insert(RecipientInfo::Kari(KeyAgreeRecipientInfo {
            version: KARI_VERSION,
            originator: OriginatorIdentifierOrKey::OriginatorKey(OriginatorPublicKey {
                algorithm: algs::originator_key(),
                public_key: keys::subject_public_key(&originator)?,
            }),
            ukm: Some(OctetString::new(ukm.as_slice())?),
            key_encryption_algorithm: algs::key_encryption()?,
            recipient_encrypted_keys,
        }))?;
        let ciphertext = kalyna::cfb_encrypt(cek, iv, content)?;
        Ok(EnvelopedData {
            version: VERSION,
            recipient_infos,
            encrypted_content_info: EncryptedContentInfo {
                content_type,
                content_encryption_algorithm: algs::content_encryption(iv)?,
                encrypted_content: Some(OctetString::new(ciphertext)?),
            },
        })
    }

    fn kari(&self) -> Result<&KeyAgreeRecipientInfo> {
        require(self.recipient_infos.len() == 1, "recipientInfos count")?;
        let RecipientInfo::Kari(kari) = &self.recipient_infos.as_slice()[0];
        Ok(kari)
    }

    /// Check 1 of 5.8.1 on the envelope: the fixed values and algorithms of 5.6.2, the UKM of its
    /// length, every `rid` an `rKeyId` with an SKI, every `encryptedKey` of the wrapped length, the
    /// content type expected, and the content present.
    pub fn check(&self, content_type: ObjectIdentifier) -> Result<()> {
        require(self.version == VERSION, "EnvelopedData.version")?;
        let kari = self.kari()?;
        require(
            kari.version == KARI_VERSION,
            "KeyAgreeRecipientInfo.version",
        )?;
        algs::expect(
            &kari.key_encryption_algorithm,
            &algs::key_encryption()?,
            "keyEncryptionAlgorithm",
        )?;
        let OriginatorIdentifierOrKey::OriginatorKey(ok) = &kari.originator;
        algs::expect(
            &ok.algorithm,
            &algs::originator_key(),
            "originatorKey.algorithm",
        )?;
        keys::point_from_bit_string(&ok.public_key)?;
        let ukm = kari.ukm.as_ref().ok_or(Error::Profile("ukm absent"))?;
        require(ukm.as_bytes().len() == UKM_LEN, "ukm length")?;
        require(
            !kari.recipient_encrypted_keys.is_empty(),
            "recipientEncryptedKeys empty",
        )?;
        for rek in &kari.recipient_encrypted_keys {
            let KeyAgreeRecipientIdentifier::RKeyId(rid) = &rek.rid;
            require(
                rid.subject_key_identifier.as_bytes().len() == std::mem::size_of::<KeyId>(),
                "rid length",
            )?;
            require(
                rek.encrypted_key.as_bytes().len() == crate::WRAPPED_CEK_LEN,
                "encryptedKey length",
            )?;
        }
        let eci = &self.encrypted_content_info;
        require(
            eci.content_type == content_type,
            "encryptedContentInfo.contentType",
        )?;
        algs::content_encryption_iv(&eci.content_encryption_algorithm)?;
        require(eci.encrypted_content.is_some(), "encryptedContent absent")
    }

    /// The sender's ephemeral point `E`, validated (check 2 of 5.8.1).
    pub fn originator(&self, curve: &Curve257) -> Result<CompressedPoint> {
        let OriginatorIdentifierOrKey::OriginatorKey(ok) = &self.kari()?.originator;
        let e = keys::point_from_bit_string(&ok.public_key)?;
        point::validate(curve, &e)?;
        Ok(e)
    }

    /// The SKI of every recipient entry, in order.
    pub fn recipients(&self) -> Result<Vec<&[u8]>> {
        Ok(self
            .kari()?
            .recipient_encrypted_keys
            .iter()
            .map(|rek| {
                let KeyAgreeRecipientIdentifier::RKeyId(rid) = &rek.rid;
                rid.subject_key_identifier.as_bytes()
            })
            .collect())
    }

    /// Check 2 of 5.8.1: the wrapped CEK of the entry whose `rid` is `own_key`.
    fn own_entry(&self, own_key: &KeyId) -> Result<WrappedCEK> {
        let own = self
            .kari()?
            .recipient_encrypted_keys
            .iter()
            .find(|rek| {
                let KeyAgreeRecipientIdentifier::RKeyId(rid) = &rek.rid;
                rid.subject_key_identifier.as_bytes() == own_key
            })
            .ok_or(Error::NotARecipient)?;
        keys::fixed(&own.encrypted_key, "encryptedKey length")
    }

    /// The recipient's key path of 5.8, checks 1 to 3 of 5.8.1: [`EnvelopedData::check`] for
    /// `content_type`, own `rid` present, `E` valid, KEK derived with the key under `own_key` and
    /// the CEK unwrapped, the content decrypted. Returns the content; the CEK is wiped before
    /// returning.
    pub fn open(
        &self,
        backend: &mut dyn KeyBackend,
        curve: &Curve257,
        own_key: &KeyId,
        content_type: ObjectIdentifier,
    ) -> Result<Vec<u8>> {
        self.check(content_type)?;
        let kari = self.kari()?;
        let originator = self.originator(curve)?;
        let wrapped = self.own_entry(own_key)?;
        let ukm: [u8; UKM_LEN] = keys::fixed(
            kari.ukm.as_ref().ok_or(Error::Profile("ukm absent"))?,
            "ukm length",
        )?;
        let eci = &self.encrypted_content_info;
        let iv = algs::content_encryption_iv(&eci.content_encryption_algorithm)?;
        let ciphertext = eci
            .encrypted_content
            .as_ref()
            .ok_or(Error::Profile("encryptedContent absent"))?;
        let shared_info = SharedInfo::der(Some(&ukm))?;
        let cek =
            Zeroizing::new(backend.unwrap_cek(own_key, &originator, &shared_info, &wrapped)?);
        Ok(kalyna::cfb_decrypt(&cek, &iv, ciphertext.as_bytes())?)
    }
}
