//! Sealing and opening the `EnvelopedData` of 5.6.2: the key path of 5.7 and 5.8 over the backend,
//! the content encryption of `EncryptedContentInfo`, and checks 1 and 2 of 5.8.1 on their own, for
//! the server, which has no key.

use der::asn1::{ObjectIdentifier, OctetString, SetOfVec};
use uapkic::dstu4145::{CompressedPoint, Curve257, FIELD_LEN};
use uapkic::kalyna;
use zeroize::Zeroizing;

use crate::asn1;
use crate::cms::kdf::UKM_LEN;
use crate::cms::{
    EncryptedContentInfo, EnvelopedData, KeyAgreeRecipientIdentifier, KeyAgreeRecipientInfo,
    OriginatorIdentifierOrKey, OriginatorPublicKey, RecipientEncryptedKey, RecipientInfo,
    RecipientKeyIdentifier,
};
use crate::error::{require, Error, Result};
use crate::keys::backend::KeyBackend;
use crate::keys::{point, random, KeyId, KEY_ID_LEN, WRAPPED_CEK_LEN};
use crate::pki::algs;
use crate::pki::cert::Certificate;
use crate::{WrappedCEK, CEK};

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
    /// `id-signedData` for a message and `id-data` for the enrolment challenge (5.3.5).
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
        let points: Vec<CompressedPoint> = recipients.iter().map(|r| r.point).collect();
        let (originator, wrapped) = backend.wrap_cek(&points, ukm, cek)?;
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
        let kari = KeyAgreeRecipientInfo {
            version: KARI_VERSION,
            originator: OriginatorIdentifierOrKey::OriginatorKey(OriginatorPublicKey {
                algorithm: algs::originator_key(),
                public_key: asn1::to_bit_string(&originator)?,
            }),
            ukm: Some(OctetString::new(ukm.as_slice())?),
            key_encryption_algorithm: algs::key_encryption()?,
            recipient_encrypted_keys,
        };

        let ciphertext = kalyna::cfb_encrypt(cek, iv, content)?;
        Ok(EnvelopedData {
            version: VERSION,
            recipient_infos: SetOfVec::try_from(vec![RecipientInfo::Kari(kari)])?,
            encrypted_content_info: EncryptedContentInfo {
                content_type,
                content_encryption_algorithm: algs::content_encryption(iv)?,
                encrypted_content: Some(OctetString::new(ciphertext)?),
            },
        })
    }

    /// [`EnvelopedData::seal`] under a fresh CEK, IV and UKM from the combined generator (5.7).
    pub fn seal_random(
        backend: &mut dyn KeyBackend,
        recipients: &[Recipient],
        content_type: ObjectIdentifier,
        content: &[u8],
    ) -> Result<EnvelopedData> {
        let cek: Zeroizing<CEK> = Zeroizing::new(random::combined_array(backend)?);
        let iv = random::combined_array(backend)?;
        let ukm = random::combined_array(backend)?;
        EnvelopedData::seal(backend, recipients, content_type, content, &cek, &iv, &ukm)
    }

    fn kari(&self) -> Result<&KeyAgreeRecipientInfo> {
        let RecipientInfo::Kari(kari) =
            asn1::single(self.recipient_infos.as_slice(), "recipientInfos count")?;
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

        let originator = kari.originator_key();
        algs::expect(
            &originator.algorithm,
            &algs::originator_key(),
            "originatorKey.algorithm",
        )?;
        asn1::from_bit_string::<FIELD_LEN>(&originator.public_key, "originatorKey.publicKey")?;
        kari.ukm()?;

        require(
            !kari.recipient_encrypted_keys.is_empty(),
            "recipientEncryptedKeys empty",
        )?;
        for rek in &kari.recipient_encrypted_keys {
            require(rek.ski().len() == KEY_ID_LEN, "rid length")?;
            require(
                rek.encrypted_key.as_bytes().len() == WRAPPED_CEK_LEN,
                "encryptedKey length",
            )?;
        }

        let eci = &self.encrypted_content_info;
        require(
            eci.content_type == content_type,
            "encryptedContentInfo.contentType",
        )?;
        algs::content_encryption_iv(&eci.content_encryption_algorithm)?;
        eci.ciphertext()?;
        Ok(())
    }

    /// The sender's ephemeral point `E`, validated (check 2 of 5.8.1).
    pub fn originator(&self, curve: &Curve257) -> Result<CompressedPoint> {
        let key = &self.kari()?.originator_key().public_key;
        let e = asn1::from_bit_string(key, "originatorKey.publicKey")?;
        point::validate(curve, &e)?;
        Ok(e)
    }

    /// The SKI of every recipient entry, in order.
    pub fn recipients(&self) -> Result<Vec<&[u8]>> {
        Ok(self
            .kari()?
            .recipient_encrypted_keys
            .iter()
            .map(RecipientEncryptedKey::ski)
            .collect())
    }

    /// Check 2 of 5.8.1: the wrapped CEK of the entry whose `rid` is `own_key`.
    fn own_entry(&self, own_key: &KeyId) -> Result<WrappedCEK> {
        let own = self
            .kari()?
            .recipient_encrypted_keys
            .iter()
            .find(|rek| rek.ski() == own_key)
            .ok_or(Error::NotARecipient)?;
        asn1::fixed(&own.encrypted_key, "encryptedKey length")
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
        let originator = self.originator(curve)?;
        let wrapped = self.own_entry(own_key)?;
        let ukm = self.kari()?.ukm()?;
        let eci = &self.encrypted_content_info;
        let iv = algs::content_encryption_iv(&eci.content_encryption_algorithm)?;
        let cek = Zeroizing::new(backend.unwrap_cek(own_key, &originator, &ukm, &wrapped)?);
        Ok(kalyna::cfb_decrypt(
            &cek,
            &iv,
            eci.ciphertext()?.as_bytes(),
        )?)
    }
}
