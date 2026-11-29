use crate::error::{Error, Result};
use crate::keys::backend::{KeyBackend, KeyUsage};
use crate::keys::point_from_bytes;
use crate::keys::token::cryptoki::{
    ECDH1DeriveParams, CKD_KUPYNA256_KDF, CKK_DSTU4145, CKK_KALYNA_BLOCK256, CKM_DSTU4145,
    CKM_DSTU4145_ECDH_COFACTOR_DERIVE, CKM_DSTU4145_KEY_PAIR_GEN, CKM_KALYNA_WRAP,
};
use crate::pki::algs::DSTU4145_CURVE_M257_PB;
use crate::{key_id, KeyId, WrappedCEK, CEK};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::vendor_defined::VendorDefinedMechanism;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use der::Encode;
use uapkic::dstu4145::{CompressedPoint, Signature};

// Constants (key labels)
const LABEL_SIG: &str = "mail-sig";
const LABEL_ENC: &str = "mail-enc";

pub struct TokenBackend {
    path: String,
    user_pin: String,
}

impl TokenBackend {
    pub fn new(path: String, user_pin: String) -> Result<TokenBackend> {
        Ok(TokenBackend { path, user_pin })
    }

    pub fn token_init(
        path: String,
        so_old_pin: String,
        so_new_pin: String,
        user_new_pin: String,
    ) -> Result<()> {
        let pkcs11 = Pkcs11::new(path)?;
        pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;

        let slots = pkcs11.get_slots_with_token()?;
        if slots.len() != 1 {
            return Err(Error::Storage("invalid number of slots".to_string()));
        }

        let so_old_pin = AuthPin::new(so_old_pin.into());
        let so_new_pin = AuthPin::new(so_new_pin.into());
        let user_new_pin = AuthPin::new(user_new_pin.into());

        // should wipe all data on the token
        // pkcs11.init_token(slots[0], &so_old_pin, "")?;

        // Resets pin codes
        let session = pkcs11.open_rw_session(slots[0])?;
        session.login(UserType::So, Some(&so_old_pin))?;
        session.set_pin(&so_old_pin, &so_new_pin)?; // set for current user (So)
        session.init_pin(&user_new_pin)?; // set for CKU_USER

        Ok(())
    }

    pub fn token_wipe(path: String, so_pin: String) -> Result<()> {
        let pkcs11 = Pkcs11::new(path)?;
        pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;

        let slots = pkcs11.get_slots_with_token()?;
        if slots.len() != 1 {
            return Err(Error::Storage("invalid number of slots".to_string()));
        }

        let so_pin = AuthPin::new(so_pin.into());

        // should wipe all data on the token
        pkcs11.init_token(slots[0], &so_pin, "")?;

        Ok(())
    }

    fn open_session(&self) -> Result<Session> {
        let pkcs11 = Pkcs11::new(self.path.clone())?;
        pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;

        let slots = pkcs11.get_slots_with_token()?;
        if slots.len() != 1 {
            return Err(Error::Storage("invalid number of slots".to_string()));
        }

        let session = pkcs11.open_rw_session(slots[0])?;
        session.login(
            UserType::User,
            Some(&AuthPin::new(self.user_pin.clone().into())),
        )?;
        Ok(session)
    }

    fn get_pubkey_by_object(session: &Session, object: ObjectHandle) -> Result<CompressedPoint> {
        point_from_bytes(Self::get_value_by_object(session, object)?.as_slice())
    }

    fn get_value_by_object(session: &Session, object: ObjectHandle) -> Result<Vec<u8>> {
        let values = session.get_attributes(object, &[AttributeType::Value])?;

        let Some(Attribute::Value(point_bytes)) = values.into_iter().next() else {
            return Err(Error::Storage("invalid public key".to_string()));
        };

        Ok(point_bytes)
    }

    fn import_cek(session: &Session, cek: &CEK) -> Result<ObjectHandle> {
        let cek_template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_KALYNA_BLOCK256)?),
            Attribute::Token(false),
            Attribute::Value(cek.to_vec()),
            Attribute::Sensitive(false),
            Attribute::Extractable(true),
            Attribute::Encrypt(false),
            Attribute::Decrypt(false),
        ];

        let object = session.create_object(&cek_template)?;
        Ok(object)
    }

    fn derive_kek(
        session: &Session,
        private: ObjectHandle,
        shared_info_der: &[u8],
        point: &CompressedPoint,
        is_wrap: bool,
    ) -> Result<ObjectHandle> {
        let kek_template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_KALYNA_BLOCK256)?),
            Attribute::ValueLen(32.into()),
            Attribute::Token(false),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Wrap(is_wrap),
            Attribute::Unwrap(!is_wrap),
            Attribute::Encrypt(false),
            Attribute::Decrypt(false),
        ];

        let ecdh_params =
            ECDH1DeriveParams::new(CKD_KUPYNA256_KDF, shared_info_der, point.as_slice());

        let ecdh_mech = Mechanism::VendorDefined(VendorDefinedMechanism::new::<ECDH1DeriveParams>(
            MechanismType::new_vendor_defined(CKM_DSTU4145_ECDH_COFACTOR_DERIVE)?,
            Some(&ecdh_params),
        ));

        let kek = session.derive_key(&ecdh_mech, private, &kek_template)?;

        Ok(kek)
    }
}

impl KeyBackend for TokenBackend {
    fn generate(&mut self, usage: KeyUsage) -> Result<(KeyId, CompressedPoint)> {
        let session = self.open_session()?;

        let (is_sig, is_enc, label) = if usage == KeyUsage::Sign {
            (true, false, LABEL_SIG)
        } else {
            (false, true, LABEL_ENC)
        };

        let pub_key_template = vec![
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_DSTU4145)?),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::EcParams(DSTU4145_CURVE_M257_PB.to_der()?),
            Attribute::Verify(is_sig),
            Attribute::Derive(false),
            Attribute::Encrypt(false),
            Attribute::Wrap(false),
            Attribute::Label(label.into()),
        ];

        let priv_key_template = vec![
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_DSTU4145)?),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(is_sig),
            Attribute::Derive(is_enc),
            Attribute::Decrypt(false),
            Attribute::Unwrap(false),
            Attribute::Label(label.into()),
        ];

        let (public, private) = session.generate_key_pair(
            &Mechanism::VendorDefined(VendorDefinedMechanism::new::<()>(
                MechanismType::new_vendor_defined(CKM_DSTU4145_KEY_PAIR_GEN)?,
                None,
            )),
            &pub_key_template,
            &priv_key_template,
        )?;

        let compressed = Self::get_pubkey_by_object(&session, public)?;
        let ski = key_id(&compressed)?;

        session.update_attributes(public, &[Attribute::Id(ski.as_slice().to_vec())])?;

        session.update_attributes(private, &[Attribute::Id(ski.as_slice().to_vec())])?;

        Ok((ski, compressed))
    }

    fn public_point(&self, id: &KeyId) -> Result<Option<CompressedPoint>> {
        let session = self.open_session()?;

        let objects = session.find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Id(id.to_vec()),
        ])?;

        if objects.is_empty() {
            return Ok(None);
        }

        let compressed = Self::get_pubkey_by_object(&session, objects[0])?;
        Ok(Some(compressed))
    }

    fn delete(&mut self, id: &KeyId) -> Result<()> {
        let session = self.open_session()?;

        let objects =
            session.find_objects(&[Attribute::Token(true), Attribute::Id(id.to_vec())])?;

        for object in objects {
            session.destroy_object(object)?;
        }

        Ok(())
    }

    fn sign(&mut self, id: &KeyId, digest: &[u8; 32]) -> Result<Signature> {
        let session = self.open_session()?;

        let objects = session.find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_DSTU4145)?),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Id(id.to_vec()),
        ])?;

        if objects.is_empty() {
            return Err(Error::Storage("unknown key_id".to_string()));
        }

        let signature = session.sign(
            &Mechanism::VendorDefined(VendorDefinedMechanism::new::<()>(
                MechanismType::new_vendor_defined(CKM_DSTU4145)?,
                None,
            )),
            objects[0],
            digest,
        )?;

        signature
            .try_into()
            .map_err(|_| Error::Profile("invalid signature size"))
    }

    fn wrap_cek(
        &mut self,
        recipients: &[CompressedPoint],
        shared_info_der: &[u8],
        cek: &CEK,
    ) -> Result<(CompressedPoint, Vec<WrappedCEK>)> {
        let session = self.open_session()?;

        let cek_obj = Self::import_cek(&session, cek)?;

        let pub_key_template = vec![
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_DSTU4145)?),
            Attribute::Token(false),
            Attribute::EcParams(DSTU4145_CURVE_M257_PB.to_der()?),
            Attribute::Verify(false),
            Attribute::Derive(false),
        ];

        let priv_key_template = vec![
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_DSTU4145)?),
            Attribute::Token(false),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(false),
            Attribute::Derive(true),
        ];

        let (e_pub_obj, e_prv_obj) = session.generate_key_pair(
            &Mechanism::VendorDefined(VendorDefinedMechanism::new::<()>(
                MechanismType::new_vendor_defined(CKM_DSTU4145_KEY_PAIR_GEN)?,
                None,
            )),
            &pub_key_template,
            &priv_key_template,
        )?;

        let originator = Self::get_pubkey_by_object(&session, e_pub_obj)?;
        let mut wrapped: Vec<[u8; 96]> = Vec::with_capacity(recipients.len());

        for peer in recipients {
            let kek_obj = Self::derive_kek(&session, e_prv_obj, shared_info_der, peer, true)?;

            let wrap = session.wrap_key(
                &Mechanism::VendorDefined(VendorDefinedMechanism::new::<()>(
                    MechanismType::new_vendor_defined(CKM_KALYNA_WRAP)?,
                    None,
                )),
                kek_obj,
                cek_obj,
            )?;

            wrapped.push(
                wrap.try_into()
                    .map_err(|_| Error::Profile("invalid wrapped CEK size"))?,
            );
        }

        Ok((originator, wrapped))
    }

    fn unwrap_cek(
        &mut self,
        id: &KeyId,
        originator: &CompressedPoint,
        shared_info_der: &[u8],
        wrapped: &[u8],
    ) -> Result<CEK> {
        let session = self.open_session()?;

        let objects = session.find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_DSTU4145)?),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(false),
            Attribute::Derive(true),
            Attribute::Decrypt(false),
            Attribute::Unwrap(false),
            Attribute::Id(id.to_vec()),
        ])?;

        if objects.is_empty() {
            return Err(Error::Storage("unknown key_id".to_string()));
        }

        let kek_obj = Self::derive_kek(&session, objects[0], shared_info_der, originator, false)?;

        let cek_template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::new_vendor_defined(CKK_KALYNA_BLOCK256)?),
            Attribute::Token(false),
            Attribute::Sensitive(false),
            Attribute::Extractable(true),
            Attribute::Encrypt(false),
            Attribute::Decrypt(false),
        ];

        let cek_obj = session.unwrap_key(
            &Mechanism::VendorDefined(VendorDefinedMechanism::new::<()>(
                MechanismType::new_vendor_defined(CKM_KALYNA_WRAP)?,
                None,
            )),
            kek_obj,
            wrapped,
            &cek_template,
        )?;

        let cek = Self::get_value_by_object(&session, cek_obj)?;

        cek.try_into()
            .map_err(|_| Error::Profile("invalid CEK size"))
    }

    fn random(&mut self, n: usize) -> Result<Vec<u8>> {
        let session = self.open_session()?;
        let res = session.generate_random_vec(n as u32)?;
        Ok(res)
    }
}
