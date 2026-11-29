//! [`KeyBackend`] on a DIAMOND 2000 token through the vendor's PKCS #11 library
//! (`docs/spec_v0.1.md` 5.2). Every call opens its own logged-in session and closes it on return,
//! so session objects (ephemeral keys, KEKs, CEKs) never outlive the call.

use crate::error::{Error, Result};
use crate::keys::backend::{KeyBackend, KeyUsage};
use crate::keys::point_from_bytes;
use crate::keys::token::cryptoki::{
    ECDH1DeriveParams, Library, CKD_KUPYNA256_KDF, CKK_DSTU4145, CKK_KALYNA_BLOCK256, CKM_DSTU4145,
    CKM_DSTU4145_ECDH_COFACTOR_DERIVE, CKM_DSTU4145_KEY_PAIR_GEN, CKM_KALYNA_WRAP,
};
use crate::pki::algs::DSTU4145_CURVE_M257_PB;
use crate::pki::cert::{Certificate, Kind};
use crate::{key_id, KeyId, WrappedCEK, CEK};
use cryptoki::mechanism::vendor_defined::VendorDefinedMechanism;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{
    Attribute, AttributeType, CertificateType, KeyType, ObjectClass, ObjectHandle,
};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use der::asn1::OctetString;
use der::{Decode, Encode};
use uapkic::dstu4145::{CompressedPoint, Curve257, Signature};

// Constants (key, cert and data labels)
const LABEL_SIG: &str = "mail-sig";
const LABEL_ENC: &str = "mail-enc";
const LABEL_CA: &str = "mail-ca";
const LABEL_SERVER: &str = "mail-server";
const APPLICATION: &str = "ua-messenger";

/// The token in the only slot with a token, used with the user PIN.
pub struct TokenBackend {
    library: Library,
    user_pin: AuthPin,
}

impl TokenBackend {
    /// Loads the library at `path` and logs in once with `user_pin`, so that a wrong PIN fails here
    /// and not in every later call, each of which would use up one of the token's PIN attempts.
    pub fn new(path: String, user_pin: String) -> Result<TokenBackend> {
        let library = Library::load(path)?;
        let tb = TokenBackend {
            library,
            user_pin: AuthPin::new(user_pin.into()),
        };
        // Check connection and login
        tb.open_session()?;
        Ok(tb)
    }

    /// Prepares a token for enrolment as the security officer (5.3.2): replaces the SO PIN, sets
    /// the user PIN, which also wipes the user's objects, then stores the trusted CA certificate
    /// and the server details. The manufacturer initialized the SO account once for the token's
    /// life, so `C_InitToken` is not used. Any failure of enrolment is handled by running this
    /// again from the start; once `set_pin` has succeeded, `so_old_pin` of that run is the new
    /// SO PIN.
    pub fn token_init(
        path: String,
        so_old_pin: String,
        so_new_pin: String,
        user_new_pin: String,
        ca_root: &[u8],
        server_data: &[u8],
    ) -> Result<()> {
        let library = Library::load(path)?;

        let slots = library.0.get_slots_with_token()?;
        if slots.len() != 1 {
            return Err(Error::Storage("invalid number of slots".to_string()));
        }

        let so_old_pin = AuthPin::new(so_old_pin.into());
        let so_new_pin = AuthPin::new(so_new_pin.into());
        let user_new_pin = AuthPin::new(user_new_pin.into());

        // Resets pin codes
        let session = library.0.open_rw_session(slots[0])?;
        session.login(UserType::So, Some(&so_old_pin))?;
        session.set_pin(&so_old_pin, &so_new_pin)?; // set for current user (So)
        session.init_pin(&user_new_pin)?; // new user PIN + wipe of all user objects

        // Bind token to CA certificate
        let ca = Certificate::from_der(ca_root)?;

        if ca.inspect(&Curve257::new()?)? != Kind::Ca {
            return Err(Error::Storage("not a CA certificate".to_string()));
        }

        session.create_object(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Trusted(true), // only the security officer may set this
            Attribute::Modifiable(false),
            Attribute::Id(ca.ski()?.to_vec()),
            Attribute::Label(LABEL_CA.into()),
            Attribute::Subject(ca.tbs_certificate.subject.to_der()?),
            Attribute::Value(ca_root.to_vec()),
        ])?;

        // Bind token to server details
        session.create_object(&[
            Attribute::Class(ObjectClass::DATA),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Application(APPLICATION.into()),
            Attribute::Label(LABEL_SERVER.into()),
            Attribute::Value(server_data.to_vec()),
        ])?;

        Ok(())
    }

    /// A read-write session on the only token present, logged in as the user.
    fn open_session(&self) -> Result<Session> {
        let slots = self.library.0.get_slots_with_token()?;
        if slots.len() != 1 {
            return Err(Error::Storage("invalid number of slots".to_string()));
        }

        let session = self.library.0.open_rw_session(slots[0])?;
        session.login(UserType::User, Some(&self.user_pin))?;
        Ok(session)
    }

    /// Stores a user certificate issued for this token (5.2.14). Its `CKA_ID` (the SKI), label and
    /// the other attributes all come from the DER, so they cannot disagree with the certificate.
    pub fn store_certificate(&self, cert: &[u8]) -> Result<()> {
        let session = self.open_session()?;

        let certificate = Certificate::from_der(cert)?;

        let label = match certificate.inspect(&Curve257::new()?)? {
            Kind::UserSig => LABEL_SIG,
            Kind::UserEnc => LABEL_ENC,
            Kind::Ca => return Err(Error::Profile("not a user certificate")),
        };
        let id = certificate.ski()?;
        let tbs = certificate.tbs_certificate;

        let cert_template = vec![
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Id(id.to_vec()),
            Attribute::Label(label.into()),
            Attribute::Subject(tbs.subject.to_der()?),
            Attribute::Issuer(tbs.issuer.to_der()?),
            Attribute::SerialNumber(tbs.serial_number.to_der()?),
            Attribute::Value(cert.into()),
        ];

        session.create_object(&cert_template)?;

        Ok(())
    }

    /// The CA certificate (DER) and the server details (the bytes given) that `token_init` stored.
    /// Only a certificate the security officer marked trusted counts as the CA certificate.
    pub fn info(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let session = self.open_session()?;

        let ca = session.find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::Label(LABEL_CA.into()),
            Attribute::Trusted(true),
        ])?;

        if ca.is_empty() {
            return Err(Error::Storage("no CA cert found".to_string()));
        }

        let server = session.find_objects(&[
            Attribute::Class(ObjectClass::DATA),
            Attribute::Application(APPLICATION.into()),
            Attribute::Label(LABEL_SERVER.into()),
        ])?;

        if server.is_empty() {
            return Err(Error::Storage("no server info found".to_string()));
        }

        Ok((
            Self::get_value_by_object(&session, ca[0])?,
            Self::get_value_by_object(&session, server[0])?,
        ))
    }

    /// The user's signing (`is_sig`) or encryption certificate: its `CKA_ID` and DER (5.2.15).
    /// Found by our label, so other applications' certificates on the token are never read.
    pub fn certificate(&self, is_sig: bool) -> Result<(KeyId, Vec<u8>)> {
        let session = self.open_session()?;

        let label = if is_sig { LABEL_SIG } else { LABEL_ENC };

        let cert_template = vec![
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
            Attribute::Token(true),
            Attribute::Label(label.into()),
        ];

        let certs = session.find_objects(&cert_template)?;
        if certs.is_empty() {
            return Err(Error::Storage("no certs found".to_string()));
        }

        Ok((
            Self::get_id_by_object(&session, certs[0])?,
            Self::get_value_by_object(&session, certs[0])?,
        ))
    }

    /// The compressed point of a public key, from `CKA_EC_POINT` (`04 21 ‖ P`, 5.2.6).
    fn get_pubkey_by_object(session: &Session, object: ObjectHandle) -> Result<CompressedPoint> {
        let values = session.get_attributes(object, &[AttributeType::EcPoint])?;

        let Some(Attribute::EcPoint(point_bytes)) = values.into_iter().next() else {
            return Err(Error::Storage("invalid public key".to_string()));
        };

        point_from_bytes(point_bytes.as_slice())
    }

    /// `CKA_VALUE` of an object: a certificate's DER, data, or a readable secret key.
    fn get_value_by_object(session: &Session, object: ObjectHandle) -> Result<Vec<u8>> {
        let values = session.get_attributes(object, &[AttributeType::Value])?;

        let Some(Attribute::Value(point_bytes)) = values.into_iter().next() else {
            return Err(Error::Storage("invalid object value".to_string()));
        };

        Ok(point_bytes)
    }

    /// `CKA_ID` of an object; for ours it is the 32-byte SKI of the key pair.
    fn get_id_by_object(session: &Session, object: ObjectHandle) -> Result<KeyId> {
        let values = session.get_attributes(object, &[AttributeType::Id])?;

        let Some(Attribute::Id(id_bytes)) = values.into_iter().next() else {
            return Err(Error::Storage("invalid object value".to_string()));
        };

        id_bytes
            .try_into()
            .map_err(|_| Error::Storage("invalid id".to_string()))
    }

    /// Puts the host-made CEK on the token as a session key so the token can wrap it (5.2.11). Not
    /// sensitive: the host made it and encrypts the content with it anyway.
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

    /// The KEK of 5.2.9: cofactor DH between `private` and the peer's `point`, then the Kupyna-256
    /// KDF over `shared_info_der`. It may only wrap (`is_wrap`, sender) or only unwrap (recipient).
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

        let point_bytes = OctetString::new(point.as_slice())?.to_der()?;

        let ecdh_params =
            ECDH1DeriveParams::new(CKD_KUPYNA256_KDF, shared_info_der, point_bytes.as_slice());

        let ecdh_mech = Mechanism::VendorDefined(VendorDefinedMechanism::new::<ECDH1DeriveParams>(
            MechanismType::new_vendor_defined(CKM_DSTU4145_ECDH_COFACTOR_DERIVE)?,
            Some(&ecdh_params),
        ));

        let kek = session.derive_key(&ecdh_mech, private, &kek_template)?;

        Ok(kek)
    }
}

impl KeyBackend for TokenBackend {
    /// A persistent key pair (5.2.3) whose `CKA_ID` is set afterwards to the SKI of its point.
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

    /// The point of the public key with this ID (5.2.5, 5.2.6).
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

    /// Removes every token object with this ID: the key pair and the certificate stored for it.
    fn delete(&mut self, id: &KeyId) -> Result<()> {
        let session = self.open_session()?;

        let objects =
            session.find_objects(&[Attribute::Token(true), Attribute::Id(id.to_vec())])?;

        for object in objects {
            session.destroy_object(object)?;
        }

        Ok(())
    }

    /// 5.2.8. The token takes the digest as is and returns `r ‖ s`, little-endian (5.12.6), which
    /// UAPKI's PKCS #11 module also relies on.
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

    /// The sender's path of 5.7 on the token: one ephemeral pair, then a KEK and a wrap per
    /// recipient. All of them are session objects, destroyed when the session closes on return.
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

    /// The recipient's path of 5.8 on the token: the KEK from the own encryption key and the
    /// originator's point, then the unwrap with its CMAC check (5.2.13); the CEK is read back.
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

    /// `n` bytes from the token's generator (5.2.10).
    fn random(&mut self, n: usize) -> Result<Vec<u8>> {
        let n = u32::try_from(n).map_err(|_| Error::Profile("random length"))?;
        let session = self.open_session()?;
        let res = session.generate_random_vec(n)?;
        Ok(res)
    }
}
