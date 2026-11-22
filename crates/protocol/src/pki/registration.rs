//! Token initialization, 5.3: what the user's key holder generates, signs and answers, and what the
//! CA checks before issuing `Cert_sig` and `Cert_enc`. In local mode the "token" is a key backend;
//! the CA application drives both the user's backend and its own, so the proof of possession is an
//! exchange of in-memory values.

use crate::keys::backend::{KeyBackend, KeyUsage};
use crate::{keys::point, keys::random, KeyId};
use der::asn1::GeneralizedTime;
use der::Encode;
use uapkic::dstu4145::{CompressedPoint, Curve257, Signature};
use uapkic::hash;

use crate::auth::{EncKeyBinding, ENC_KEY_BINDING_CONTEXT};
use crate::cms::envelope::Recipient;
use crate::cms::EnvelopedData;
use crate::error::{require, Result};
use crate::keys::{self, UserId};
use crate::pki::cert::{self, Certificate, Kind, Request, TbsCertificate, UserSubject};
use crate::pki::csr::CertificationRequest;
use crate::time::UnixSeconds;
use crate::{pki::algs, pki::sig};

/// The user's two key pairs after `GenerateKeyPair(sig)` and `GenerateKeyPair(enc)` (5.3.2), and
/// the UserID they define (4.4).
#[derive(Debug, Clone)]
pub struct UserKeys {
    pub user_id: UserId,
    pub sig_key: KeyId,
    pub sig_point: CompressedPoint,
    pub enc_key: KeyId,
    pub enc_point: CompressedPoint,
}

impl UserKeys {
    pub fn generate(backend: &mut dyn KeyBackend) -> Result<UserKeys> {
        let (sig_key, sig_point) = backend.generate(KeyUsage::Sign)?;
        let (enc_key, enc_point) = backend.generate(KeyUsage::Derive)?;
        Ok(UserKeys {
            user_id: keys::user_id_of_point(&sig_point)?,
            sig_key,
            sig_point,
            enc_key,
            enc_point,
        })
    }

    /// Step 1: the certificate request for `SK_sig`, signed by it.
    pub fn request(
        &self,
        backend: &mut dyn KeyBackend,
        display_name: &str,
    ) -> Result<CertificationRequest> {
        CertificationRequest::build(backend, &self.sig_key, display_name, &self.sig_point)
    }

    /// Step 2: `EncKeyBinding` over `SK_enc`, signed by `SK_sig`.
    pub fn bind_enc_key(
        &self,
        backend: &mut dyn KeyBackend,
        created_at: GeneralizedTime,
    ) -> Result<(EncKeyBinding, Signature)> {
        let binding = EncKeyBinding::new(&self.user_id, keys::spki(&self.enc_point)?, created_at)?;
        let signature = sig::sign(backend, &self.sig_key, &binding.to_der()?)?;
        Ok((binding, signature))
    }

    /// 5.3.1 step 2: `v = decrypt(env)` with `SK_enc`. The envelope goes through checks 1 to 3 of
    /// 5.8.1 as a message would, with `id-data` as its content type.
    pub fn answer_pop(
        &self,
        backend: &mut dyn KeyBackend,
        curve: &Curve257,
        envelope: &EnvelopedData,
    ) -> Result<[u8; 32]> {
        let v = envelope.open(backend, curve, &self.enc_key, algs::ID_DATA)?;
        v.as_slice()
            .try_into()
            .map_err(|_| crate::Error::Profile("challenge length"))
    }
}

/// The CA's side of the proof of possession: the challenge it expects back.
pub struct Pop {
    challenge: [u8; 32],
}

impl Pop {
    /// 5.3.1 step 1: a random challenge sealed for the freshly issued `cert_enc` as an
    /// `EnvelopedData` of `id-data`, built as for a message (5.7). Returns the envelope to hand to
    /// the user.
    pub fn start(
        backend: &mut dyn KeyBackend,
        cert_enc: &Certificate,
    ) -> Result<(Pop, EnvelopedData)> {
        let challenge: [u8; 32] = random::combined_array(backend)?;
        let cek: [u8; 32] = random::combined_array(backend)?;
        let iv: [u8; 32] = random::combined_array(backend)?;
        let ukm = random::combined_array(backend)?;
        let envelope = EnvelopedData::seal(
            backend,
            &[Recipient::of(cert_enc)?],
            algs::ID_DATA,
            &challenge,
            &cek,
            &iv,
            &ukm,
        )?;
        Ok((Pop { challenge }, envelope))
    }

    /// The challenge the CA expects back.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.challenge
    }

    /// 5.3.1 step 3: `v = challenge`, compared in constant time.
    pub fn check(&self, v: &[u8; 32]) -> Result<()> {
        require(hash::tags_equal(&self.challenge, v), "proof of possession")
    }
}

/// A user whose request and key binding the CA has verified (5.3.2 steps 1 and 2): the subject,
/// and the two validated public points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applicant {
    pub subject: UserSubject,
    pub pk_sig: CompressedPoint,
    pub pk_enc: CompressedPoint,
}

impl Applicant {
    /// Verifies the certificate request (subject, point, self-signature) and the `EncKeyBinding`
    /// (context, the same UserID, a valid point, signature by `PK_sig`).
    pub fn verify(
        curve: &mut Curve257,
        request: &CertificationRequest,
        binding: &EncKeyBinding,
        binding_signature: &Signature,
    ) -> Result<Applicant> {
        let (subject, pk_sig) = request.verify(curve)?;
        require(
            binding.context == ENC_KEY_BINDING_CONTEXT,
            "EncKeyBinding.context",
        )?;
        require(
            binding.user_id.as_bytes() == subject.user_id,
            "EncKeyBinding.userId",
        )?;
        let pk_enc = keys::point_from_spki(&binding.enc_key)?;
        point::validate(curve, &pk_enc)?;
        require(pk_enc != pk_sig, "SK_enc is SK_sig (4.1)")?;
        sig::verify(curve, &pk_sig, &binding.to_der()?, binding_signature)?;
        Ok(Applicant {
            subject,
            pk_sig,
            pk_enc,
        })
    }

    /// Issues `Cert_sig` and `Cert_enc` (4.2) after a passed proof of possession, with random
    /// 128-bit serial numbers and the given validity.
    pub fn issue(
        &self,
        backend: &mut dyn KeyBackend,
        ca_cert: &Certificate,
        ca_key: &KeyId,
        not_before: UnixSeconds,
        not_after: UnixSeconds,
    ) -> Result<(Certificate, Certificate)> {
        let issuer_ski = ca_cert.ski()?;
        let subject = cert::user_name(&self.subject.user_id, &self.subject.display_name)?;
        let mut issue_one = |kind, point: &CompressedPoint| -> Result<Certificate> {
            let serial: [u8; 16] = random::combined_array(backend)?;
            TbsCertificate::build(&Request {
                kind,
                serial: &serial,
                issuer: &ca_cert.tbs_certificate.subject,
                subject: &subject,
                not_before,
                not_after,
                point,
                issuer_ski: &issuer_ski,
            })?
            .issue(backend, ca_key)
        };
        let cert_sig = issue_one(Kind::UserSig, &self.pk_sig)?;
        let cert_enc = issue_one(Kind::UserEnc, &self.pk_enc)?;
        Ok((cert_sig, cert_enc))
    }
}
