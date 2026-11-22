//! Authentication (5.5) and registration (5.3.2) structures: `AuthTBS`, `SessionToken`,
//! `EncKeyBinding`.

use der::asn1::{GeneralizedTime, OctetString};
use der::{Encode, Sequence};
use spki::SubjectPublicKeyInfoOwned as SubjectPublicKeyInfo;
use uapkic::hash;

use crate::keys::backend::KeyBackend;
use crate::KeyId;
use uapkic::dstu4145::{Curve257, Signature};

use crate::error::{require, Result};
use crate::keys::{self, UserId};
use crate::pki::cert::Certificate;
use crate::pki::sig;
use crate::time::UnixSeconds;

pub const AUTH_CONTEXT: &str = "MAIL-AUTH-v1";
pub const SESSION_CONTEXT: &str = "MAIL-SESSION-v1";
pub const ENC_KEY_BINDING_CONTEXT: &str = "MAIL-ENCKEY-v1";
pub const TLS_EXPORTER_LABEL: &str = "EXPORTER-Channel-Binding";
/// Challenge validity (5.12.1).
pub const CHALLENGE_VALIDITY_SECS: u64 = 60;

/// The signed text of the two-pass authentication (5.5).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct AuthTbs {
    pub context: String,
    pub server_id: String,
    pub nonce: OctetString,
    pub issued_at: GeneralizedTime,
    pub user_id: OctetString,
    pub channel_binding: OctetString,
}

impl AuthTbs {
    pub fn new(
        server_id: &str,
        nonce: &[u8; 32],
        issued_at: GeneralizedTime,
        user_id: &UserId,
        channel_binding: &[u8; 32],
    ) -> Result<AuthTbs> {
        Ok(AuthTbs {
            context: AUTH_CONTEXT.to_owned(),
            server_id: server_id.to_owned(),
            nonce: OctetString::new(nonce.as_slice())?,
            issued_at,
            user_id: OctetString::new(user_id.as_slice())?,
            channel_binding: OctetString::new(channel_binding.as_slice())?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SessionToken {
    pub body: SessionTokenBody,
    pub mac: OctetString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SessionTokenBody {
    pub context: String,
    pub user_id: OctetString,
    pub issued_at: GeneralizedTime,
    pub expires_at: GeneralizedTime,
    pub nonce: OctetString,
}

impl SessionTokenBody {
    pub fn new(
        user_id: &UserId,
        issued_at: GeneralizedTime,
        expires_at: GeneralizedTime,
        nonce: &[u8; 16],
    ) -> Result<SessionTokenBody> {
        Ok(SessionTokenBody {
            context: SESSION_CONTEXT.to_owned(),
            user_id: OctetString::new(user_id.as_slice())?,
            issued_at,
            expires_at,
            nonce: OctetString::new(nonce.as_slice())?,
        })
    }
}

impl SessionToken {
    /// `mac = Kupyna-256-KMAC(K_session, DER(body))`.
    pub fn issue(k_session: &[u8; 32], body: SessionTokenBody) -> Result<SessionToken> {
        let mac = hash::kmac256(k_session, &body.to_der()?)?;
        Ok(SessionToken {
            body,
            mac: OctetString::new(mac.as_slice())?,
        })
    }

    /// The server's stateless check (5.5): `mac` in constant time, `context`, `expiresAt > now`.
    /// Returns the user. Revocation of the user is the directory's check.
    pub fn verify(&self, k_session: &[u8; 32], now: u64) -> Result<UserId> {
        let expected = hash::kmac256(k_session, &self.body.to_der()?)?;
        let got: [u8; 32] = keys::fixed(&self.mac, "SessionToken.mac length")?;
        require(hash::tags_equal(&expected, &got), "SessionToken.mac")?;
        require(
            self.body.context == SESSION_CONTEXT,
            "SessionTokenBody.context",
        )?;
        require(
            crate::time::from_generalized(&self.body.expires_at) > now,
            "SessionToken expired",
        )?;
        keys::fixed(&self.body.user_id, "SessionTokenBody.userId length")
    }
}

/// The structure that binds `SK_enc` to `SK_sig` at registration (5.3.2 step 2).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EncKeyBinding {
    pub context: String,
    pub user_id: OctetString,
    pub enc_key: SubjectPublicKeyInfo,
    pub created_at: GeneralizedTime,
}

impl EncKeyBinding {
    pub fn new(
        user_id: &UserId,
        enc_key: SubjectPublicKeyInfo,
        created_at: GeneralizedTime,
    ) -> Result<EncKeyBinding> {
        Ok(EncKeyBinding {
            context: ENC_KEY_BINDING_CONTEXT.to_owned(),
            user_id: OctetString::new(user_id.as_slice())?,
            enc_key,
            created_at,
        })
    }
}

/// The server's challenge (5.5): what `GetChallengeResponse` carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub server_id: String,
    pub nonce: [u8; 32],
    pub issued_at: UnixSeconds,
}

impl Challenge {
    fn tbs(&self, user_id: &UserId, channel_binding: &[u8; 32]) -> Result<Vec<u8>> {
        Ok(AuthTbs::new(
            &self.server_id,
            &self.nonce,
            crate::time::generalized(self.issued_at)?,
            user_id,
            channel_binding,
        )?
        .to_der()?)
    }

    /// The client's answer: `Sign(H(DER(AuthTBS)))` with `SK_sig`, `channelBinding` being the TLS
    /// exporter value of the connection the challenge arrived on.
    pub fn respond(
        &self,
        backend: &mut dyn KeyBackend,
        sig_key: &KeyId,
        user_id: &UserId,
        channel_binding: &[u8; 32],
    ) -> Result<Signature> {
        sig::sign(backend, sig_key, &self.tbs(user_id, channel_binding)?)
    }

    /// The server's checks 1 and 3 of 5.5: `now − issuedAt ≤ 60 s`, and the signature over
    /// `AuthTBS` rebuilt from the server's own values with the public point of `cert_sig`, which
    /// the server has already validated against `CA_root` and the directory (check 2). That the
    /// nonce was issued and is unused is the server's own bookkeeping.
    pub fn verify_response(
        &self,
        curve: &mut Curve257,
        now: UnixSeconds,
        user_id: &UserId,
        cert_sig: &Certificate,
        channel_binding: &[u8; 32],
        signature: &Signature,
    ) -> Result<()> {
        require(
            now >= self.issued_at && now - self.issued_at <= CHALLENGE_VALIDITY_SECS,
            "challenge expired",
        )?;
        require(
            keys::user_id(&cert_sig.tbs_certificate.subject_public_key_info)? == *user_id,
            "Cert_sig is not the user's",
        )?;
        sig::verify(
            curve,
            &cert_sig.point()?,
            &self.tbs(user_id, channel_binding)?,
            signature,
        )
    }
}
