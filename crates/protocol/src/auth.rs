//! Authentication structures (5.5): `AuthTBS`, `SessionToken`.

use der::asn1::{GeneralizedTime, OctetString};
use der::{Encode, Sequence};
use uapkic::dstu4145::{Curve257, Signature};
use uapkic::hash;

use crate::asn1::fixed;
use crate::error::{require, Result};
use crate::keys::backend::KeyBackend;
use crate::keys::{KeyId, UserId};
use crate::pki::cert::Certificate;
use crate::pki::sig;
use crate::time::{self, UnixSeconds};

pub const AUTH_CONTEXT: &str = "MAIL-AUTH-v1";
pub const SESSION_CONTEXT: &str = "MAIL-SESSION-v1";
pub const TLS_EXPORTER_LABEL: &str = "EXPORTER-Channel-Binding";
/// Challenge validity (5.12.1).
pub const CHALLENGE_VALIDITY_SECS: u64 = 60;
/// `N_fail`, `T_fail` and `T_cooldown` of 5.12.1: this many failed authentications of one `UserID`,
/// each within `T_fail` of the one before, put it in cooldown for `T_cooldown` (5.5.2).
pub const N_FAIL: u32 = 5;
pub const T_FAIL_SECS: u64 = 15 * 60;
pub const T_COOLDOWN_SECS: u64 = 15 * 60;
/// `T_idle` of 5.12.1: a session unused for longer ends (5.5.1).
pub const T_IDLE_SECS: u64 = 15 * 60;
/// `T_inactive` of 5.12.1: a user who has not authenticated for longer is disabled (4.6).
pub const T_INACTIVE_SECS: u64 = 90 * 24 * 3600;
// a failure after a cooldown is then more than T_fail after the one that started it, so the count
// starts again (5.5.2) with no rule of its own
const _: () = assert!(T_COOLDOWN_SECS >= T_FAIL_SECS);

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

    /// The token's own check (5.5): `mac` in constant time, `context`, `expiresAt > now`. Returns
    /// the user. That the session has not ended (5.5.1) and the user is listed are the server's
    /// checks.
    pub fn verify(&self, k_session: &[u8; 32], now: u64) -> Result<UserId> {
        let expected = hash::kmac256(k_session, &self.body.to_der()?)?;
        let got: [u8; 32] = fixed(&self.mac, "SessionToken.mac length")?;
        require(hash::tags_equal(&expected, &got), "SessionToken.mac")?;
        require(
            self.body.context == SESSION_CONTEXT,
            "SessionTokenBody.context",
        )?;
        require(
            time::from_generalized(&self.body.expires_at) > now,
            "SessionToken expired",
        )?;
        fixed(&self.body.user_id, "SessionTokenBody.userId length")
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
        let tbs = AuthTbs::new(
            &self.server_id,
            &self.nonce,
            time::generalized(self.issued_at)?,
            user_id,
            channel_binding,
        )?;
        Ok(tbs.to_der()?)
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
            cert_sig.user_id()? == *user_id,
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
