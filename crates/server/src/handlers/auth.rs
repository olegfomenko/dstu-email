//! *Get challenge*, *Submit auth response* and *Logout* (5.5), with the cooldown of a `UserID`
//! after failed authentications (5.5.2).

use axum::extract::{Extension, State};
use axum::response::Response;
use protocol::api::types::{
    AuthenticateRequest, AuthenticateResponse, GetChallengeRequest, GetChallengeResponse,
    LogoutRequest, LogoutResponse,
};
use protocol::auth::{Challenge, SessionToken, SessionTokenBody, CHALLENGE_VALIDITY_SECS};
use protocol::keys::UserId;
use protocol::pki::cert::{Certificate, Kind};
use protocol::time::UnixSeconds;
use uapkic::drbg;
use uapkic::dstu4145::Signature;

use super::curve;
use crate::app::{AppState, SharedState};
use crate::error::{Fail, Result};
use crate::http::{der_ok, get_unlisted_reason, Anonymous, ChannelBinding, Der, Session};
use crate::store;

/// `POST /v1/auth/challenge`. Failures in order: `403 authCooldown` while `userId` is in cooldown,
/// then for a user the directory does not list `403 senderRevoked` or `403 userInactive`.
pub async fn get_challenge(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<GetChallengeRequest>,
) -> Result<Response> {
    let user = req.value.user_id()?;
    let now = state.now();
    if store::in_cooldown(state.store.pool(), &user, now).await? {
        return Err(Fail::auth_cooldown());
    }
    if !store::is_listed(state.store.pool(), &user, now).await? {
        return Err(get_unlisted_reason(&state, &user, now).await);
    }
    let nonce: [u8; 32] = drbg::random_array().map_err(Fail::fault)?;
    store::insert_nonce(state.store.pool(), &nonce, &user, now).await?;
    der_ok(&GetChallengeResponse::new(&state.server_id, &nonce, now).map_err(Fail::fault)?)
}

/// `POST /v1/auth/response`. Failures in order: `401 challengeInvalid`, `403 authCooldown`,
/// `403 senderRevoked` or `403 userInactive`, `401 authenticationFailed`. The nonce is used up
/// whatever the outcome. Every `authenticationFailed` counts toward the cooldown of the user; a
/// success resets the count, is the user's last authentication and opens a session.
pub async fn authenticate(
    _: Anonymous,
    State(state): State<SharedState>,
    Extension(ChannelBinding(cb)): Extension<ChannelBinding>,
    req: Der<AuthenticateRequest>,
) -> Result<Response> {
    let nonce = req.value.nonce()?;
    let now = state.now();
    // the nonce is used up whatever the outcome, so it is taken before anything else can fail
    let taken = store::take_nonce(state.store.pool(), &nonce).await?;
    let signature = req.value.signature()?;
    let (user, issued_at) = taken.ok_or_else(Fail::challenge_invalid)?;
    if now < issued_at || now - issued_at > CHALLENGE_VALIDITY_SECS {
        return Err(Fail::challenge_invalid());
    }
    if store::in_cooldown(state.store.pool(), &user, now).await? {
        return Err(Fail::auth_cooldown());
    }
    let Some(record) = store::get_listed_user(state.store.pool(), &user, now).await? else {
        return Err(get_unlisted_reason(&state, &user, now).await);
    };
    let challenge = Challenge {
        server_id: state.server_id.clone(),
        nonce,
        issued_at,
    };
    let verified = verify_response(
        &state,
        &challenge,
        &user,
        &record.cert_sig,
        &cb,
        &signature,
        now,
    );
    if let Err(e) = verified {
        store::record_failure(state.store.pool(), &user, now).await?;
        return Err(e);
    }

    // from here on every failure is the server's own (transport rule 7)
    let token = issue_token(&state, &user, now)?;
    let expires_at = now.saturating_add(state.t_session);
    store::insert_session(
        state.store.pool(),
        token.body.nonce.as_bytes(),
        &user,
        now,
        expires_at,
    )
    .await?;
    store::record_success(state.store.pool(), &user, now).await?;
    der_ok(&AuthenticateResponse::new(token, now).map_err(Fail::fault)?)
}

/// `POST /v1/auth/logout`: ends the session of the token (5.5.1). No failures beyond the transport
/// rules.
pub async fn logout(
    State(state): State<SharedState>,
    Session(_, nonce): Session,
    _req: Der<LogoutRequest>,
) -> Result<Response> {
    let now = state.now();
    store::end_session(state.store.pool(), &nonce, now).await?;
    der_ok(&LogoutResponse::new(now).map_err(Fail::fault)?)
}

/// `Cert_sig` issued by `CA_root` and valid at `now`, and the signature over the challenge with
/// the channel binding; `401 authenticationFailed` otherwise.
fn verify_response(
    state: &AppState,
    challenge: &Challenge,
    user: &UserId,
    cert_sig: &Certificate,
    cb: &[u8; 32],
    signature: &Signature,
    now: UnixSeconds,
) -> Result<()> {
    let mut curve = curve()?;
    cert_sig
        .validate_issued(&mut curve, Kind::UserSig, &state.ca_root, now)
        .map_err(|_| Fail::authentication_failed())?;
    challenge
        .verify_response(&mut curve, now, user, cert_sig, cb, signature)
        .map_err(|_| Fail::authentication_failed())
}

/// A session token for `user` from `now` for `T_session`.
fn issue_token(state: &AppState, user: &UserId, now: UnixSeconds) -> Result<SessionToken> {
    let token_nonce: [u8; 16] = drbg::random_array().map_err(Fail::fault)?;
    let body = SessionTokenBody::new(
        user,
        protocol::time::generalized(now).map_err(Fail::fault)?,
        protocol::time::generalized(now + state.t_session).map_err(Fail::fault)?,
        &token_nonce,
    )
    .map_err(Fail::fault)?;
    SessionToken::issue(&state.k_session, body).map_err(Fail::fault)
}
