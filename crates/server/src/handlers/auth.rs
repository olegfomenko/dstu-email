//! *Get challenge* and *Submit auth response* (5.5).

use axum::extract::{Extension, State};
use axum::response::Response;
use protocol::api::types::{
    AuthenticateRequest, AuthenticateResponse, GetChallengeRequest, GetChallengeResponse,
};
use protocol::auth::{Challenge, SessionToken, SessionTokenBody, CHALLENGE_VALIDITY_SECS};
use protocol::pki::cert::Kind;
use uapkic::drbg;
use uapkic::dstu4145::Curve257;

use crate::app::SharedState;
use crate::error::{Fail, Result};
use crate::http::{der_ok, Anonymous, ChannelBinding, Der};
use crate::store;

/// `POST /v1/auth/challenge`. Failure: `403 senderRevoked` when `Cert_sig` of `userId` is not in
/// the directory.
pub async fn get_challenge(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<GetChallengeRequest>,
) -> Result<Response> {
    let user = req.value.user_id()?;
    let now = state.now();
    if !store::is_listed(state.store.get_pool(), &user, now).await? {
        return Err(Fail::sender_revoked());
    }
    let nonce: [u8; 32] = drbg::random_array().map_err(|_| Fail::unknown_status())?;
    store::insert_nonce(state.store.get_pool(), &nonce, &user, now).await?;
    der_ok(&GetChallengeResponse::new(&state.server_id, &nonce, now).map_err(fault)?)
}

/// `POST /v1/auth/response`. Failures in order: `401 challengeInvalid`, `403 senderRevoked`,
/// `401 authenticationFailed`. The nonce is used up whatever the outcome.
pub async fn authenticate(
    _: Anonymous,
    State(state): State<SharedState>,
    Extension(ChannelBinding(cb)): Extension<ChannelBinding>,
    req: Der<AuthenticateRequest>,
) -> Result<Response> {
    let nonce = req.value.nonce()?;
    let now = state.now();
    // the nonce is used up whatever the outcome, so it is taken before anything else can fail
    let taken = store::take_nonce(state.store.get_pool(), &nonce).await?;
    let signature = req.value.signature()?;
    let (user, issued_at) = taken.ok_or_else(Fail::challenge_invalid)?;
    if now < issued_at || now - issued_at > CHALLENGE_VALIDITY_SECS {
        return Err(Fail::challenge_invalid());
    }
    let record = store::get_listed_user(state.store.get_pool(), &user, now)
        .await?
        .ok_or_else(Fail::sender_revoked)?;

    {
        let mut curve = Curve257::new().map_err(|_| Fail::unknown_status())?;
        record
            .cert_sig
            .validate_issued(&mut curve, Kind::UserSig, &state.ca_root, now)
            .map_err(|_| Fail::authentication_failed())?;
        Challenge {
            server_id: state.server_id.clone(),
            nonce,
            issued_at,
        }
        .verify_response(&mut curve, now, &user, &record.cert_sig, &cb, &signature)
        .map_err(|_| Fail::authentication_failed())?;
    }

    // from here on every failure is the server's own (transport rule 7)
    let token_nonce: [u8; 16] = drbg::random_array().map_err(fault)?;
    let body = SessionTokenBody::new(
        &user,
        protocol::time::generalized(now).map_err(fault)?,
        protocol::time::generalized(now + state.t_session).map_err(fault)?,
        &token_nonce,
    )
    .map_err(fault)?;
    let token = SessionToken::issue(&state.k_session, body).map_err(fault)?;
    der_ok(&AuthenticateResponse::new(token, now).map_err(fault)?)
}

/// A failure of the server's own making, after the request was read (transport rule 7).
fn fault<E>(_: E) -> Fail {
    Fail::unknown_status()
}
