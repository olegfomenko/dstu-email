//! Implements transport rules. On the way in: a strict DER body of a bounded size (rules 4
//! and 9), the session token (rule 5), and the channel binding of the TLS connection (5.5). On the
//! way out: the headers every response carries (rule 2) and the `200` bodies.

use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use der::{Decode, Encode};
use http::request::Parts;
use http::{header, StatusCode};

use protocol::auth::SessionToken;
use protocol::keys::UserId;
use protocol::time::UnixSeconds;

use crate::app::{AppState, SharedState};
use crate::error::{Fail, Result};

/// Reads a body of at most `max` bytes with the given media type; anything else is `400 rejected`.
pub async fn read_body(req: Request, media_type: &str, max: usize) -> Result<Bytes> {
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(Fail::rejected)?;
    if ct != media_type {
        return Err(Fail::rejected());
    }
    axum::body::to_bytes(req.into_body(), max)
        .await
        .map_err(|_| Fail::rejected())
}

/// One DER value of `T`, at most `MAX` bytes, no trailing bytes. `raw` keeps the bytes as received.
pub struct Der<T, const MAX: usize = { protocol::api::MAX_DER_BODY }> {
    pub value: T,
    pub raw: Bytes,
}

impl<T, const MAX: usize> FromRequest<SharedState> for Der<T, MAX>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode + Send,
{
    type Rejection = Fail;

    async fn from_request(req: Request, _state: &SharedState) -> Result<Self> {
        let raw = read_body(req, protocol::api::DER_MEDIA_TYPE, MAX).await?;
        let value = T::from_der(&raw).map_err(|_| Fail::rejected())?;
        // strict DER (rule 4): the decoder accepts an encoded DEFAULT value, re-encoding drops it
        if value.to_der().map_err(|_| Fail::rejected())? != raw {
            return Err(Fail::rejected());
        }
        Ok(Der { value, raw })
    }
}

/// The authenticated user of a request with a session token (rule 5), with the token's nonce that
/// identifies the session. Checked in order:
/// 1. `mac`, `context` and `expiresAt`, through `SessionToken::verify` (`401 sessionInvalid`);
/// 2. the user still listed in the directory ([`get_unlisted_reason`] otherwise, which also tells a
///    user removed by a CRL why);
/// 3. the session not ended by *Logout*, `T_idle` without use or a CRL (`401 sessionInvalid`).
///
/// A request that passes uses the session.
pub struct Session(pub UserId, pub Vec<u8>);

impl FromRequestParts<SharedState> for Session {
    type Rejection = Fail;

    async fn from_request_parts(parts: &mut Parts, state: &SharedState) -> Result<Self> {
        let value = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(Fail::session_invalid)?;
        let token: SessionToken = protocol::api::parse_header_value(value)?;
        let now = state.now();
        let user = token
            .verify(&state.k_session, now)
            .map_err(|_| Fail::session_invalid())?;
        let nonce = token.body.nonce.as_bytes().to_vec();
        let (listed, open) =
            crate::store::check_session(state.store.pool(), &nonce, &user, now).await?;
        if !listed {
            return Err(get_unlisted_reason(state, &user, now).await);
        }
        if !open {
            return Err(Fail::session_invalid());
        }
        Ok(Session(user, nonce))
    }
}

/// Why the directory does not list `user` at `now` (4.6), as the error to answer. A user is listed
/// while not revoked, not expired and active, so the reason is found by checking the first two:
/// - never listed, revoked or expired: `403 senderRevoked`;
/// - otherwise, only inactivity keeps the user out: `403 userInactive`.
pub async fn get_unlisted_reason(state: &AppState, user: &UserId, now: UnixSeconds) -> Fail {
    let row = match crate::store::get_user_row(state.store.pool(), user).await {
        Ok(row) => row,
        Err(e) => return e.into(),
    };
    let Some(row) = row else {
        return Fail::sender_revoked(); // never listed
    };
    if row.revoked {
        return Fail::sender_revoked(); // removed by a CRL
    }
    let (sig, enc) = (&row.record.cert_sig, &row.record.cert_enc);
    if sig.not_after().min(enc.not_after()) <= now {
        return Fail::sender_revoked(); // a certificate of the pair has expired
    }
    Fail::user_inactive()
}

/// An operation without a session (transport rule 10): at most
/// [`protocol::api::ANONYMOUS_PER_MINUTE`] per client IP address per minute, `503` beyond that.
/// Runs before the body is read.
pub struct Anonymous;

impl FromRequestParts<SharedState> for Anonymous {
    type Rejection = Fail;

    async fn from_request_parts(parts: &mut Parts, state: &SharedState) -> Result<Self> {
        if let Some(PeerIp(ip)) = parts.extensions.get::<PeerIp>() {
            if !state.admit(*ip) {
                return Err(Fail::unknown_status());
            }
        }
        Ok(Anonymous)
    }
}

/// The client's IP address, set per connection by [`crate::tls`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIp(pub std::net::IpAddr);

/// The TLS exporter value of the connection a request arrived on (RFC 9266), set per connection by
/// [`crate::tls`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelBinding(pub [u8; 32]);

/// The headers every response carries (transport rule 2).
pub fn with_headers(mut response: Response, content_type: &'static str) -> Response {
    let h = response.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// A 200 with a DER body; an encoding failure is the server's (rule 7).
pub fn der_ok<T: Encode>(value: &T) -> Result<Response> {
    let body = value.to_der().map_err(Fail::fault)?;
    Ok(with_headers(
        (StatusCode::OK, body).into_response(),
        protocol::api::DER_MEDIA_TYPE,
    ))
}

/// A 200 with bytes already encoded, DER or blob.
pub fn bytes_ok(body: Vec<u8>, content_type: &'static str) -> Response {
    with_headers((StatusCode::OK, body).into_response(), content_type)
}
