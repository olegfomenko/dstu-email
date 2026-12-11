//! Failures: [`Fail`] wraps the `ApiError` of a failed operation and renders it as the DER body
//! with the reason's status (transport rule 7).

use axum::response::{IntoResponse, Response};
use der::Encode;
use http::StatusCode;
use protocol::api::{ApiError, ApiErrorReason};

use crate::http::with_headers;

/// A failed operation. `Into<Response>` renders the DER `ApiError` with the reason's status.
#[derive(Debug)]
pub struct Fail(pub ApiError);

impl Fail {
    pub fn reason(reason: ApiErrorReason) -> Fail {
        Fail(ApiError::new(reason))
    }
    pub fn rejected() -> Fail {
        Fail::reason(ApiErrorReason::Rejected)
    }
    pub fn invalid() -> Fail {
        Fail::reason(ApiErrorReason::Invalid)
    }
    pub fn session_invalid() -> Fail {
        Fail::reason(ApiErrorReason::SessionInvalid)
    }
    pub fn challenge_invalid() -> Fail {
        Fail::reason(ApiErrorReason::ChallengeInvalid)
    }
    pub fn authentication_failed() -> Fail {
        Fail::reason(ApiErrorReason::AuthenticationFailed)
    }
    pub fn sender_revoked() -> Fail {
        Fail::reason(ApiErrorReason::SenderRevoked)
    }
    pub fn not_recipient() -> Fail {
        Fail::reason(ApiErrorReason::NotRecipient)
    }
    pub fn not_found() -> Fail {
        Fail::reason(ApiErrorReason::NotFound)
    }
    pub fn duplicate() -> Fail {
        Fail::reason(ApiErrorReason::Duplicate)
    }
    pub fn certificate_revoked() -> Fail {
        Fail::reason(ApiErrorReason::CertificateRevoked)
    }
    pub fn stale_crl() -> Fail {
        Fail::reason(ApiErrorReason::StaleCrl)
    }
    pub fn quota_exceeded() -> Fail {
        Fail::reason(ApiErrorReason::QuotaExceeded)
    }
    pub fn auth_cooldown() -> Fail {
        Fail::reason(ApiErrorReason::AuthCooldown)
    }
    pub fn user_inactive() -> Fail {
        Fail::reason(ApiErrorReason::UserInactive)
    }
    pub fn unknown_status() -> Fail {
        Fail::reason(ApiErrorReason::UnknownStatus)
    }
    /// A failure of the server's own making, after the request was read (transport rule 7).
    pub fn fault<E>(_: E) -> Fail {
        Fail::unknown_status()
    }
}

/// Any encoding or protocol failure the handler did not classify itself is a malformed request.
impl From<der::Error> for Fail {
    fn from(_: der::Error) -> Fail {
        Fail::rejected()
    }
}

impl From<protocol::Error> for Fail {
    fn from(_: protocol::Error) -> Fail {
        Fail::rejected()
    }
}

impl From<protocol::api::Error> for Fail {
    fn from(e: protocol::api::Error) -> Fail {
        match e {
            protocol::api::Error::Bearer => Fail::session_invalid(),
            _ => Fail::rejected(),
        }
    }
}

impl From<crate::store::StoreError> for Fail {
    fn from(_: crate::store::StoreError) -> Fail {
        Fail::unknown_status()
    }
}

/// A transaction commit that failed: the same answer as any other store failure.
impl From<sqlx::Error> for Fail {
    fn from(_: sqlx::Error) -> Fail {
        Fail::unknown_status()
    }
}

pub type Result<T> = std::result::Result<T, Fail>;

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
        let body = self.0.to_der().unwrap_or_default();
        let mut response = with_headers(
            (status, body).into_response(),
            protocol::api::DER_MEDIA_TYPE,
        );
        // for the request log
        response.extensions_mut().insert(self.0.reason);
        response
    }
}
