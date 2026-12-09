//! The server as an object: the shared state every request sees, and the routes of API v1 over
//! the handlers, with the fallbacks that keep every answer inside the status set of transport
//! rule 7.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{post, put};
use axum::Router;
use protocol::api::ApiErrorReason;
use protocol::pki::cert::Certificate;
use protocol::time::UnixSeconds;
use tokio::sync::{Semaphore, SemaphorePermit};
use zeroize::Zeroizing;

use crate::error::{Fail, Result};
use crate::handlers::{auth, directory, enrolment, messages};
use crate::http::PeerIp;
use crate::store::Store;

/// The server's clock, replaceable in tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> UnixSeconds;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixSeconds {
        protocol::time::now()
    }
}

pub struct AppState {
    /// `serverId` of the challenge: the server's DNS name (5.5).
    pub server_id: String,
    /// `K_session`, drawn at start, never exported (5.5); wiped when the state is dropped.
    pub k_session: Zeroizing<[u8; 32]>,
    /// The pinned `CA_root` (transport rule 6).
    pub ca_root: Certificate,
    /// `T_session`, the session token lifetime.
    pub t_session: UnixSeconds,
    pub store: Store,
    /// Blob uploads and fetches in flight; each holds up to 64 MiB in memory (rule 9).
    blob_slots: Semaphore,
    /// Operations without a session this minute, per client IP address (rule 10).
    anonymous: Mutex<(UnixSeconds, HashMap<IpAddr, u32>)>,
    pub clock: Box<dyn Clock>,
}

pub type SharedState = Arc<AppState>;

/// How many blobs are uploaded or fetched at once; further requests wait their turn.
pub const BLOB_SLOTS: usize = 8;

/// How often the sweep of expired rows runs.
pub const SWEEP_SECS: u64 = 60;

impl AppState {
    pub fn new(
        server_id: String,
        k_session: Zeroizing<[u8; 32]>,
        ca_root: Certificate,
        t_session: UnixSeconds,
        store: Store,
        clock: Box<dyn Clock>,
    ) -> SharedState {
        Arc::new(AppState {
            server_id,
            k_session,
            ca_root,
            t_session,
            store,
            blob_slots: Semaphore::new(BLOB_SLOTS),
            anonymous: Mutex::new((0, HashMap::new())),
            clock,
        })
    }

    pub fn now(&self) -> UnixSeconds {
        self.clock.now()
    }

    /// Counts one operation without a session from `ip`; `false` beyond the minute's allowance.
    pub fn admit(&self, ip: IpAddr) -> bool {
        let minute = self.now() / 60;
        let Ok(mut window) = self.anonymous.lock() else {
            return false;
        };
        let (current, counts) = &mut *window;
        if *current != minute {
            *current = minute;
            *counts = HashMap::new();
        }
        let count = counts.entry(ip).or_insert(0);
        *count = count.saturating_add(1);
        *count <= protocol::api::ANONYMOUS_PER_MINUTE
    }

    /// One of the [`BLOB_SLOTS`], held while a blob is in memory; waits for a free one.
    pub async fn blob_slot(&self) -> Result<SemaphorePermit<'_>> {
        self.blob_slots.acquire().await.map_err(Fail::fault)
    }
}

/// Deletes expired rows every [`SWEEP_SECS`], forever. A failed sweep is retried at the next tick.
pub async fn sweeper(state: SharedState) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(SWEEP_SECS));
    loop {
        tick.tick().await;
        if let Err(e) = crate::store::delete_expired(state.store.pool(), state.now()).await {
            crate::log!("sweep failed: {e}");
        }
    }
}

async fn not_found() -> Fail {
    Fail::not_found()
}

pub fn router(state: SharedState) -> Router {
    Router::new()
        .route("/v1/auth/challenge", post(auth::get_challenge))
        .route("/v1/auth/response", post(auth::authenticate))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/certificates/lookup", post(directory::lookup))
        .route("/v1/messages", post(messages::submit))
        .route("/v1/blobs/{blob_id}", put(messages::upload_blob))
        .route("/v1/messages/list", post(messages::list))
        .route("/v1/messages/fetch", post(messages::fetch_message))
        .route("/v1/blobs/fetch", post(messages::fetch_blob))
        .route("/v1/invites", post(enrolment::register_invite))
        .route("/v1/enrolment/request", post(enrolment::submit_request))
        .route("/v1/enrolment/pop", post(enrolment::submit_pop))
        .route("/v1/enrolment/fetch", post(enrolment::fetch))
        .route("/v1/enrolment/challenge", post(enrolment::answer_challenge))
        .route("/v1/enrolment/result", post(enrolment::answer_result))
        .route("/v1/certificates", post(directory::upload_certificates))
        .route("/v1/crl", post(directory::upload_crl))
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .layer(middleware::from_fn(log_request))
        .with_state(state)
}

/// One line per request: client address, method, path, status, the `ApiError` reason of a
/// failure, and the time taken.
async fn log_request(request: Request, next: Next) -> Response {
    let peer = request
        .extensions()
        .get::<PeerIp>()
        .map(|p| p.0.to_string())
        .unwrap_or_else(|| "-".into());
    let (method, path) = (request.method().clone(), request.uri().path().to_owned());
    let started = Instant::now();
    let response = next.run(request).await;
    let reason = response
        .extensions()
        .get::<ApiErrorReason>()
        .map(|r| format!(" {r:?}"))
        .unwrap_or_default();
    crate::log!(
        "{peer} {method} {path} {}{reason} {} ms",
        response.status().as_u16(),
        started.elapsed().as_millis()
    );
    response
}
