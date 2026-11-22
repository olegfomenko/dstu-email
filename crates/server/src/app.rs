//! The server as an object: the shared state every request sees, and the routes of API v1 over
//! the handlers, with the fallbacks that keep every answer inside the status set of transport
//! rule 7.

use std::sync::Arc;

use axum::routing::{post, put};
use axum::Router;
use protocol::pki::cert::Certificate;
use protocol::time::UnixSeconds;
use zeroize::Zeroizing;

use crate::error::Fail;
use crate::handlers::{auth, directory, messages};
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
    pub clock: Box<dyn Clock>,
}

pub type SharedState = Arc<AppState>;

/// How often the sweep of expired rows runs.
pub const SWEEP_SECS: u64 = 60;

/// Deletes expired rows every [`SWEEP_SECS`], forever. A failed sweep is retried at the next tick.
pub async fn sweeper(state: SharedState) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(SWEEP_SECS));
    loop {
        tick.tick().await;
        if let Err(e) = crate::store::delete_expired(state.store.get_pool(), state.now()).await {
            eprintln!("sweep: {e}");
        }
    }
}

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
            clock,
        })
    }

    pub fn now(&self) -> UnixSeconds {
        self.clock.now()
    }
}

async fn not_found() -> Fail {
    Fail::not_found()
}

pub fn router(state: SharedState) -> Router {
    Router::new()
        .route("/v1/auth/challenge", post(auth::get_challenge))
        .route("/v1/auth/response", post(auth::authenticate))
        .route("/v1/certificates/lookup", post(directory::lookup))
        .route("/v1/messages", post(messages::submit))
        .route("/v1/blobs/{blob_id}", put(messages::upload_blob))
        .route("/v1/messages/list", post(messages::list))
        .route("/v1/messages/fetch", post(messages::fetch_message))
        .route("/v1/blobs/fetch", post(messages::fetch_blob))
        .route("/v1/ca/certificates", post(directory::upload_certificates))
        .route("/v1/ca/crl", post(directory::upload_crl))
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .with_state(state)
}
