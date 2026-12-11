//! One test per failure line of `docs/server-api.md`, plus the successes, over the router without
//! TLS: the channel binding is injected as the TLS layer would. The store is Postgres: the tests
//! run only with `DATABASE_URL` set to a disposable database, one at a time, each starting from
//! empty tables.

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::Extension;
use axum::Router;
use bytes::Bytes;
use der::{Decode, Encode};
use http::{header, Method, Request, StatusCode};
use protocol::api::types::*;
use protocol::api::{ApiError, ApiErrorReason};
use protocol::keys::backend::{KeyBackend, KeyUsage};
use protocol::keys::soft::{MemoryStore as KeyStore, SoftBackend};
use protocol::message::outer::OuterEnvelope;
use protocol::message::send::{self, Attachment, Draft, Lookup, Sender};
use protocol::pki::crl;
use protocol::pki::enrolment::ca::Applicant;
use protocol::pki::enrolment::user::UserKeys;
use protocol::time;
use server::http::ChannelBinding;
use server::{router, AppState, Clock, Store};
use tokio::sync::{Mutex, MutexGuard};
use tower::ServiceExt;
use uapkic::dstu4145::Curve257;
use x509_cert::ext::pkix::CrlReason;
use zeroize::Zeroizing;

use common::{enroll, new_ca, truncate, Ca, User, NOW, TWO_YEARS};

const CB: [u8; 32] = [7u8; 32];
const T_SESSION: u64 = 3600;

struct FixedClock(Arc<AtomicU64>);
impl Clock for FixedClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct App {
    router: Router,
    clock: Arc<AtomicU64>,
    k_session: Zeroizing<[u8; 32]>,
    ca: Ca,
    /// Held for the test's lifetime: the tests share one database.
    _serial: MutexGuard<'static, ()>,
}

static DB: Mutex<()> = Mutex::const_new(());

/// A server over an emptied database, or `None` when no database is configured.
async fn app() -> Option<App> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL not set: server API test skipped");
        return None;
    };
    let serial = DB.lock().await;
    let store = Store::connect(&url).await.unwrap();
    truncate(&store).await;
    let ca = new_ca("Example Mail CA");
    let clock = Arc::new(AtomicU64::new(NOW));
    let k_session = Zeroizing::new([3u8; 32]);
    let state = AppState::new(
        "mail.example".to_owned(),
        k_session.clone(),
        ca.cert.clone(),
        T_SESSION,
        store,
        Box::new(FixedClock(clock.clone())),
    );
    Some(App {
        router: router(state).layer(Extension(ChannelBinding(CB))),
        clock,
        k_session,
        ca,
        _serial: serial,
    })
}

struct Reply {
    status: StatusCode,
    body: Bytes,
    content_type: Option<String>,
    cache_control: Option<String>,
}

impl Reply {
    fn error(&self) -> ApiError {
        assert_eq!(
            self.content_type.as_deref(),
            Some(protocol::api::DER_MEDIA_TYPE)
        );
        ApiError::from_der(&self.body).unwrap()
    }
    fn expect(&self, status: u16, reason: ApiErrorReason) -> ApiError {
        assert_eq!(self.status.as_u16(), status, "status, body {:?}", self.body);
        let e = self.error();
        assert_eq!(e.reason, reason);
        assert_eq!(self.cache_control.as_deref(), Some("no-store"));
        e
    }
    fn ok<T: for<'a> Decode<'a, Error = der::Error>>(&self) -> T {
        assert_eq!(self.status, StatusCode::OK, "body {:?}", self.body);
        assert_eq!(self.cache_control.as_deref(), Some("no-store"));
        T::from_der(&self.body).unwrap()
    }
}

impl App {
    async fn call(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        bearer: Option<&str>,
    ) -> Reply {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(ct) = content_type {
            req = req.header(header::CONTENT_TYPE, ct);
        }
        if let Some(b) = bearer {
            req = req.header(header::AUTHORIZATION, b);
        }
        let response = self
            .router
            .clone()
            .oneshot(req.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let h = |n: header::HeaderName| {
            response
                .headers()
                .get(n)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        let content_type = h(header::CONTENT_TYPE);
        let cache_control = h(header::CACHE_CONTROL);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        Reply {
            status,
            body,
            content_type,
            cache_control,
        }
    }

    async fn post<T: Encode>(&self, path: &str, value: &T, bearer: Option<&str>) -> Reply {
        self.call(
            Method::POST,
            path,
            Some(protocol::api::DER_MEDIA_TYPE),
            value.to_der().unwrap(),
            bearer,
        )
        .await
    }

    async fn upload_pair(&self, u: &User) -> Reply {
        let pair = UserCertificates {
            cert_sig: u.cert_sig.clone(),
            cert_enc: u.cert_enc.clone(),
        };
        self.post("/v1/certificates", &pair, None).await
    }

    /// Enrolls at the CA and lists at the server.
    async fn register(&mut self, name: &str) -> User {
        let u = enroll(&mut self.ca, name);
        let r = self.upload_pair(&u).await;
        let resp: UploadCertificatesResponse = r.ok();
        assert_eq!(resp.user_id.as_bytes(), u.keys.user_id);
        u
    }

    /// Full 5.5 authentication; returns the bearer header value.
    async fn login(&self, u: &mut User) -> String {
        let r = self
            .post(
                "/v1/auth/challenge",
                &GetChallengeRequest::new(&u.keys.user_id).unwrap(),
                None,
            )
            .await;
        let ch: GetChallengeResponse = r.ok();
        let challenge = ch.challenge().unwrap();
        let sig = challenge
            .respond(&mut u.backend, &u.keys.sig_key, &u.keys.user_id, &CB)
            .unwrap();
        let r = self
            .post(
                "/v1/auth/response",
                &AuthenticateRequest::new(&challenge.nonce, &sig).unwrap(),
                None,
            )
            .await;
        let a: AuthenticateResponse = r.ok();
        protocol::api::header_value(&a.session_token).unwrap()
    }

    /// A challenge for `u` answered with the binding `cb`; with any other than [`CB`] the
    /// signature does not verify.
    async fn answer(&self, u: &mut User, cb: &[u8; 32]) -> Reply {
        let ch: GetChallengeResponse = self.challenge(u).await.ok();
        let challenge = ch.challenge().unwrap();
        let sig = challenge
            .respond(&mut u.backend, &u.keys.sig_key, &u.keys.user_id, cb)
            .unwrap();
        let req = AuthenticateRequest::new(&challenge.nonce, &sig).unwrap();
        self.post("/v1/auth/response", &req, None).await
    }

    async fn challenge(&self, u: &User) -> Reply {
        let req = GetChallengeRequest::new(&u.keys.user_id).unwrap();
        self.post("/v1/auth/challenge", &req, None).await
    }

    async fn logout(&self, bearer: &str) -> Reply {
        self.post("/v1/auth/logout", &der::asn1::Null, Some(bearer))
            .await
    }

    fn compose(&self, sender: &mut User, to: &[&User], files: &[Attachment<'_>]) -> send::Outgoing {
        let lookups: Vec<Lookup<'_>> = to
            .iter()
            .map(|u| Lookup {
                user_id: u.keys.user_id,
                cert_sig: &u.cert_sig,
                cert_enc: &u.cert_enc,
            })
            .collect();
        let mut curve = Curve257::new().unwrap();
        send::compose(
            &mut sender.backend,
            &mut curve,
            &self.ca.cert,
            self.clock.load(Ordering::SeqCst),
            &Sender {
                user_id: sender.keys.user_id,
                cert_sig: &sender.cert_sig,
                cert_enc: &sender.cert_enc,
            },
            &lookups,
            &Draft {
                subject: "s",
                body: "b",
                attachments: files,
            },
        )
        .unwrap()
    }

    async fn submit(&self, env: &OuterEnvelope, bearer: &str) -> Reply {
        self.post("/v1/messages", env, Some(bearer)).await
    }

    fn set_now(&self, t: u64) {
        self.clock.store(t, Ordering::SeqCst);
    }

    /// Registers and logs in; the user and the bearer header value.
    async fn signed_in(&mut self, name: &str) -> (User, String) {
        let mut u = self.register(name).await;
        let token = self.login(&mut u).await;
        (u, token)
    }

    /// Alice's message to Bob with one blob, submitted and the blob not uploaded; both bearers.
    async fn submitted_with_blob(&mut self) -> (send::Outgoing, String, String) {
        let (mut alice, token_a) = self.signed_in("Alice").await;
        let (bob, token_b) = self.signed_in("Bob").await;
        let files = [Attachment {
            name: "a",
            media_type: "text/plain",
            data: b"hello",
        }];
        let out = self.compose(&mut alice, &[&bob], &files);
        self.submit(&out.envelope, &token_a)
            .await
            .ok::<SubmitMessageResponse>();
        (out, token_a, token_b)
    }

    async fn put_blob(&self, blob_id: &[u8; 16], data: Vec<u8>, bearer: &str) -> Reply {
        let path = protocol::api::Endpoint::upload_blob_path(blob_id);
        let media_type = Some(protocol::api::BLOB_MEDIA_TYPE);
        self.call(Method::PUT, &path, media_type, data, Some(bearer))
            .await
    }

    async fn list(&self, cursor: u64, bearer: &str) -> Reply {
        let req = ListMessagesRequest { cursor };
        self.post("/v1/messages/list", &req, Some(bearer)).await
    }

    async fn fetch_message(&self, id: &[u8; 16], bearer: &str) -> Reply {
        let req = FetchMessageRequest::new(id).unwrap();
        self.post("/v1/messages/fetch", &req, Some(bearer)).await
    }

    async fn fetch_blob(&self, id: &[u8; 16], bearer: &str) -> Reply {
        let req = FetchBlobRequest::new(id).unwrap();
        self.post("/v1/blobs/fetch", &req, Some(bearer)).await
    }
}

fn message_id(env: &OuterEnvelope) -> protocol::keys::MessageId {
    env.header.check().unwrap().message_id
}

// ---- Transport rules ----

#[tokio::test]
async fn unknown_path_and_wrong_method_are_404_not_found() {
    let Some(app) = app().await else {
        return;
    };
    app.call(
        Method::POST,
        "/v1/nothing",
        Some(protocol::api::DER_MEDIA_TYPE),
        vec![0x30, 0x00],
        None,
    )
    .await
    .expect(404, ApiErrorReason::NotFound);
    app.call(Method::GET, "/v1/messages", None, vec![], None)
        .await
        .expect(404, ApiErrorReason::NotFound);
}

#[tokio::test]
async fn wrong_media_type_trailing_bytes_and_oversized_body_are_400_rejected() {
    let Some(app) = app().await else {
        return;
    };
    let der = GetChallengeRequest::new(&[1u8; 32])
        .unwrap()
        .to_der()
        .unwrap();
    app.call(
        Method::POST,
        "/v1/auth/challenge",
        Some("application/json"),
        der.clone(),
        None,
    )
    .await
    .expect(400, ApiErrorReason::Rejected);
    let mut trailing = der.clone();
    trailing.push(0);
    app.call(
        Method::POST,
        "/v1/auth/challenge",
        Some(protocol::api::DER_MEDIA_TYPE),
        trailing,
        None,
    )
    .await
    .expect(400, ApiErrorReason::Rejected);
    let big = vec![0u8; protocol::api::MAX_DER_BODY + 1];
    app.call(
        Method::POST,
        "/v1/auth/challenge",
        Some(protocol::api::DER_MEDIA_TYPE),
        big,
        None,
    )
    .await
    .expect(400, ApiErrorReason::Rejected);
}

#[tokio::test]
async fn session_token_missing_forged_or_expired_is_401_session_invalid() {
    let Some(mut app) = app().await else {
        return;
    };
    let mut alice = app.register("Alice").await;
    let req = ListMessagesRequest { cursor: 0 };
    app.post("/v1/messages/list", &req, None)
        .await
        .expect(401, ApiErrorReason::SessionInvalid);
    app.post("/v1/messages/list", &req, Some("Bearer not-base64url!"))
        .await
        .expect(401, ApiErrorReason::SessionInvalid);
    // a token under another key
    let forged = protocol::auth::SessionToken::issue(
        &[9u8; 32],
        protocol::auth::SessionTokenBody::new(
            &alice.keys.user_id,
            time::generalized(NOW).unwrap(),
            time::generalized(NOW + 100).unwrap(),
            &[1u8; 16],
        )
        .unwrap(),
    )
    .unwrap();
    app.post(
        "/v1/messages/list",
        &req,
        Some(&protocol::api::header_value(&forged).unwrap()),
    )
    .await
    .expect(401, ApiErrorReason::SessionInvalid);
    // a genuine token, expired
    let token = app.login(&mut alice).await;
    app.list(0, &token).await.ok::<ListMessagesResponse>();
    app.set_now(NOW + T_SESSION);
    app.list(0, &token)
        .await
        .expect(401, ApiErrorReason::SessionInvalid);
    assert_eq!(*app.k_session, [3u8; 32]);
}

// ---- Get challenge ----

#[tokio::test]
async fn challenge_for_unlisted_user_is_403_sender_revoked() {
    let Some(app) = app().await else {
        return;
    };
    app.post(
        "/v1/auth/challenge",
        &GetChallengeRequest::new(&[1u8; 32]).unwrap(),
        None,
    )
    .await
    .expect(403, ApiErrorReason::SenderRevoked);
}

// ---- Submit auth response ----

#[tokio::test]
async fn auth_response_with_unissued_reused_or_old_nonce_is_401_challenge_invalid() {
    let Some(mut app) = app().await else {
        return;
    };
    let mut alice = app.register("Alice").await;
    let sig = [0u8; 64];
    // not issued
    app.post(
        "/v1/auth/response",
        &AuthenticateRequest::new(&[5u8; 32], &sig).unwrap(),
        None,
    )
    .await
    .expect(401, ApiErrorReason::ChallengeInvalid);
    // reused: a failed attempt uses the nonce up
    let ch: GetChallengeResponse = app
        .post(
            "/v1/auth/challenge",
            &GetChallengeRequest::new(&alice.keys.user_id).unwrap(),
            None,
        )
        .await
        .ok();
    let challenge = ch.challenge().unwrap();
    let good = challenge
        .respond(
            &mut alice.backend,
            &alice.keys.sig_key,
            &alice.keys.user_id,
            &CB,
        )
        .unwrap();
    app.post(
        "/v1/auth/response",
        &AuthenticateRequest::new(&challenge.nonce, &sig).unwrap(),
        None,
    )
    .await
    .expect(401, ApiErrorReason::AuthenticationFailed);
    app.post(
        "/v1/auth/response",
        &AuthenticateRequest::new(&challenge.nonce, &good).unwrap(),
        None,
    )
    .await
    .expect(401, ApiErrorReason::ChallengeInvalid);
    // older than 60 s
    let ch: GetChallengeResponse = app
        .post(
            "/v1/auth/challenge",
            &GetChallengeRequest::new(&alice.keys.user_id).unwrap(),
            None,
        )
        .await
        .ok();
    let challenge = ch.challenge().unwrap();
    let good = challenge
        .respond(
            &mut alice.backend,
            &alice.keys.sig_key,
            &alice.keys.user_id,
            &CB,
        )
        .unwrap();
    app.set_now(NOW + 61);
    app.post(
        "/v1/auth/response",
        &AuthenticateRequest::new(&challenge.nonce, &good).unwrap(),
        None,
    )
    .await
    .expect(401, ApiErrorReason::ChallengeInvalid);
}

#[tokio::test]
async fn auth_response_of_a_user_revoked_meanwhile_is_403_sender_revoked() {
    let Some(mut app) = app().await else {
        return;
    };
    let mut alice = app.register("Alice").await;
    let ch: GetChallengeResponse = app
        .post(
            "/v1/auth/challenge",
            &GetChallengeRequest::new(&alice.keys.user_id).unwrap(),
            None,
        )
        .await
        .ok();
    let challenge = ch.challenge().unwrap();
    let sig = challenge
        .respond(
            &mut alice.backend,
            &alice.keys.sig_key,
            &alice.keys.user_id,
            &CB,
        )
        .unwrap();
    revoke(&mut app, &[&alice], 1).await;
    app.post(
        "/v1/auth/response",
        &AuthenticateRequest::new(&challenge.nonce, &sig).unwrap(),
        None,
    )
    .await
    .expect(403, ApiErrorReason::SenderRevoked);
}

#[tokio::test]
async fn auth_response_with_invalid_certificate_or_signature_is_401_authentication_failed() {
    let Some(mut app) = app().await else {
        return;
    };
    let mut alice = app.register("Alice").await;
    // wrong channel binding
    let ch: GetChallengeResponse = app
        .post(
            "/v1/auth/challenge",
            &GetChallengeRequest::new(&alice.keys.user_id).unwrap(),
            None,
        )
        .await
        .ok();
    let challenge = ch.challenge().unwrap();
    let other_connection = challenge
        .respond(
            &mut alice.backend,
            &alice.keys.sig_key,
            &alice.keys.user_id,
            &[8u8; 32],
        )
        .unwrap();
    app.post(
        "/v1/auth/response",
        &AuthenticateRequest::new(&challenge.nonce, &other_connection).unwrap(),
        None,
    )
    .await
    .expect(401, ApiErrorReason::AuthenticationFailed);
    // Cert_sig expired at the time of the check: the user is no longer listed (rule 5, spec 4.6)
    app.set_now(NOW + 3 * TWO_YEARS);
    app.post(
        "/v1/auth/challenge",
        &GetChallengeRequest::new(&alice.keys.user_id).unwrap(),
        None,
    )
    .await
    .expect(403, ApiErrorReason::SenderRevoked);
}

#[tokio::test]
async fn auth_success_returns_a_working_token_and_the_server_time() {
    let Some(mut app) = app().await else {
        return;
    };
    let mut alice = app.register("Alice").await;
    let ch: GetChallengeResponse = app
        .post(
            "/v1/auth/challenge",
            &GetChallengeRequest::new(&alice.keys.user_id).unwrap(),
            None,
        )
        .await
        .ok();
    assert_eq!(ch.server_id, "mail.example");
    let challenge = ch.challenge().unwrap();
    assert_eq!(challenge.issued_at, NOW);
    let sig = challenge
        .respond(
            &mut alice.backend,
            &alice.keys.sig_key,
            &alice.keys.user_id,
            &CB,
        )
        .unwrap();
    let a: AuthenticateResponse = app
        .post(
            "/v1/auth/response",
            &AuthenticateRequest::new(&challenge.nonce, &sig).unwrap(),
            None,
        )
        .await
        .ok();
    assert_eq!(time::from_generalized(&a.server_time), NOW);
    assert_eq!(
        a.session_token.verify(&app.k_session, NOW).unwrap(),
        alice.keys.user_id
    );
    let token = protocol::api::header_value(&a.session_token).unwrap();
    app.list(0, &token).await.ok::<ListMessagesResponse>();
}

// ---- Logout, inactivity and the cooldown (5.5.1, 5.5.2) ----

#[tokio::test]
async fn a_session_unused_for_longer_than_t_idle_ends_and_each_use_keeps_it_open() {
    use protocol::auth::T_IDLE_SECS;
    let Some(mut app) = app().await else {
        return;
    };
    let mut alice = app.register("Alice").await;
    let used = app.login(&mut alice).await;
    let idle = app.login(&mut alice).await;
    // a use just within T_idle keeps the session open for T_idle from then
    app.set_now(NOW + T_IDLE_SECS);
    app.list(0, &used).await.ok::<ListMessagesResponse>();
    app.set_now(NOW + T_IDLE_SECS + 1);
    app.list(0, &idle)
        .await
        .expect(401, ApiErrorReason::SessionInvalid);
    app.list(0, &used).await.ok::<ListMessagesResponse>();
    // ended, not only idle: a later use does not bring it back
    app.set_now(NOW + 1);
    app.list(0, &idle)
        .await
        .expect(401, ApiErrorReason::SessionInvalid);
}

#[tokio::test]
async fn logout_and_crls_end_sessions_and_a_session_never_opened_is_401() {
    let Some(mut app) = app().await else {
        return;
    };
    let mut alice = app.register("Alice").await;
    let first = app.login(&mut alice).await;
    let second = app.login(&mut alice).await;
    // a CRL ends the sessions of the users it removes; the answer still says why
    let (bob, token_b) = app.signed_in("Bob").await;
    revoke(&mut app, &[&bob], 1).await;
    app.list(0, &token_b)
        .await
        .expect(403, ApiErrorReason::SenderRevoked);
    let r: LogoutResponse = app.logout(&first).await.ok();
    assert_eq!(time::from_generalized(&r.ended_at), NOW);
    app.list(0, &first)
        .await
        .expect(401, ApiErrorReason::SessionInvalid);
    app.logout(&first)
        .await
        .expect(401, ApiErrorReason::SessionInvalid);
    app.list(0, &second).await.ok::<ListMessagesResponse>();
    // a genuine mac over a token the server never opened a session for
    let never = protocol::auth::SessionToken::issue(
        &app.k_session,
        protocol::auth::SessionTokenBody::new(
            &alice.keys.user_id,
            time::generalized(NOW).unwrap(),
            time::generalized(NOW + 100).unwrap(),
            &[1u8; 16],
        )
        .unwrap(),
    )
    .unwrap();
    app.list(0, &protocol::api::header_value(&never).unwrap())
        .await
        .expect(401, ApiErrorReason::SessionInvalid);
}

#[tokio::test]
async fn n_fail_failed_authentications_in_a_row_put_the_user_id_in_cooldown() {
    use protocol::auth::{N_FAIL, T_COOLDOWN_SECS, T_FAIL_SECS};
    let Some(mut app) = app().await else {
        return;
    };
    const WRONG: [u8; 32] = [8u8; 32];
    let mut alice = app.register("Alice").await;
    let open = app.login(&mut alice).await;
    // a success resets the count
    for _ in 1..N_FAIL {
        app.answer(&mut alice, &WRONG)
            .await
            .expect(401, ApiErrorReason::AuthenticationFailed);
    }
    app.login(&mut alice).await;
    for _ in 1..N_FAIL {
        app.answer(&mut alice, &WRONG)
            .await
            .expect(401, ApiErrorReason::AuthenticationFailed);
    }
    // a challenge taken before the cooldown is refused during it
    let ch: GetChallengeResponse = app.challenge(&alice).await.ok();
    let challenge = ch.challenge().unwrap();
    let sig = challenge
        .respond(
            &mut alice.backend,
            &alice.keys.sig_key,
            &alice.keys.user_id,
            &CB,
        )
        .unwrap();
    app.answer(&mut alice, &WRONG)
        .await
        .expect(401, ApiErrorReason::AuthenticationFailed);
    app.challenge(&alice)
        .await
        .expect(403, ApiErrorReason::AuthCooldown);
    let req = AuthenticateRequest::new(&challenge.nonce, &sig).unwrap();
    app.post("/v1/auth/response", &req, None)
        .await
        .expect(403, ApiErrorReason::AuthCooldown);
    // the session opened before the cooldown stays
    app.list(0, &open).await.ok::<ListMessagesResponse>();
    // the cooldown ends by itself
    app.set_now(NOW + T_COOLDOWN_SECS - 1);
    app.challenge(&alice)
        .await
        .expect(403, ApiErrorReason::AuthCooldown);
    app.set_now(NOW + T_COOLDOWN_SECS);
    app.login(&mut alice).await;
    // a failure T_fail after the one before starts the count again
    for _ in 1..N_FAIL {
        app.answer(&mut alice, &WRONG)
            .await
            .expect(401, ApiErrorReason::AuthenticationFailed);
    }
    app.set_now(NOW + T_COOLDOWN_SECS + T_FAIL_SECS);
    app.answer(&mut alice, &WRONG)
        .await
        .expect(401, ApiErrorReason::AuthenticationFailed);
    app.challenge(&alice).await.ok::<GetChallengeResponse>();
}

// ---- Lookup certificates ----

#[tokio::test]
async fn lookup_with_repeated_ids_is_400_rejected_and_returns_only_listed_users() {
    let Some(mut app) = app().await else {
        return;
    };
    let (_, token) = app.signed_in("Alice").await;
    let bob = app.register("Bob").await;
    let repeated = LookupCertificatesRequest {
        user_ids: vec![
            der::asn1::OctetString::new(bob.keys.user_id).unwrap(),
            der::asn1::OctetString::new(bob.keys.user_id).unwrap(),
        ],
    };
    app.post("/v1/certificates/lookup", &repeated, Some(&token))
        .await
        .expect(400, ApiErrorReason::Rejected);
    let r: LookupCertificatesResponse = app
        .post(
            "/v1/certificates/lookup",
            &LookupCertificatesRequest::new(&[bob.keys.user_id, [0u8; 32]]).unwrap(),
            Some(&token),
        )
        .await
        .ok();
    assert_eq!(r.found.len(), 1);
    assert_eq!(r.found[0].cert_sig, bob.cert_sig);
    assert_eq!(r.found[0].cert_enc, bob.cert_enc);
}

// ---- Submit message ----

#[tokio::test]
async fn submit_with_bad_header_fields_is_400_rejected() {
    let Some(mut app) = app().await else {
        return;
    };
    let (mut alice, token) = app.signed_in("Alice").await;
    let bob = app.register("Bob").await;
    let env = app.compose(&mut alice, &[&bob], &[]).envelope;

    let mut bad = env.clone();
    bad.header.version = 2;
    app.submit(&bad, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
    let mut bad = env.clone();
    bad.header.suite_id = 0;
    app.submit(&bad, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
    let mut bad = env.clone();
    bad.content.content_type = protocol::pki::algs::ID_SIGNED_DATA;
    app.submit(&bad, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
    let mut bad = env.clone();
    bad.header.recipients.push(bad.header.recipients[0].clone());
    app.submit(&bad, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
    let mut bad = env.clone();
    for i in 0..protocol::api::MAX_RECIPIENTS as u8 {
        bad.header
            .recipients
            .push(der::asn1::OctetString::new([i; 32]).unwrap());
    }
    app.submit(&bad, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
    let mut bad = env.clone();
    bad.header.blob_ids = vec![
        der::asn1::OctetString::new([1u8; 16]).unwrap(),
        der::asn1::OctetString::new([1u8; 16]).unwrap(),
    ];
    app.submit(&bad, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
    let mut bad = env.clone();
    for i in 0..=protocol::api::MAX_BLOB_IDS as u8 {
        bad.header
            .blob_ids
            .push(der::asn1::OctetString::new([i; 16]).unwrap());
    }
    app.submit(&bad, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
}

#[tokio::test]
async fn submit_of_a_taken_message_id_is_409_duplicate_unless_the_same_retry() {
    let Some(mut app) = app().await else {
        return;
    };
    let (mut alice, token_a) = app.signed_in("Alice").await;
    let (bob, token_b) = app.signed_in("Bob").await;
    let env = app.compose(&mut alice, &[&bob], &[]).envelope;
    let first: SubmitMessageResponse = app.submit(&env, &token_a).await.ok();
    assert_eq!(first.message_id.as_bytes(), message_id(&env));
    // the same submission again is a retry
    let again: SubmitMessageResponse = app.submit(&env, &token_a).await.ok();
    assert_eq!(again, first);
    // another submitter, same id
    app.submit(&env, &token_b)
        .await
        .expect(409, ApiErrorReason::Duplicate);
    // same submitter, different body
    let mut changed = env.clone();
    changed.header.recipients.pop();
    app.submit(&changed, &token_a)
        .await
        .expect(409, ApiErrorReason::Duplicate);
    // after T_dup the id is free again, with no sweep having run
    app.set_now(NOW + server::store::T_DUP);
    let token_a = app.login(&mut alice).await;
    let fresh: SubmitMessageResponse = app.submit(&env, &token_a).await.ok();
    assert_eq!(fresh.message_id, first.message_id);
    assert_ne!(fresh.submitted_at, first.submitted_at);
}

#[tokio::test]
async fn submit_by_a_non_recipient_is_403_not_recipient() {
    let Some(mut app) = app().await else {
        return;
    };
    let mut alice = app.register("Alice").await;
    let (_, token_b) = app.signed_in("Bob").await;
    let carol = app.register("Carol").await;
    let env = app.compose(&mut alice, &[&carol], &[]).envelope;
    app.submit(&env, &token_b)
        .await
        .expect(403, ApiErrorReason::NotRecipient);
}

#[tokio::test]
async fn submit_whose_recipient_entries_do_not_match_recipients_is_400_rejected() {
    let Some(mut app) = app().await else {
        return;
    };
    let (mut alice, token) = app.signed_in("Alice").await;
    let bob = app.register("Bob").await;
    let carol = app.register("Carol").await;
    // sealed for Alice and Bob
    let env = app.compose(&mut alice, &[&bob], &[]).envelope;
    // listed for Alice and Carol: every recipient is listed, Bob's entry names no listed recipient
    let mut swapped = env.clone();
    swapped.header.recipients[0] = der::asn1::OctetString::new(carol.keys.user_id).unwrap();
    app.submit(&swapped, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
    // a listed recipient without an entry
    let mut extra = env.clone();
    extra
        .header
        .recipients
        .push(der::asn1::OctetString::new(carol.keys.user_id).unwrap());
    app.submit(&extra, &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
    // the matching envelope is accepted
    app.submit(&env, &token).await.ok::<SubmitMessageResponse>();
}

#[tokio::test]
async fn submit_to_an_unlisted_recipient_is_404_recipient_unknown_naming_them() {
    let Some(mut app) = app().await else {
        return;
    };
    let (mut alice, token) = app.signed_in("Alice").await;
    let dave = enroll(&mut app.ca, "Dave"); // enrolled, never uploaded
    let env = app.compose(&mut alice, &[&dave], &[]).envelope;
    let e = app
        .submit(&env, &token)
        .await
        .expect(404, ApiErrorReason::RecipientUnknown);
    assert_eq!(e.user_ids.len(), 1);
    assert_eq!(e.user_ids[0].as_bytes(), dave.keys.user_id);
}

// ---- Upload blob ----

#[tokio::test]
async fn upload_blob_with_bad_id_or_oversized_body_is_400_rejected() {
    let Some(mut app) = app().await else {
        return;
    };
    let (_, token) = app.signed_in("Alice").await;
    // not lowercase hex as sent, even when it decodes to some
    for path in [
        "/v1/blobs/zz".to_owned(),
        format!("/v1/blobs/{}", "%61".repeat(32)),
    ] {
        let media_type = Some(protocol::api::BLOB_MEDIA_TYPE);
        app.call(Method::PUT, &path, media_type, vec![1], Some(&token))
            .await
            .expect(400, ApiErrorReason::Rejected);
    }
    app.put_blob(&[1u8; 16], vec![0u8; protocol::api::MAX_BLOB + 1], &token)
        .await
        .expect(400, ApiErrorReason::Rejected);
}

#[tokio::test]
async fn upload_of_an_undeclared_or_foreign_blob_is_404_blob_unknown_naming_it() {
    let Some(mut app) = app().await else {
        return;
    };
    let (out, token_a, token_b) = app.submitted_with_blob().await;
    let (blob_id, blob) = &out.blobs[0];
    // undeclared
    let e = app
        .put_blob(&[9u8; 16], blob.clone(), &token_a)
        .await
        .expect(404, ApiErrorReason::BlobUnknown);
    assert_eq!(e.blob_ids[0].as_bytes(), [9u8; 16]);
    // declared by Alice, uploaded by Bob
    let e = app
        .put_blob(blob_id, blob.clone(), &token_b)
        .await
        .expect(404, ApiErrorReason::BlobUnknown);
    assert_eq!(e.blob_ids[0].as_bytes(), blob_id);
}

#[tokio::test]
async fn blob_upload_makes_the_message_visible_and_a_different_reupload_is_409_duplicate() {
    let Some(mut app) = app().await else {
        return;
    };
    let (out, token_a, token_b) = app.submitted_with_blob().await;
    let id = message_id(&out.envelope);
    let (blob_id, blob) = &out.blobs[0];
    // not visible yet
    let list: ListMessagesResponse = app.list(0, &token_b).await.ok();
    assert!(list.messages.is_empty());
    app.fetch_message(&id, &token_b)
        .await
        .expect(404, ApiErrorReason::NotFound);
    app.fetch_blob(blob_id, &token_b)
        .await
        .expect(404, ApiErrorReason::NotFound);
    // upload
    let up: UploadBlobResponse = app.put_blob(blob_id, blob.clone(), &token_a).await.ok();
    assert_eq!(up.size, blob.len() as u64);
    // the same bytes again are fine, different bytes are a duplicate
    app.put_blob(blob_id, blob.clone(), &token_a)
        .await
        .ok::<UploadBlobResponse>();
    let mut other = blob.clone();
    other[0] ^= 1;
    app.put_blob(blob_id, other, &token_a)
        .await
        .expect(409, ApiErrorReason::Duplicate);
    // now visible, fetchable, with the blob
    let list: ListMessagesResponse = app.list(0, &token_b).await.ok();
    assert_eq!(list.messages.len(), 1);
    assert_eq!(list.messages[0].message_id.as_bytes(), id);
    assert!(!list.more);
    let fetched = app.fetch_message(&id, &token_b).await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(fetched.body.as_ref(), out.envelope.to_der().unwrap());
    let got = app.fetch_blob(blob_id, &token_b).await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(
        got.content_type.as_deref(),
        Some(protocol::api::BLOB_MEDIA_TYPE)
    );
    assert_eq!(got.body.as_ref(), blob.as_slice());
}

// ---- List, fetch ----

#[tokio::test]
async fn list_pages_in_submission_order_with_the_cursor_and_more_flag() {
    let Some(mut app) = app().await else {
        return;
    };
    let (mut alice, token_a) = app.signed_in("Alice").await;
    let (bob, token_b) = app.signed_in("Bob").await;
    // one real envelope, re-labelled with fresh message ids: the server does not open the content
    let base = app.compose(&mut alice, &[&bob], &[]).envelope;
    let n = protocol::api::MAX_LIST_ENTRIES + 1;
    let mut ids = Vec::new();
    for i in 0..n {
        let mut env = base.clone();
        let mut id = [0u8; 16];
        id[..2].copy_from_slice(&(i as u16).to_be_bytes());
        env.header.message_id = der::asn1::OctetString::new(id).unwrap();
        app.submit(&env, &token_a)
            .await
            .ok::<SubmitMessageResponse>();
        ids.push(id);
    }
    let page: ListMessagesResponse = app.list(0, &token_b).await.ok();
    assert_eq!(page.messages.len(), protocol::api::MAX_LIST_ENTRIES);
    assert!(page.more);
    assert_eq!(page.messages[0].message_id.as_bytes(), ids[0]);
    let rest: ListMessagesResponse = app.list(page.cursor, &token_b).await.ok();
    assert_eq!(rest.messages.len(), 1);
    assert_eq!(rest.messages[0].message_id.as_bytes(), ids[n - 1]);
    assert!(!rest.more);
    // Alice is a recipient too and sees the same
    let mine: ListMessagesResponse = app.list(rest.cursor, &token_a).await.ok();
    assert!(mine.messages.is_empty());
}

#[tokio::test]
async fn fetch_of_a_missing_expired_or_foreign_message_is_404_not_found() {
    let Some(mut app) = app().await else {
        return;
    };
    let (mut alice, token_a) = app.signed_in("Alice").await;
    let (mut bob, token_b) = app.signed_in("Bob").await;
    let (_, token_c) = app.signed_in("Carol").await;
    let env = app.compose(&mut alice, &[&bob], &[]).envelope;
    let id = message_id(&env);
    // does not exist yet
    app.fetch_message(&id, &token_b)
        .await
        .expect(404, ApiErrorReason::NotFound);
    app.submit(&env, &token_a)
        .await
        .ok::<SubmitMessageResponse>();
    // not a recipient
    app.fetch_message(&id, &token_c)
        .await
        .expect(404, ApiErrorReason::NotFound);
    // a recipient
    assert_eq!(
        app.fetch_message(&id, &token_b).await.status,
        StatusCode::OK
    );
    // expired
    app.set_now(NOW + protocol::time::TTL_SECS);
    let token_b = app.login(&mut bob).await;
    app.fetch_message(&id, &token_b)
        .await
        .expect(404, ApiErrorReason::NotFound);
}

// ---- CA uploads ----

#[tokio::test]
async fn certificate_upload_failing_profile_signature_validity_or_binding_is_400_invalid() {
    let Some(mut app) = app().await else {
        return;
    };
    // signed by another CA
    let mut other = new_ca("Other CA");
    let stranger = enroll(&mut other, "Stranger");
    app.upload_pair(&stranger)
        .await
        .expect(400, ApiErrorReason::Invalid);
    // before notBefore
    let early = enroll(&mut app.ca, "Early");
    app.set_now(NOW - 3600);
    app.upload_pair(&early)
        .await
        .expect(400, ApiErrorReason::Invalid);
    app.set_now(NOW);
    // two kinds swapped: Cert_enc where Cert_sig is expected
    let alice = enroll(&mut app.ca, "Alice");
    let swapped = UserCertificates {
        cert_sig: alice.cert_enc.clone(),
        cert_enc: alice.cert_sig.clone(),
    };
    app.post("/v1/certificates", &swapped, None)
        .await
        .expect(400, ApiErrorReason::Invalid);
    // subjects differ: Alice's Cert_sig with Bob's Cert_enc
    let bob = enroll(&mut app.ca, "Bob");
    let mixed = UserCertificates {
        cert_sig: alice.cert_sig.clone(),
        cert_enc: bob.cert_enc.clone(),
    };
    app.post("/v1/certificates", &mixed, None)
        .await
        .expect(400, ApiErrorReason::Invalid);
}

#[tokio::test]
async fn certificate_upload_of_a_revoked_or_differently_listed_user_is_409() {
    let Some(mut app) = app().await else {
        return;
    };
    let alice = app.register("Alice").await;
    // the same pair again is idempotent
    app.upload_pair(&alice)
        .await
        .ok::<UploadCertificatesResponse>();
    // the same UserID with another Cert_enc
    let mut other_enc = SoftBackend::new(Box::new(KeyStore::new())).unwrap();
    let (_, enc_point) = other_enc.generate(KeyUsage::Derive).unwrap();
    let applicant = Applicant {
        subject: alice.cert_sig.user_subject().unwrap(),
        pk_sig: alice.keys.sig_point,
        pk_enc: enc_point,
    };
    let (cert_sig2, cert_enc2) = applicant
        .issue(
            &mut app.ca.backend,
            &app.ca.cert,
            &app.ca.key,
            NOW - 60,
            NOW + TWO_YEARS,
        )
        .unwrap();
    let pair2 = UserCertificates {
        cert_sig: cert_sig2,
        cert_enc: cert_enc2,
    };
    app.post("/v1/certificates", &pair2, None)
        .await
        .expect(409, ApiErrorReason::Duplicate);
    // after revocation both the old pair and a new pair for the UserID are refused
    revoke(&mut app, &[&alice], 1).await;
    app.upload_pair(&alice)
        .await
        .expect(409, ApiErrorReason::CertificateRevoked);
    app.post("/v1/certificates", &pair2, None)
        .await
        .expect(409, ApiErrorReason::CertificateRevoked);
}

/// Issues and uploads a CRL revoking the certificates of `users`.
async fn revoke(app: &mut App, users: &[&User], number: u64) -> UploadCrlResponse {
    let revoked: Vec<crl::Revoked> = users
        .iter()
        .flat_map(|u| [&u.cert_sig, &u.cert_enc])
        .map(|c| crl::Revoked {
            serial: c.tbs_certificate.serial_number.as_bytes().to_vec(),
            revoked_at: NOW,
            reason: CrlReason::KeyCompromise,
        })
        .collect();
    let tbs = crl::build(&app.ca.cert, NOW, number, &revoked).unwrap();
    let list = crl::issue(&mut app.ca.backend, &app.ca.key, tbs).unwrap();
    app.post("/v1/crl", &list, None).await.ok()
}

#[tokio::test]
async fn crl_from_another_ca_is_400_invalid_and_a_stale_number_is_409_stale_crl() {
    let Some(mut app) = app().await else {
        return;
    };
    let alice = app.register("Alice").await;
    let mut other = new_ca("Other CA");
    let tbs = crl::build(&other.cert, NOW, 1, &[]).unwrap();
    let foreign = crl::issue(&mut other.backend, &other.key, tbs).unwrap();
    app.post("/v1/crl", &foreign, None)
        .await
        .expect(400, ApiErrorReason::Invalid);
    let r = revoke(&mut app, &[&alice], 5).await;
    assert_eq!(r.crl_number, 5);
    assert_eq!(r.removed.len(), 1);
    assert_eq!(r.removed[0].as_bytes(), alice.keys.user_id);
    let tbs = crl::build(&app.ca.cert, NOW, 5, &[]).unwrap();
    let stale = crl::issue(&mut app.ca.backend, &app.ca.key, tbs).unwrap();
    app.post("/v1/crl", &stale, None)
        .await
        .expect(409, ApiErrorReason::StaleCrl);
}

#[tokio::test]
async fn revoked_users_lose_their_sessions_challenges_and_recipient_status() {
    let Some(mut app) = app().await else {
        return;
    };
    let (mut alice, token_a) = app.signed_in("Alice").await;
    let (bob, token_b) = app.signed_in("Bob").await;
    let env = app.compose(&mut alice, &[&bob], &[]).envelope;
    revoke(&mut app, &[&bob], 1).await;
    // Bob's session and challenges fail
    app.list(0, &token_b)
        .await
        .expect(403, ApiErrorReason::SenderRevoked);
    app.post(
        "/v1/auth/challenge",
        &GetChallengeRequest::new(&bob.keys.user_id).unwrap(),
        None,
    )
    .await
    .expect(403, ApiErrorReason::SenderRevoked);
    // Bob is refused as a recipient
    let e = app
        .submit(&env, &token_a)
        .await
        .expect(404, ApiErrorReason::RecipientUnknown);
    assert_eq!(e.user_ids[0].as_bytes(), bob.keys.user_id);
    // and is no longer looked up
    let r: LookupCertificatesResponse = app
        .post(
            "/v1/certificates/lookup",
            &LookupCertificatesRequest::new(&[bob.keys.user_id]).unwrap(),
            Some(&token_a),
        )
        .await
        .ok();
    assert!(r.found.is_empty());
}

#[tokio::test]
async fn a_user_who_has_not_authenticated_for_t_inactive_is_disabled() {
    use protocol::auth::T_INACTIVE_SECS;
    let Some(mut app) = app().await else {
        return;
    };
    let (mut alice, _) = app.signed_in("Alice").await;
    let (bob, _) = app.signed_in("Bob").await;
    let carol = app.register("Carol").await;
    // Alice authenticates again just within T_inactive; Bob and Carol, listed but never back, don't
    app.set_now(NOW + T_INACTIVE_SECS - 1);
    let token_a = app.login(&mut alice).await;
    app.set_now(NOW + T_INACTIVE_SECS);
    app.challenge(&bob)
        .await
        .expect(403, ApiErrorReason::UserInactive);
    app.challenge(&carol)
        .await
        .expect(403, ApiErrorReason::UserInactive);
    let env = app.compose(&mut alice, &[&bob], &[]).envelope;
    let e = app
        .submit(&env, &token_a)
        .await
        .expect(404, ApiErrorReason::RecipientUnknown);
    assert_eq!(e.user_ids[0].as_bytes(), bob.keys.user_id);
    let r: LookupCertificatesResponse = app
        .post(
            "/v1/certificates/lookup",
            &LookupCertificatesRequest::new(&[bob.keys.user_id]).unwrap(),
            Some(&token_a),
        )
        .await
        .ok();
    assert!(r.found.is_empty());
    // a revoked user is told so, inactive or not
    revoke(&mut app, &[&bob], 1).await;
    app.challenge(&bob)
        .await
        .expect(403, ApiErrorReason::SenderRevoked);
}

// ---- Enrolment (5.3) ----

use protocol::cms::ContentInfo;
use protocol::pki::enrolment::ca::{self as ca_side, CaKey, Finished};
use protocol::pki::enrolment::{user, Code, EnrolmentId, Invite};

/// An enrolment as the CA holds it.
fn held<'a>(
    code: &'a Code,
    invite: &'a Invite,
    messages: &'a [ContentInfo],
) -> ca_side::Enrolment<'a> {
    ca_side::Enrolment {
        code,
        invite,
        messages,
    }
}

impl Ca {
    /// The backend and the key the CA signs with.
    fn signer(&mut self) -> (&mut SoftBackend, CaKey<'_>) {
        let key = CaKey {
            cert: &self.cert,
            key: &self.key,
        };
        (&mut self.backend, key)
    }
}

/// An invitation of `app`'s CA for `name`, expiring in an hour.
fn invitation(ca: &mut Ca, name: &str) -> (Code, EnrolmentId, Invite) {
    let (backend, key) = ca.signer();
    let n = ca_side::invite(backend, key, name, 365, NOW + 3600, NOW).unwrap();
    (*n.code, n.enrolment_id, n.invite)
}

fn message(id: &EnrolmentId, m: &ContentInfo) -> EnrolmentMessage {
    EnrolmentMessage::new(id, m.clone()).unwrap()
}

impl App {
    async fn fetch(&self, ids: &[EnrolmentId]) -> Vec<Enrolment> {
        let r: FetchEnrolmentsResponse = self
            .post(
                "/v1/enrolment/fetch",
                &FetchEnrolmentsRequest::new(ids).unwrap(),
                None,
            )
            .await
            .ok();
        r.found
    }
}

#[tokio::test]
async fn enrolment_is_relayed_in_turn_and_retries_are_answered_alike() {
    let Some(mut app) = app().await else {
        return;
    };
    let mut curve = Curve257::new().unwrap();
    let (code, id, invite) = invitation(&mut app.ca, "Alice");
    let ack: EnrolmentAck = app.post("/v1/invites", &invite, None).await.ok();
    assert_eq!(ack.enrolment_id.as_bytes(), id);
    // the same invitation again is a retry; another one under the same id is a duplicate
    app.post("/v1/invites", &invite, None)
        .await
        .ok::<EnrolmentAck>();
    let other = Invite::sign(
        &mut app.ca.backend,
        &app.ca.key,
        &id,
        "Mallory",
        365,
        NOW + 3600,
    )
    .unwrap();
    app.post("/v1/invites", &other, None)
        .await
        .expect(409, ApiErrorReason::Duplicate);
    let found = app.fetch(&[id, [0u8; 16]]).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].invite, invite);
    assert!(found[0].messages.is_empty());

    // the user's requests; the decrypted challenge before the CA's challenge is out of turn
    let mut ub = SoftBackend::new(Box::new(KeyStore::new())).unwrap();
    let keys = UserKeys::generate(&mut ub).unwrap();
    let (first, exchange) = user::request(&mut ub, &keys, &invite, &code, NOW).unwrap();
    app.post("/v1/enrolment/pop", &message(&id, &first), None)
        .await
        .expect(409, ApiErrorReason::Duplicate);
    app.post("/v1/enrolment/request", &message(&id, &first), None)
        .await
        .ok::<EnrolmentAck>();
    app.post("/v1/enrolment/request", &message(&id, &first), None)
        .await
        .ok::<EnrolmentAck>();
    let (again, _) = user::request(&mut ub, &keys, &invite, &code, NOW).unwrap();
    app.post("/v1/enrolment/request", &message(&id, &again), None)
        .await
        .expect(409, ApiErrorReason::Duplicate);

    // a challenge not signed by CA_root is invalid; the CA's own is stored
    let (backend, key) = app.ca.signer();
    let (challenge, y) = ca_side::challenge(
        backend,
        &mut curve,
        key,
        held(&code, &invite, std::slice::from_ref(&first)),
        NOW,
    )
    .unwrap();
    let mut foreign = new_ca("Foreign CA");
    let fake = ca_side::reject(
        &mut foreign.backend,
        &foreign.key,
        &first,
        protocol::pki::enrolment::FailInfo::BadRequest,
        NOW,
    )
    .unwrap();
    app.post("/v1/enrolment/challenge", &message(&id, &fake), None)
        .await
        .expect(400, ApiErrorReason::Invalid);
    app.post("/v1/enrolment/challenge", &message(&id, &challenge), None)
        .await
        .ok::<EnrolmentAck>();

    // the answer, then the result
    let (answer, exchange) = user::answer_challenge(
        &mut ub,
        &mut curve,
        &app.ca.cert,
        &keys,
        &[first.clone(), challenge.clone()],
        &exchange,
        NOW,
    )
    .unwrap();
    app.post("/v1/enrolment/pop", &message(&id, &answer), None)
        .await
        .ok::<EnrolmentAck>();
    let (backend, key) = app.ca.signer();
    let Finished::Issued { response, .. } = ca_side::finish(
        backend,
        &mut curve,
        key,
        held(
            &code,
            &invite,
            &[first.clone(), challenge.clone(), answer.clone()],
        ),
        &y,
        NOW,
    )
    .unwrap() else {
        panic!("not issued");
    };
    app.post("/v1/enrolment/result", &message(&id, &response), None)
        .await
        .ok::<EnrolmentAck>();
    let found = app.fetch(&[id]).await;
    assert_eq!(
        found[0].messages,
        vec![first, challenge, answer, response.clone()]
    );
    user::read_certificates(
        &mut curve,
        &app.ca.cert,
        &keys,
        &invite,
        &exchange,
        &response,
    )
    .unwrap();
}

#[tokio::test]
async fn enrolment_refuses_foreign_invitations_expiry_and_a_reused_key() {
    let Some(mut app) = app().await else {
        return;
    };
    // an invitation of another CA, or outside (now, now + 7 days]
    let mut foreign = new_ca("Foreign CA");
    let (_, _, theirs) = invitation(&mut foreign, "Alice");
    app.post("/v1/invites", &theirs, None)
        .await
        .expect(400, ApiErrorReason::Invalid);
    let id = [9u8; 16];
    let late = Invite::sign(
        &mut app.ca.backend,
        &app.ca.key,
        &id,
        "A",
        1,
        NOW + 8 * 86400,
    )
    .unwrap();
    app.post("/v1/invites", &late, None)
        .await
        .expect(400, ApiErrorReason::Invalid);

    // a request for an unknown id, then one key pair under two invitations
    let (code, id, invite) = invitation(&mut app.ca, "Alice");
    let (code2, id2, invite2) = invitation(&mut app.ca, "Alice again");
    let mut ub = SoftBackend::new(Box::new(KeyStore::new())).unwrap();
    let keys = UserKeys::generate(&mut ub).unwrap();
    let (first, _) = user::request(&mut ub, &keys, &invite, &code, NOW).unwrap();
    app.post("/v1/enrolment/request", &message(&id, &first), None)
        .await
        .expect(404, ApiErrorReason::NotFound);
    for i in [&invite, &invite2] {
        app.post("/v1/invites", i, None).await.ok::<EnrolmentAck>();
    }
    app.post("/v1/enrolment/request", &message(&id, &first), None)
        .await
        .ok::<EnrolmentAck>();
    let (second, _) = user::request(&mut ub, &keys, &invite2, &code2, NOW).unwrap();
    app.post("/v1/enrolment/request", &message(&id2, &second), None)
        .await
        .expect(409, ApiErrorReason::Duplicate);

    // not a PKIData with the two requests
    let bare = ContentInfo {
        content_type: protocol::pki::algs::ID_DATA,
        content: der::asn1::Any::null(),
    };
    app.post("/v1/enrolment/request", &message(&id2, &bare), None)
        .await
        .expect(400, ApiErrorReason::Rejected);

    // after expiresAt nothing more is stored, but the enrolment is still returned
    app.clock.store(NOW + 3600, Ordering::SeqCst);
    app.post("/v1/enrolment/request", &message(&id2, &second), None)
        .await
        .expect(404, ApiErrorReason::NotFound);
    app.post("/v1/enrolment/request", &message(&id, &first), None)
        .await
        .expect(404, ApiErrorReason::NotFound);
    assert_eq!(app.fetch(&[id, id2]).await.len(), 2);
    app.post(
        "/v1/enrolment/fetch",
        &FetchEnrolmentsRequest::new(&[id, id]).unwrap(),
        None,
    )
    .await
    .expect(400, ApiErrorReason::Rejected);
}

#[tokio::test]
async fn enrolment_bodies_stop_at_8_kib_and_invitations_allow_the_clock_skew() {
    let Some(mut app) = app().await else {
        return;
    };
    // T_invite plus the 5 minutes of skew, and one second more
    for (ahead, stored) in [(7 * 86_400 + 300, true), (7 * 86_400 + 301, false)] {
        let id = [(ahead % 251) as u8; 16];
        let invite =
            Invite::sign(&mut app.ca.backend, &app.ca.key, &id, "A", 1, NOW + ahead).unwrap();
        let reply = app.post("/v1/invites", &invite, None).await;
        if stored {
            reply.ok::<EnrolmentAck>();
        } else {
            reply.expect(400, ApiErrorReason::Invalid);
        }
    }

    // the same certification requests, padded past 8 KiB and signed again: refused for size alone
    let (code, id, invite) = invitation(&mut app.ca, "Alice");
    app.post("/v1/invites", &invite, None)
        .await
        .ok::<EnrolmentAck>();
    let mut ub = SoftBackend::new(Box::new(KeyStore::new())).unwrap();
    let keys = UserKeys::generate(&mut ub).unwrap();
    let (first, _) = user::request(&mut ub, &keys, &invite, &code, NOW).unwrap();
    let (_, mut data) =
        protocol::pki::enrolment::cmc::open::<protocol::pki::enrolment::cmc::PkiData>(
            &first,
            protocol::pki::algs::ID_CCT_PKI_DATA,
        )
        .unwrap();
    data.other_msg_sequence.push(
        der::asn1::Any::encode_from(&der::asn1::OctetString::new(vec![0u8; 9000]).unwrap())
            .unwrap(),
    );
    let signed = protocol::cms::SignedData::sign(
        &mut ub,
        &keys.sig_key,
        protocol::pki::algs::ID_CCT_PKI_DATA,
        data.to_der().unwrap(),
        NOW,
        None,
    )
    .unwrap();
    let padded = ContentInfo::signed(&signed).unwrap();
    app.post("/v1/enrolment/request", &message(&id, &padded), None)
        .await
        .expect(400, ApiErrorReason::Rejected);
    app.post("/v1/enrolment/request", &message(&id, &first), None)
        .await
        .ok::<EnrolmentAck>();
}
