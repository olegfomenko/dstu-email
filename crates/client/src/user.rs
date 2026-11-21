//! The user role: one identity directory, a session with the server (5.5), sending (5.7) and
//! receiving (5.8) over the `protocol` flows, with the directory cache and the duplicate record of
//! `state`. A session that the server no longer accepts is renewed once and the call repeated.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use api::endpoint::Endpoint;
use api::types::{
    AuthenticateRequest, AuthenticateResponse, FetchBlobRequest, FetchMessageRequest,
    GetChallengeRequest, GetChallengeResponse, ListMessagesRequest, ListMessagesResponse,
    LookupCertificatesRequest, LookupCertificatesResponse, SubmitMessageResponse,
    UploadBlobResponse,
};
use api::{bearer, ApiErrorReason};
use crypto::soft::{FileStore, SoftBackend};
use crypto::KeyId;
use der::Encode;
use protocol::cert::Certificate;
use protocol::keys::{self, MessageId, UserId};
use protocol::outer::OuterEnvelope;
use protocol::receive::{self, Directory, Failure, Message, Receiver, Unreachable};
use protocol::send::{self, Draft, Lookup, Sender};
use protocol::time::{self, UnixSeconds};
use uapkic::dstu4145::Curve257;

use crate::http::Http;
use crate::state::{DirectoryCache, Pair, Profile, SeenAt, UserState, KEYS_FILE};
use crate::{Error, Result};

/// One entry of the mailbox after the verification order of 5.8.1: the message, or why it was not
/// one. Duplicates are not reported at all (check 12 drops them silently).
#[derive(Debug)]
pub struct Received {
    pub message_id: MessageId,
    pub submitted_at: UnixSeconds,
    pub outcome: std::result::Result<Message, Failure>,
}

pub struct User {
    dir: PathBuf,
    backend: SoftBackend,
    profile: Profile,
    sig_key: KeyId,
    enc_key: KeyId,
    http: RefCell<Http>,
    bearer: Option<String>,
    /// Server time minus local time, from the last authentication (transport rule 8).
    offset: i64,
    directory: RefCell<DirectoryCache>,
    state: UserState,
}

impl User {
    /// Opens the identity at `dir` under its wrapping key.
    pub fn open(dir: &Path, key: &[u8; 32]) -> Result<User> {
        let backend = SoftBackend::new(Box::new(FileStore::open(dir.join(KEYS_FILE), key)?))?;
        let profile = Profile::load(dir)?;
        let sig_key = profile.cert_sig.ski()?;
        let enc_key = profile.cert_enc.ski()?;
        let http = Http::new(profile.server.clone())?;
        let state = UserState::load(dir)?;
        Ok(User {
            dir: dir.to_path_buf(),
            backend,
            profile,
            sig_key,
            enc_key,
            http: RefCell::new(http),
            bearer: None,
            offset: 0,
            directory: RefCell::new(DirectoryCache::default()),
            state,
        })
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    pub fn user_id(&self) -> &UserId {
        &self.profile.user_id
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The server's clock as the client sees it.
    fn now(&self) -> UnixSeconds {
        (time::now() as i64 + self.offset).max(0) as UnixSeconds
    }

    /// 5.5: challenge, response signed over the exporter value of the connection, session token.
    pub fn login(&mut self) -> Result<()> {
        let mut http = self.http.borrow_mut();
        let challenge: GetChallengeResponse = http.call(
            Endpoint::GetChallenge,
            &GetChallengeRequest::new(&self.profile.user_id)?,
            None,
            api::limits::MAX_DER_BODY,
        )?;
        let challenge = challenge.challenge()?;
        let channel_binding = http.channel_binding()?;
        let signature = challenge.respond(
            &mut self.backend,
            &self.sig_key,
            &self.profile.user_id,
            &channel_binding,
        )?;
        let answer: AuthenticateResponse = http.call(
            Endpoint::SubmitAuthResponse,
            &AuthenticateRequest::new(&challenge.nonce, &signature)?,
            None,
            api::limits::MAX_DER_BODY,
        )?;
        drop(http);
        self.offset = time::from_generalized(&answer.server_time) as i64 - time::now() as i64;
        self.bearer = Some(bearer::header_value(&answer.session_token)?);
        Ok(())
    }

    /// Runs `call` with the session, renewing it once when the server says it is invalid.
    fn with_session<T>(&mut self, call: impl Fn(&mut User, &str) -> Result<T>) -> Result<T> {
        let bearer = self.bearer.clone().ok_or(Error::NoSession)?;
        match call(self, &bearer) {
            Err(Error::Server { error, .. }) if error.reason == ApiErrorReason::SessionInvalid => {
                self.login()?;
                let bearer = self.bearer.clone().ok_or(Error::NoSession)?;
                call(self, &bearer)
            }
            other => other,
        }
    }

    /// 5.7: looks the recipients up, composes, submits the envelope and uploads the attachments.
    /// Returns the `messageId`. A recipient the server no longer lists (`recipientUnknown`, a pair
    /// removed since the cache saw it) is dropped from the cache, so the next attempt finds out
    /// before composing.
    pub fn send(&mut self, to: &[UserId], draft: &Draft<'_>) -> Result<MessageId> {
        let sent = self.with_session(|me, bearer| {
            let pairs = lookup(&me.http, &me.directory, bearer, to, me.now())?;
            let mut found = Vec::with_capacity(pairs.len());
            for (user_id, pair) in &pairs {
                match pair {
                    Some((cert_sig, cert_enc)) => found.push(Lookup {
                        user_id: *user_id,
                        cert_sig,
                        cert_enc,
                    }),
                    None => return Err(Error::State("recipient is not listed")),
                }
            }
            let mut curve = Curve257::new()?;
            let now = me.now();
            let outgoing = send::compose(
                &mut me.backend,
                &mut curve,
                &me.profile.ca_root,
                now,
                &Sender {
                    user_id: me.profile.user_id,
                    cert_sig: &me.profile.cert_sig,
                    cert_enc: &me.profile.cert_enc,
                },
                &found,
                draft,
            )?;
            let mut http = me.http.borrow_mut();
            let submitted: SubmitMessageResponse = http.call(
                Endpoint::SubmitMessage,
                &outgoing.envelope,
                Some(bearer),
                api::limits::MAX_DER_BODY,
            )?;
            for (blob_id, blob) in outgoing.blobs {
                let _: UploadBlobResponse =
                    http.upload_blob(&Endpoint::upload_blob_path(&blob_id), blob, bearer)?;
            }
            Ok(keys::fixed(&submitted.message_id, "messageId")?)
        });
        if let Err(Error::Server { error, .. }) = &sent {
            if error.reason == ApiErrorReason::RecipientUnknown {
                let now = self.now();
                let mut cache = self.directory.borrow_mut();
                for u in &error.user_ids {
                    if let Ok(id) = keys::fixed::<32>(u, "userId") {
                        cache.put(id, None, now);
                    }
                }
            }
        }
        sent
    }

    /// *List new messages* from the saved cursor, *Fetch message* for each, and the verification
    /// order of 5.8.1. The cursor and the accepted pairs are saved before returning.
    pub fn fetch_new(&mut self) -> Result<Vec<Received>> {
        self.with_session(|me, bearer| {
            let mut received = Vec::new();
            loop {
                let list: ListMessagesResponse = me.http.borrow_mut().call(
                    Endpoint::ListMessages,
                    &ListMessagesRequest {
                        cursor: me.state.cursor,
                    },
                    Some(bearer),
                    api::limits::MAX_DER_BODY,
                )?;
                list.check()?;
                for entry in &list.messages {
                    let message_id: MessageId = keys::fixed(&entry.message_id, "messageId")?;
                    let submitted_at = time::from_generalized(&entry.submitted_at);
                    let envelope: OuterEnvelope = me.http.borrow_mut().call(
                        Endpoint::FetchMessage,
                        &FetchMessageRequest::new(&message_id)?,
                        Some(bearer),
                        api::limits::MAX_SUBMIT_MESSAGE_BODY,
                    )?;
                    match me.open_envelope(bearer, &envelope.to_der()?) {
                        Err(Failure::Duplicate) => {}
                        outcome => received.push(Received {
                            message_id,
                            submitted_at,
                            outcome,
                        }),
                    }
                }
                me.state.cursor = list.cursor;
                if !list.more {
                    break;
                }
            }
            let now = me.now();
            me.state.prune(now);
            me.state.save()?;
            Ok(received)
        })
    }

    fn open_envelope(
        &mut self,
        bearer: &str,
        envelope_der: &[u8],
    ) -> std::result::Result<Message, Failure> {
        let now = self.now();
        let mut curve = Curve257::new().map_err(|e| Failure::Rejected(e.into()))?;
        let me = Receiver {
            user_id: self.profile.user_id,
            enc_key: self.enc_key,
            ca: &self.profile.ca_root,
        };
        let directory = LiveDirectory {
            http: &self.http,
            cache: &self.directory,
            bearer,
            now,
        };
        let mut seen = SeenAt {
            state: &mut self.state,
            now,
        };
        receive::open(
            &mut self.backend,
            &mut curve,
            now,
            &me,
            envelope_der,
            &directory,
            &mut seen,
        )
    }

    /// *Fetch blob* for attachment `index` of a received message and its decryption (5.8).
    pub fn fetch_attachment(&mut self, message: &Message, index: usize) -> Result<Vec<u8>> {
        let attachment = message
            .payload
            .attachments
            .get(index)
            .ok_or(Error::State("no such attachment"))?;
        let blob_id: protocol::keys::BlobId = keys::fixed(&attachment.blob_id, "blobId")?;
        let blob = self.with_session(|me, bearer| {
            me.http
                .borrow_mut()
                .fetch_blob(&FetchBlobRequest::new(&blob_id)?, bearer)
        })?;
        Ok(receive::open_attachment(attachment, &blob)?)
    }
}

/// *Lookup certificates* for the users whose cache entry is missing or older than `T_dir`, then
/// every requested pair from the cache; `None` for a user the directory does not list.
fn lookup(
    http: &RefCell<Http>,
    cache: &RefCell<DirectoryCache>,
    bearer: &str,
    users: &[UserId],
    now: UnixSeconds,
) -> Result<Vec<(UserId, Option<Pair>)>> {
    let missing: Vec<UserId> = {
        let cache = cache.borrow();
        users
            .iter()
            .filter(|u| cache.get(u, now).is_none())
            .copied()
            .collect()
    };
    if !missing.is_empty() {
        let response: LookupCertificatesResponse = http.borrow_mut().call(
            Endpoint::LookupCertificates,
            &LookupCertificatesRequest::new(&missing)?,
            Some(bearer),
            api::limits::MAX_SUBMIT_MESSAGE_BODY,
        )?;
        let mut cache = cache.borrow_mut();
        for u in &missing {
            cache.put(*u, None, now);
        }
        for pair in response.found {
            let id = keys::user_id(&pair.cert_sig.tbs_certificate.subject_public_key_info)?;
            cache.put(id, Some((pair.cert_sig, pair.cert_enc)), now);
        }
    }
    let cache = cache.borrow();
    Ok(users
        .iter()
        .map(|u| (*u, cache.get(u, now).cloned().flatten()))
        .collect())
}

/// The [`Directory`] of check 11: the cache, refreshed from the server when stale.
struct LiveDirectory<'a> {
    http: &'a RefCell<Http>,
    cache: &'a RefCell<DirectoryCache>,
    bearer: &'a str,
    now: UnixSeconds,
}

impl Directory for LiveDirectory<'_> {
    fn cert_sig(&self, user: &UserId) -> std::result::Result<Option<Certificate>, Unreachable> {
        let pairs = lookup(self.http, self.cache, self.bearer, &[*user], self.now)
            .map_err(|_| Unreachable)?;
        Ok(pairs
            .into_iter()
            .next()
            .and_then(|(_, pair)| pair.map(|(cert_sig, _)| cert_sig)))
    }
}
