//! What an identity keeps on disk besides its keys, as DER files in the identity directory, and the
//! two in-memory records the receiving protocol needs: the directory cache (check 11 of 5.8.1,
//! lookups no older than `T_dir`) and the accepted `(from, messageId)` pairs (check 12, `T_dup`).
//!
//! Files: `keys.bin` is the key store (`crypto::soft::FileStore`); `profile.der` is a user's
//! [`Profile`]; `ca.der` is a CA's [`CaState`]; `state.der` is a user's [`UserState`], rewritten on
//! every accepted message.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use der::asn1::{GeneralizedTime, OctetString};
use der::{Decode, Encode, Sequence};
use protocol::cert::Certificate;
use protocol::keys::{self, MessageId, UserId};
use protocol::receive::Seen;
use protocol::time::{self, UnixSeconds};
use x509_cert::ext::pkix::CrlReason;

use crate::http::Server;
use crate::{Error, Result};

pub const KEYS_FILE: &str = "keys.bin";
pub const PROFILE_FILE: &str = "profile.der";
pub const CA_FILE: &str = "ca.der";
pub const STATE_FILE: &str = "state.der";

/// Max age of a directory lookup (`T_dir`, 5.12.1, left open there): 5 minutes.
pub const T_DIR_SECS: UnixSeconds = 5 * 60;
/// The duplicate window `T_dup` of 5.12.1: TTL (24 h) plus skew (5 min).
pub const T_DUP_SECS: UnixSeconds = 24 * 3600 + 5 * 60;

fn read(dir: &Path, file: &str) -> Result<Vec<u8>> {
    Ok(fs::read(dir.join(file))?)
}

/// Writes the file whole, replacing it atomically.
fn write(dir: &Path, file: &str, bytes: &[u8]) -> Result<()> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{file}.tmp"));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, dir.join(file))?;
    Ok(())
}

/// A user's pair as the directory lists it.
pub type Pair = (Certificate, Certificate);

/// [`Server`] as stored.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ServerDer {
    host: String,
    port: u16,
    pinned_cert: OctetString,
}

impl ServerDer {
    fn new(s: &Server) -> Result<ServerDer> {
        Ok(ServerDer {
            host: s.host.clone(),
            port: s.port,
            pinned_cert: OctetString::new(s.pinned_cert.as_slice())?,
        })
    }
    fn server(&self) -> Server {
        Server {
            host: self.host.clone(),
            port: self.port,
            pinned_cert: self.pinned_cert.as_bytes().to_vec(),
        }
    }
}

/// A user's identity: the pair the CA issued, the CA to pin, the server to talk to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub user_id: UserId,
    pub cert_sig: Certificate,
    pub cert_enc: Certificate,
    pub ca_root: Certificate,
    pub server: Server,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct ProfileDer {
    user_id: OctetString,
    cert_sig: Certificate,
    cert_enc: Certificate,
    ca_root: Certificate,
    server: ServerDer,
}

impl Profile {
    pub fn load(dir: &Path) -> Result<Profile> {
        let p = ProfileDer::from_der(&read(dir, PROFILE_FILE)?)?;
        Ok(Profile {
            user_id: keys::fixed(&p.user_id, "userId length")?,
            cert_sig: p.cert_sig,
            cert_enc: p.cert_enc,
            ca_root: p.ca_root,
            server: p.server.server(),
        })
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let p = ProfileDer {
            user_id: OctetString::new(self.user_id.as_slice())?,
            cert_sig: self.cert_sig.clone(),
            cert_enc: self.cert_enc.clone(),
            ca_root: self.ca_root.clone(),
            server: ServerDer::new(&self.server)?,
        };
        write(dir, PROFILE_FILE, &p.to_der()?)
    }
}

/// One revoked certificate the CA remembers, so that every CRL it issues is complete (5.4).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct RevokedDer {
    pub serial: OctetString,
    pub revoked_at: GeneralizedTime,
    pub reason: CrlReason,
}

/// The CA's identity: `CA_root`, the CRL counter and every revocation so far, and the server when
/// uploads are made from this machine (transport rule 6 allows uploading from any other).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CaState {
    pub root: Certificate,
    pub crl_number: u64,
    pub revoked: Vec<RevokedDer>,
    #[asn1(optional = "true")]
    pub server: Option<ServerDer>,
}

impl CaState {
    pub fn new(root: Certificate, server: Option<&Server>) -> Result<CaState> {
        Ok(CaState {
            root,
            crl_number: 0,
            revoked: Vec::new(),
            server: server.map(ServerDer::new).transpose()?,
        })
    }
    pub fn load(dir: &Path) -> Result<CaState> {
        Ok(CaState::from_der(&read(dir, CA_FILE)?)?)
    }
    pub fn save(&self, dir: &Path) -> Result<()> {
        write(dir, CA_FILE, &self.to_der()?)
    }
    pub fn server(&self) -> Option<Server> {
        self.server.as_ref().map(ServerDer::server)
    }
}

/// A user's record between runs: the mailbox cursor and the accepted pairs within `T_dup`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct UserStateDer {
    cursor: u64,
    seen: Vec<SeenDer>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct SeenDer {
    from: OctetString,
    message_id: OctetString,
    at: GeneralizedTime,
}

/// The persisted [`Seen`] of check 12 and the mailbox cursor, written through on every change.
pub struct UserState {
    dir: PathBuf,
    pub cursor: u64,
    seen: Vec<(UserId, MessageId, UnixSeconds)>,
}

impl UserState {
    /// Loads `state.der`, or starts empty when there is none.
    pub fn load(dir: &Path) -> Result<UserState> {
        let mut state = UserState {
            dir: dir.to_path_buf(),
            cursor: 0,
            seen: Vec::new(),
        };
        match read(dir, STATE_FILE) {
            Ok(bytes) => {
                let s = UserStateDer::from_der(&bytes)?;
                state.cursor = s.cursor;
                for e in s.seen {
                    state.seen.push((
                        keys::fixed(&e.from, "seen.from")?,
                        keys::fixed(&e.message_id, "seen.messageId")?,
                        time::from_generalized(&e.at),
                    ));
                }
            }
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(state)
    }

    pub fn save(&self) -> Result<()> {
        let s = UserStateDer {
            cursor: self.cursor,
            seen: self
                .seen
                .iter()
                .map(|(from, id, at)| {
                    Ok(SeenDer {
                        from: OctetString::new(from.as_slice())?,
                        message_id: OctetString::new(id.as_slice())?,
                        at: time::generalized(*at)?,
                    })
                })
                .collect::<Result<_>>()?,
        };
        write(&self.dir, STATE_FILE, &s.to_der()?)
    }

    /// Drops pairs older than `T_dup`.
    pub fn prune(&mut self, now: UnixSeconds) {
        self.seen
            .retain(|(_, _, at)| now.saturating_sub(*at) < T_DUP_SECS);
    }

    /// Records the pair at `now`; `true` if it was not there before. Saved at once.
    pub fn record(&mut self, from: &UserId, message_id: &MessageId, now: UnixSeconds) -> bool {
        if self
            .seen
            .iter()
            .any(|(f, m, _)| f == from && m == message_id)
        {
            return false;
        }
        self.seen.push((*from, *message_id, now));
        true
    }
}

/// [`Seen`] over a [`UserState`] at a fixed `now`, for one `receive::open` call.
pub struct SeenAt<'a> {
    pub state: &'a mut UserState,
    pub now: UnixSeconds,
}

impl Seen for SeenAt<'_> {
    fn first_time(&mut self, from: &UserId, message_id: &MessageId) -> bool {
        self.state.record(from, message_id, self.now)
    }
}

/// The client's directory cache: each answer of *Lookup certificates* with the time it was given,
/// good for `T_dir`. `None` is a listed answer of "unlisted".
#[derive(Default)]
pub struct DirectoryCache {
    entries: HashMap<UserId, (UnixSeconds, Option<Pair>)>,
}

impl DirectoryCache {
    /// The cached pair when the lookup is younger than `T_dir`; `None` when a lookup is needed.
    pub fn get(&self, user: &UserId, now: UnixSeconds) -> Option<&Option<Pair>> {
        self.entries
            .get(user)
            .filter(|(at, _)| now.saturating_sub(*at) < T_DIR_SECS)
            .map(|(_, pair)| pair)
    }

    pub fn put(&mut self, user: UserId, pair: Option<Pair>, now: UnixSeconds) {
        self.entries.insert(user, (now, pair));
    }
}
