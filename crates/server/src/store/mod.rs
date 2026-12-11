//! What the server keeps, in Postgres over `sqlx`: one statement per function. Each function takes
//! the executor it runs on, the pool for a read on its own or a transaction from
//! [`Store::begin_tx`] for a write operation, and reports what the statement found or did. The
//! decisions of the API document's failure lines are made by the handlers from those results.
//! Uniqueness is decided by the primary keys (`INSERT … ON CONFLICT DO NOTHING` reports whether
//! the row went in), not by locks; the one row that is read before it is written, a declared blob,
//! is row-locked. Expired rows are swept by [`delete_expired`], housekeeping the server runs
//! periodically; no decision depends on when it last ran, since every read filters on TTL and a
//! stale message row counts as absent.

mod enrolments;
mod types;

use der::{Decode, Encode};
use protocol::auth::{
    CHALLENGE_VALIDITY_SECS, N_FAIL, T_COOLDOWN_SECS, T_FAIL_SECS, T_IDLE_SECS, T_INACTIVE_SECS,
};
use protocol::keys::{BlobId, MessageId, UserId};
use protocol::pki::cert::Certificate;
use protocol::time::{UnixSeconds, TTL_SECS};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow, PgTransaction};
use sqlx::{PgExecutor, Row};

pub use enrolments::{
    get_enrolment, get_enrolments, insert_invite, set_message, EnrolmentRow, NewInvite, Requested,
    SetOutcome, Step,
};
pub use types::{
    MailboxItem, MessageRow, NewMessage, StoreError, StoreResult, UserRecord, UserRow, T_DUP,
};

/// The server's store: a Postgres pool with the migrations applied.
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Connects and applies the migrations.
    pub async fn connect(url: &str) -> StoreResult<Store> {
        let pool = PgPoolOptions::new().max_connections(8).connect(url).await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Store { pool })
    }

    /// The executor for a read outside a transaction.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// A write transaction. Dropped without `commit`, it rolls back.
    pub async fn begin_tx(&self) -> StoreResult<PgTransaction<'static>> {
        Ok(self.pool.begin().await?)
    }
}

/// Deletes what has expired at `now`: messages kept for `T_dup`, with their recipients and blobs,
/// nonces past the challenge validity, and expired sessions.
pub async fn delete_expired(db: &PgPool, now: UnixSeconds) -> StoreResult<()> {
    // compared with a constant, so the indexes on the times serve the scans
    sqlx::query("DELETE FROM messages WHERE submitted_at <= $1")
        .bind(to_db(now.saturating_sub(T_DUP)))
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM nonces WHERE issued_at <= $1")
        .bind(to_db(now.saturating_sub(CHALLENGE_VALIDITY_SECS)))
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
        .bind(to_db(now))
        .execute(db)
        .await?;
    Ok(())
}

/// A `BIGINT` value: times, cursors and CRL numbers; saturates at `i64::MAX`.
fn to_db(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// A `BIGINT` column as unsigned.
fn get_u64(r: &PgRow, col: &str) -> StoreResult<u64> {
    Ok(u64::try_from(r.try_get::<i64, _>(col)?).unwrap_or(0))
}

/// A fixed-length id column.
fn get_id<const N: usize>(r: &PgRow, col: &str) -> StoreResult<[u8; N]> {
    r.try_get::<Vec<u8>, _>(col)?
        .try_into()
        .map_err(|_| StoreError(format!("{col}: {N} bytes expected")))
}

fn user_record(r: &PgRow) -> StoreResult<UserRecord> {
    Ok(UserRecord {
        cert_sig: Certificate::from_der(&r.try_get::<Vec<u8>, _>("cert_sig")?)?,
        cert_enc: Certificate::from_der(&r.try_get::<Vec<u8>, _>("cert_enc")?)?,
        display_name: r.try_get("display_name")?,
    })
}

/// A certificate's serial number as a CRL lists it.
pub fn serial(c: &Certificate) -> Vec<u8> {
    c.tbs_certificate.serial_number.as_bytes().to_vec()
}

// ---- directory (4.6, 5.4)

/// The user's row whether listed or removed; `None` when never listed.
pub async fn get_user_row(db: impl PgExecutor<'_>, id: &UserId) -> StoreResult<Option<UserRow>> {
    let row = sqlx::query(
        "SELECT cert_sig, cert_enc, display_name, revoked_by FROM users WHERE user_id = $1",
    )
    .bind(id.as_slice())
    .fetch_optional(db)
    .await?;
    row.as_ref()
        .map(|r| {
            Ok(UserRow {
                record: user_record(r)?,
                revoked: r.try_get::<Option<i64>, _>("revoked_by")?.is_some(),
            })
        })
        .transpose()
}

/// A listed user (4.6): not removed by a CRL, both certificates unexpired, and authenticated within
/// `T_inactive`; binds `$2` now.
fn listed() -> String {
    format!("revoked_by IS NULL AND not_after > $2 AND last_auth_at + {T_INACTIVE_SECS} > $2")
}

/// The listed user at `now`; `None` when absent, removed by a CRL, expired or inactive (4.6).
pub async fn get_listed_user(
    db: impl PgExecutor<'_>,
    id: &UserId,
    now: UnixSeconds,
) -> StoreResult<Option<UserRecord>> {
    let row = sqlx::query(&format!(
        "SELECT cert_sig, cert_enc, display_name FROM users WHERE user_id = $1 AND {}",
        listed()
    ))
    .bind(id.as_slice())
    .bind(to_db(now))
    .fetch_optional(db)
    .await?;
    row.as_ref().map(user_record).transpose()
}

/// Whether the user is listed at `now`, without reading the pair.
pub async fn is_listed(
    db: impl PgExecutor<'_>,
    id: &UserId,
    now: UnixSeconds,
) -> StoreResult<bool> {
    let row = sqlx::query(&format!(
        "SELECT 1 FROM users WHERE user_id = $1 AND {}",
        listed()
    ))
    .bind(id.as_slice())
    .bind(to_db(now))
    .fetch_optional(db)
    .await?;
    Ok(row.is_some())
}

/// Whether any of `serials` was in an applied CRL.
pub async fn is_serial_revoked(db: impl PgExecutor<'_>, serials: &[Vec<u8>]) -> StoreResult<bool> {
    let row = sqlx::query("SELECT 1 FROM revoked_serials WHERE serial = ANY($1) LIMIT 1")
        .bind(serials)
        .fetch_optional(db)
        .await?;
    Ok(row.is_some())
}

/// Lists the user at `now` with the serials, `Cert_enc` SKI and earlier `notAfter` of the pair; the
/// listing counts as the user's first authentication (4.6). `false` when a row for the id already
/// exists.
pub async fn insert_user(
    db: impl PgExecutor<'_>,
    id: &UserId,
    record: &UserRecord,
    now: UnixSeconds,
) -> StoreResult<bool> {
    let (sig, enc) = (&record.cert_sig, &record.cert_enc);
    let ski_enc = enc.ski().map_err(|e| StoreError(e.to_string()))?;
    let done = sqlx::query(
        "INSERT INTO users \
         (user_id, cert_sig, cert_enc, display_name, serial_sig, serial_enc, ski_enc, not_after, \
          last_auth_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING",
    )
    .bind(id.as_slice())
    .bind(sig.to_der()?)
    .bind(enc.to_der()?)
    .bind(&record.display_name)
    .bind(serial(sig))
    .bind(serial(enc))
    .bind(ski_enc.as_slice())
    .bind(to_db(sig.not_after().min(enc.not_after())))
    .bind(to_db(now))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The `Cert_enc` SKI of every user among `ids` listed at `now`; a user that is absent, removed,
/// expired or inactive has no row in the answer.
pub async fn get_enc_skis(
    db: impl PgExecutor<'_>,
    ids: &[UserId],
    now: UnixSeconds,
) -> StoreResult<Vec<(UserId, Vec<u8>)>> {
    let ids: Vec<&[u8]> = ids.iter().map(|id| id.as_slice()).collect();
    let rows = sqlx::query(&format!(
        "SELECT user_id, ski_enc FROM users WHERE user_id = ANY($1) AND {}",
        listed()
    ))
    .bind(&ids)
    .bind(to_db(now))
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|r| Ok((get_id(r, "user_id")?, r.try_get("ski_enc")?)))
        .collect()
}

/// Serializes the transactions that change the directory: CRL uploads and certificate uploads.
pub async fn lock_directory(db: impl PgExecutor<'_>) -> StoreResult<()> {
    sqlx::query("LOCK TABLE crls IN SHARE ROW EXCLUSIVE MODE")
        .execute(db)
        .await?;
    Ok(())
}

/// Serializes the transactions that make a message visible (submits, blob uploads) until commit,
/// so the cursor values they take commit in ascending order.
pub async fn lock_mailboxes(db: impl PgExecutor<'_>) -> StoreResult<()> {
    sqlx::query("LOCK TABLE messages IN SHARE ROW EXCLUSIVE MODE")
        .execute(db)
        .await?;
    Ok(())
}

/// Records the CRL; `false` when `number` is not greater than every applied one.
pub async fn insert_crl(
    db: impl PgExecutor<'_>,
    number: u64,
    now: UnixSeconds,
) -> StoreResult<bool> {
    let done = sqlx::query(
        "INSERT INTO crls (number, applied_at) SELECT $1, $2 \
         WHERE NOT EXISTS (SELECT 1 FROM crls WHERE number >= $1)",
    )
    .bind(to_db(number))
    .bind(to_db(now))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Marks every listed user with a certificate serial in `serials` as removed by CRL `number`;
/// returns their ids.
pub async fn revoke_users(
    db: impl PgExecutor<'_>,
    serials: &[Vec<u8>],
    number: u64,
) -> StoreResult<Vec<UserId>> {
    let rows = sqlx::query(
        "UPDATE users SET revoked_by = $2 WHERE revoked_by IS NULL \
         AND (serial_sig = ANY($1) OR serial_enc = ANY($1)) RETURNING user_id",
    )
    .bind(serials)
    .bind(to_db(number))
    .fetch_all(db)
    .await?;
    rows.iter().map(|r| get_id(r, "user_id")).collect()
}

/// Records the serials of CRL `number`; a serial already recorded keeps its first CRL.
pub async fn insert_revoked_serials(
    db: impl PgExecutor<'_>,
    serials: &[Vec<u8>],
    number: u64,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO revoked_serials (serial, crl_number) \
         SELECT s, $2 FROM UNNEST($1::bytea[]) AS s ON CONFLICT DO NOTHING",
    )
    .bind(serials)
    .bind(to_db(number))
    .execute(db)
    .await?;
    Ok(())
}

// ---- authentication (5.5)

pub async fn insert_nonce(
    db: impl PgExecutor<'_>,
    nonce: &[u8; 32],
    user: &UserId,
    issued_at: UnixSeconds,
) -> StoreResult<()> {
    sqlx::query("INSERT INTO nonces (nonce, user_id, issued_at) VALUES ($1, $2, $3)")
        .bind(nonce.as_slice())
        .bind(user.as_slice())
        .bind(to_db(issued_at))
        .execute(db)
        .await?;
    Ok(())
}

/// Takes the nonce out, so it is used up whatever the outcome; the user it was issued to and when.
pub async fn take_nonce(
    db: impl PgExecutor<'_>,
    nonce: &[u8; 32],
) -> StoreResult<Option<(UserId, UnixSeconds)>> {
    let row = sqlx::query("DELETE FROM nonces WHERE nonce = $1 RETURNING user_id, issued_at")
        .bind(nonce.as_slice())
        .fetch_optional(db)
        .await?;
    row.as_ref()
        .map(|r| Ok((get_id(r, "user_id")?, get_u64(r, "issued_at")?)))
        .transpose()
}

/// Opens a session (5.5.1) under the token's nonce at `now`, until `expires_at`.
pub async fn insert_session(
    db: impl PgExecutor<'_>,
    nonce: &[u8],
    user: &UserId,
    now: UnixSeconds,
    expires_at: UnixSeconds,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO sessions (nonce, user_id, expires_at, last_used_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(nonce)
    .bind(user.as_slice())
    .bind(to_db(expires_at))
    .bind(to_db(now))
    .execute(db)
    .await?;
    Ok(())
}

/// The storage checks of a session token (transport rule 5) in one statement: whether `user` is
/// listed at `now`, and whether the session under `nonce` is the user's, not ended and not expired,
/// and not unused for longer than `T_idle`. An open session is used at `now`; one unused for longer
/// ends at `now`.
pub async fn check_session(
    db: impl PgExecutor<'_>,
    nonce: &[u8],
    user: &UserId,
    now: UnixSeconds,
) -> StoreResult<(bool, bool)> {
    Ok(sqlx::query_as(&format!(
        "WITH s AS (UPDATE sessions SET \
           last_used_at = CASE WHEN last_used_at >= $4 THEN $2 ELSE last_used_at END, \
           ended_at = CASE WHEN last_used_at >= $4 THEN NULL ELSE $2 END \
           WHERE nonce = $3 AND user_id = $1 AND ended_at IS NULL AND expires_at > $2 \
           RETURNING ended_at IS NULL AS open) \
         SELECT EXISTS (SELECT 1 FROM users WHERE user_id = $1 AND {}), \
           COALESCE((SELECT open FROM s), FALSE)",
        listed()
    ))
    .bind(user.as_slice())
    .bind(to_db(now))
    .bind(nonce)
    .bind(to_db(now.saturating_sub(T_IDLE_SECS)))
    .fetch_one(db)
    .await?)
}

/// Ends the session under `nonce` at `now` (*Logout*).
pub async fn end_session(
    db: impl PgExecutor<'_>,
    nonce: &[u8],
    now: UnixSeconds,
) -> StoreResult<()> {
    sqlx::query("UPDATE sessions SET ended_at = $2 WHERE nonce = $1 AND ended_at IS NULL")
        .bind(nonce)
        .bind(to_db(now))
        .execute(db)
        .await?;
    Ok(())
}

/// Ends every open session of `users` at `now` (a CRL removed them, 5.5.1).
pub async fn end_sessions_of(
    db: impl PgExecutor<'_>,
    users: &[UserId],
    now: UnixSeconds,
) -> StoreResult<()> {
    let ids: Vec<&[u8]> = users.iter().map(|u| u.as_slice()).collect();
    sqlx::query("UPDATE sessions SET ended_at = $2 WHERE user_id = ANY($1) AND ended_at IS NULL")
        .bind(&ids)
        .bind(to_db(now))
        .execute(db)
        .await?;
    Ok(())
}

/// Whether `user` is in cooldown at `now` (5.5.2).
pub async fn in_cooldown(
    db: impl PgExecutor<'_>,
    user: &UserId,
    now: UnixSeconds,
) -> StoreResult<bool> {
    let row = sqlx::query("SELECT 1 FROM users WHERE user_id = $1 AND cooldown_until > $2")
        .bind(user.as_slice())
        .bind(to_db(now))
        .fetch_optional(db)
        .await?;
    Ok(row.is_some())
}

/// Records a failed authentication of `user` at `now`, and puts the user in cooldown until now +
/// `T_cooldown` when it makes `N_fail`, each within `T_fail` of the one before (5.5.2); as
/// `T_cooldown` >= `T_fail`, the count starts again after a cooldown. One update of the user's row:
/// a concurrent one waits for it and then counts it.
pub async fn record_failure(
    db: impl PgExecutor<'_>,
    user: &UserId,
    now: UnixSeconds,
) -> StoreResult<()> {
    // the count with this failure: one more if the last came within T_fail
    const COUNT: &str = "CASE WHEN last_failed_at > $3 THEN fail_count + 1 ELSE 1 END";
    sqlx::query(&format!(
        "UPDATE users SET fail_count = {COUNT}, last_failed_at = $2, \
         cooldown_until = CASE WHEN {COUNT} >= $5 THEN $4 ELSE cooldown_until END \
         WHERE user_id = $1"
    ))
    .bind(user.as_slice())
    .bind(to_db(now))
    .bind(to_db(now.saturating_sub(T_FAIL_SECS)))
    .bind(to_db(now.saturating_add(T_COOLDOWN_SECS)))
    .bind(i64::from(N_FAIL))
    .execute(db)
    .await?;
    Ok(())
}

/// A successful authentication of `user` at `now`: it resets the count (5.5.2) and is the user's
/// last authentication (4.6).
pub async fn record_success(
    db: impl PgExecutor<'_>,
    user: &UserId,
    now: UnixSeconds,
) -> StoreResult<()> {
    sqlx::query("UPDATE users SET fail_count = 0, last_auth_at = $2 WHERE user_id = $1")
        .bind(user.as_slice())
        .bind(to_db(now))
        .execute(db)
        .await?;
    Ok(())
}

// ---- messages (5.6, 5.7)

/// A visible, unexpired message that lists the caller; binds `$2` caller, `$3` TTL, `$4` now.
const READABLE: &str = "m.submitted_at + $3 > $4 \
    AND EXISTS (SELECT 1 FROM message_recipients r WHERE r.message_id = m.message_id AND r.user_id = $2) \
    AND NOT EXISTS (SELECT 1 FROM message_blobs b WHERE b.message_id = m.message_id AND b.data IS NULL)";

/// The message under `id` while its row is kept, readable or not; a row older than `T_dup` is only
/// one the sweep has not reached yet, and counts as absent.
pub async fn get_message(
    db: impl PgExecutor<'_>,
    id: &MessageId,
) -> StoreResult<Option<MessageRow>> {
    let row = sqlx::query(
        "SELECT submitter, body_hash, submitted_at FROM messages WHERE message_id = $1",
    )
    .bind(id.as_slice())
    .fetch_optional(db)
    .await?;
    row.as_ref()
        .map(|r| {
            Ok(MessageRow {
                submitter: get_id(r, "submitter")?,
                body_hash: get_id(r, "body_hash")?,
                submitted_at: get_u64(r, "submitted_at")?,
            })
        })
        .transpose()
}

/// Stores the message row; `false` when the id is taken.
pub async fn insert_message(db: impl PgExecutor<'_>, m: &NewMessage) -> StoreResult<bool> {
    let done = sqlx::query(
        "INSERT INTO messages (message_id, submitter, body, body_hash, submitted_at) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(m.id.as_slice())
    .bind(m.submitter.as_slice())
    .bind(&m.body)
    .bind(m.body_hash.as_slice())
    .bind(to_db(m.submitted_at))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Gives the message the next cursor value once it is visible: not yet given one, and no declared
/// blob awaiting upload. Run with [`lock_mailboxes`] held.
pub async fn set_visible(db: impl PgExecutor<'_>, id: &MessageId) -> StoreResult<()> {
    sqlx::query(
        "UPDATE messages m SET cursor = nextval('messages_cursor_seq') \
         WHERE m.message_id = $1 AND m.cursor IS NULL AND NOT EXISTS \
         (SELECT 1 FROM message_blobs b WHERE b.message_id = m.message_id AND b.data IS NULL)",
    )
    .bind(id.as_slice())
    .execute(db)
    .await?;
    Ok(())
}

/// The bytes `user` keeps stored at `now` (transport rule 10): bodies of their unexpired messages
/// and the blobs uploaded for them.
pub async fn stored_bytes(
    db: impl PgExecutor<'_>,
    user: &UserId,
    now: UnixSeconds,
) -> StoreResult<u64> {
    let row = sqlx::query(
        "SELECT COALESCE(SUM(octet_length(m.body) + COALESCE((SELECT SUM(octet_length(b.data)) \
         FROM message_blobs b WHERE b.message_id = m.message_id), 0)), 0)::BIGINT AS total \
         FROM messages m WHERE m.submitter = $1 AND m.submitted_at > $2",
    )
    .bind(user.as_slice())
    .bind(to_db(now.saturating_sub(TTL_SECS)))
    .fetch_one(db)
    .await?;
    get_u64(&row, "total")
}

/// Removes a message with its recipients and blobs.
pub async fn delete_message(db: impl PgExecutor<'_>, id: &MessageId) -> StoreResult<()> {
    sqlx::query("DELETE FROM messages WHERE message_id = $1")
        .bind(id.as_slice())
        .execute(db)
        .await?;
    Ok(())
}

pub async fn insert_recipients(
    db: impl PgExecutor<'_>,
    id: &MessageId,
    recipients: &[UserId],
) -> StoreResult<()> {
    let ids: Vec<&[u8]> = recipients.iter().map(|r| r.as_slice()).collect();
    sqlx::query(
        "INSERT INTO message_recipients (message_id, user_id) \
         SELECT $1, u FROM UNNEST($2::bytea[]) AS u",
    )
    .bind(id.as_slice())
    .bind(&ids)
    .execute(db)
    .await?;
    Ok(())
}

/// Declares the blobs of a message in `OuterHeader.blobIds` order, data `NULL` until uploaded;
/// `false` when another message already declares one of the ids.
pub async fn insert_blobs(
    db: impl PgExecutor<'_>,
    id: &MessageId,
    blob_ids: &[BlobId],
) -> StoreResult<bool> {
    let ids: Vec<&[u8]> = blob_ids.iter().map(|b| b.as_slice()).collect();
    let done = sqlx::query(
        "INSERT INTO message_blobs (blob_id, message_id, position, data) \
         SELECT b, $1, (ord - 1)::int, NULL FROM UNNEST($2::bytea[]) WITH ORDINALITY AS t(b, ord) \
         ON CONFLICT DO NOTHING",
    )
    .bind(id.as_slice())
    .bind(&ids)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == ids.len() as u64)
}

/// The message and data of a blob declared by an unexpired message of `submitter`, row-locked for
/// the upload: `None` when not declared, data `None` when not yet uploaded.
pub async fn get_blob_for_upload(
    db: impl PgExecutor<'_>,
    blob_id: &BlobId,
    submitter: &UserId,
    now: UnixSeconds,
) -> StoreResult<Option<(MessageId, Option<Vec<u8>>)>> {
    let row = sqlx::query(
        "SELECT b.message_id, b.data FROM message_blobs b JOIN messages m ON m.message_id = b.message_id \
         WHERE b.blob_id = $1 AND m.submitter = $2 AND m.submitted_at + $3 > $4 FOR UPDATE OF b",
    )
    .bind(blob_id.as_slice())
    .bind(submitter.as_slice())
    .bind(to_db(TTL_SECS))
    .bind(to_db(now))
    .fetch_optional(db)
    .await?;
    row.as_ref()
        .map(|r| Ok((get_id(r, "message_id")?, r.try_get("data")?)))
        .transpose()
}

pub async fn set_blob_data(
    db: impl PgExecutor<'_>,
    blob_id: &BlobId,
    data: &[u8],
) -> StoreResult<()> {
    sqlx::query("UPDATE message_blobs SET data = $2 WHERE blob_id = $1")
        .bind(blob_id.as_slice())
        .bind(data)
        .execute(db)
        .await?;
    Ok(())
}

/// Visible, unexpired entries of `user` after `cursor`, at most `limit`, ascending; `true` when
/// more follow.
pub async fn get_mailbox(
    db: impl PgExecutor<'_>,
    user: &UserId,
    cursor: u64,
    limit: usize,
    now: UnixSeconds,
) -> StoreResult<(Vec<MailboxItem>, bool)> {
    let rows = sqlx::query(&format!(
        "SELECT m.message_id, m.submitted_at, m.cursor FROM messages m \
         WHERE m.cursor > $1 AND {READABLE} ORDER BY m.cursor LIMIT $5"
    ))
    .bind(to_db(cursor))
    .bind(user.as_slice())
    .bind(to_db(TTL_SECS))
    .bind(to_db(now))
    .bind((limit + 1) as i64)
    .fetch_all(db)
    .await?;
    let mut items = rows
        .iter()
        .map(|r| {
            Ok(MailboxItem {
                cursor: get_u64(r, "cursor")?,
                message_id: get_id(r, "message_id")?,
                submitted_at: get_u64(r, "submitted_at")?,
            })
        })
        .collect::<StoreResult<Vec<_>>>()?;
    let more = items.len() > limit;
    items.truncate(limit);
    Ok((items, more))
}

/// The body of a visible, unexpired message that lists `caller`.
pub async fn get_message_body(
    db: impl PgExecutor<'_>,
    id: &MessageId,
    caller: &UserId,
    now: UnixSeconds,
) -> StoreResult<Option<Vec<u8>>> {
    let row = sqlx::query(&format!(
        "SELECT m.body FROM messages m WHERE m.message_id = $1 AND {READABLE}"
    ))
    .bind(id.as_slice())
    .bind(caller.as_slice())
    .bind(to_db(TTL_SECS))
    .bind(to_db(now))
    .fetch_optional(db)
    .await?;
    Ok(row.as_ref().map(|r| r.try_get("body")).transpose()?)
}

/// An uploaded blob of a visible, unexpired message that lists `caller`.
pub async fn get_blob(
    db: impl PgExecutor<'_>,
    blob_id: &BlobId,
    caller: &UserId,
    now: UnixSeconds,
) -> StoreResult<Option<Vec<u8>>> {
    let row = sqlx::query(&format!(
        "SELECT b.data FROM message_blobs b JOIN messages m ON m.message_id = b.message_id \
         WHERE b.blob_id = $1 AND b.data IS NOT NULL AND {READABLE}"
    ))
    .bind(blob_id.as_slice())
    .bind(caller.as_slice())
    .bind(to_db(TTL_SECS))
    .bind(to_db(now))
    .fetch_optional(db)
    .await?;
    Ok(row.as_ref().map(|r| r.try_get("data")).transpose()?)
}
