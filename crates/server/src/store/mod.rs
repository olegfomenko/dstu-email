//! What the server keeps, in Postgres over `sqlx`: one statement per function. Each function takes
//! the executor it runs on, the pool for a read on its own or a transaction from [`Store::begin_tx`] for a
//! write operation, and reports what the statement found or did. The decisions of the API
//! document's failure lines are made by the handlers from those results. Uniqueness is decided by
//! the primary keys (`INSERT … ON CONFLICT DO NOTHING` reports whether the row went in), not by
//! locks; the one row that is read before it is written, a declared blob, is row-locked. Expired
//! rows are swept by [`delete_expired`], housekeeping the server runs periodically; no decision depends on
//! when it last ran, since every read filters on TTL and a stale message row counts as absent.

mod types;

use der::{Decode, Encode};
use protocol::auth::CHALLENGE_VALIDITY_SECS;
use protocol::keys::{BlobId, MessageId, UserId};
use protocol::pki::cert::Certificate;
use protocol::time::{UnixSeconds, TTL_SECS};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow, PgTransaction};
use sqlx::{PgExecutor, Row};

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
    pub fn get_pool(&self) -> &PgPool {
        &self.pool
    }

    /// A write transaction. Dropped without `commit`, it rolls back.
    pub async fn begin_tx(&self) -> StoreResult<PgTransaction<'static>> {
        Ok(self.pool.begin().await?)
    }
}

/// Deletes what has expired at `now`: messages kept for `T_dup`, with their recipients and blobs,
/// and nonces past the challenge validity.
pub async fn delete_expired(db: &PgPool, now: UnixSeconds) -> StoreResult<()> {
    // compared with a constant, so the indexes on the times serve the scans
    sqlx::query("DELETE FROM messages WHERE submitted_at <= $1")
        .bind(secs(now.saturating_sub(T_DUP)))
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM nonces WHERE issued_at <= $1")
        .bind(secs(now.saturating_sub(CHALLENGE_VALIDITY_SECS)))
        .execute(db)
        .await?;
    Ok(())
}

fn secs(t: UnixSeconds) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

fn unsecs(t: i64) -> UnixSeconds {
    u64::try_from(t).unwrap_or(0)
}

fn id32(bytes: Vec<u8>) -> StoreResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| StoreError("32-byte id expected".into()))
}

fn id16(bytes: Vec<u8>) -> StoreResult<[u8; 16]> {
    bytes
        .try_into()
        .map_err(|_| StoreError("16-byte id expected".into()))
}

fn record(row: &PgRow) -> StoreResult<UserRecord> {
    Ok(UserRecord {
        cert_sig: Certificate::from_der(&row.try_get::<Vec<u8>, _>("cert_sig")?)?,
        cert_enc: Certificate::from_der(&row.try_get::<Vec<u8>, _>("cert_enc")?)?,
        display_name: row.try_get("display_name")?,
    })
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
                record: record(r)?,
                revoked: r.try_get::<Option<i64>, _>("revoked_by")?.is_some(),
            })
        })
        .transpose()
}

/// The listed user at `now`; `None` when absent, removed by a CRL or expired (4.6).
pub async fn get_listed_user(
    db: impl PgExecutor<'_>,
    id: &UserId,
    now: UnixSeconds,
) -> StoreResult<Option<UserRecord>> {
    let row = sqlx::query(
        "SELECT cert_sig, cert_enc, display_name FROM users \
         WHERE user_id = $1 AND revoked_by IS NULL AND not_after > $2",
    )
    .bind(id.as_slice())
    .bind(secs(now))
    .fetch_optional(db)
    .await?;
    row.as_ref().map(record).transpose()
}

/// Whether the user is listed at `now`, without reading the pair.
pub async fn is_listed(
    db: impl PgExecutor<'_>,
    id: &UserId,
    now: UnixSeconds,
) -> StoreResult<bool> {
    let row = sqlx::query(
        "SELECT 1 FROM users WHERE user_id = $1 AND revoked_by IS NULL AND not_after > $2",
    )
    .bind(id.as_slice())
    .bind(secs(now))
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

/// Lists the user; `false` when a row for the id already exists.
pub async fn insert_user(
    db: impl PgExecutor<'_>,
    id: &UserId,
    record: &UserRecord,
    serials: &[Vec<u8>; 2],
    ski_enc: &[u8],
) -> StoreResult<bool> {
    let done = sqlx::query(
        "INSERT INTO users \
         (user_id, cert_sig, cert_enc, display_name, serial_sig, serial_enc, ski_enc, not_after) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
    )
    .bind(id.as_slice())
    .bind(record.cert_sig.to_der()?)
    .bind(record.cert_enc.to_der()?)
    .bind(&record.display_name)
    .bind(&serials[0])
    .bind(&serials[1])
    .bind(ski_enc)
    .bind(secs(
        record.cert_sig.not_after().min(record.cert_enc.not_after()),
    ))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The `Cert_enc` SKI of every user among `ids` listed at `now`; a user that is absent, removed or
/// expired has no row in the answer.
pub async fn get_enc_skis(
    db: impl PgExecutor<'_>,
    ids: &[UserId],
    now: UnixSeconds,
) -> StoreResult<Vec<(UserId, Vec<u8>)>> {
    let ids: Vec<Vec<u8>> = ids.iter().map(|id| id.to_vec()).collect();
    let rows = sqlx::query(
        "SELECT user_id, ski_enc FROM users \
         WHERE user_id = ANY($1) AND revoked_by IS NULL AND not_after > $2",
    )
    .bind(&ids)
    .bind(secs(now))
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|r| {
            let id: Vec<u8> = r.try_get("user_id")?;
            let id: UserId = id
                .try_into()
                .map_err(|_| StoreError("user_id length".into()))?;
            Ok((id, r.try_get("ski_enc")?))
        })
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
    .bind(secs(number))
    .bind(secs(now))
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
    .bind(secs(number))
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|r| id32(r.try_get::<Vec<u8>, _>("user_id")?))
        .collect()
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
    .bind(secs(number))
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
        .bind(secs(issued_at))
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
    match row {
        None => Ok(None),
        Some(r) => Ok(Some((
            id32(r.try_get::<Vec<u8>, _>("user_id")?)?,
            unsecs(r.try_get::<i64, _>("issued_at")?),
        ))),
    }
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
    match row {
        None => Ok(None),
        Some(r) => Ok(Some(MessageRow {
            submitter: id32(r.try_get::<Vec<u8>, _>("submitter")?)?,
            body_hash: id32(r.try_get::<Vec<u8>, _>("body_hash")?)?,
            submitted_at: unsecs(r.try_get::<i64, _>("submitted_at")?),
        })),
    }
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
    .bind(secs(m.submitted_at))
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
    .bind(secs(now.saturating_sub(TTL_SECS)))
    .fetch_one(db)
    .await?;
    Ok(unsecs(row.try_get::<i64, _>("total")?))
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
    .bind(secs(TTL_SECS))
    .bind(secs(now))
    .fetch_optional(db)
    .await?;
    row.map(|r| {
        Ok((
            id16(r.try_get::<Vec<u8>, _>("message_id")?)?,
            r.try_get::<Option<Vec<u8>>, _>("data")?,
        ))
    })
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
    .bind(secs(cursor))
    .bind(user.as_slice())
    .bind(secs(TTL_SECS))
    .bind(secs(now))
    .bind((limit + 1) as i64)
    .fetch_all(db)
    .await?;
    let mut items = rows
        .iter()
        .map(|r| {
            Ok(MailboxItem {
                cursor: unsecs(r.try_get::<i64, _>("cursor")?),
                message_id: id16(r.try_get::<Vec<u8>, _>("message_id")?)?,
                submitted_at: unsecs(r.try_get::<i64, _>("submitted_at")?),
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
    .bind(secs(TTL_SECS))
    .bind(secs(now))
    .fetch_optional(db)
    .await?;
    Ok(row.map(|r| r.try_get::<Vec<u8>, _>("body")).transpose()?)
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
    .bind(secs(TTL_SECS))
    .bind(secs(now))
    .fetch_optional(db)
    .await?;
    Ok(row
        .map(|r| r.try_get::<Option<Vec<u8>>, _>("data"))
        .transpose()?
        .flatten())
}
