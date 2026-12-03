//! The `enrolments` table (5.3): one row per registered invitation with the four CMC messages in
//! turn. Each message is one guarded `UPDATE` that sets its column only after the one before it,
//! while its own is empty and the invitation has not expired, so the four arrive in order whatever
//! runs concurrently. Rows are read by `enrolment_id` only and never deleted.

use protocol::keys::{KeyId, UserId};
use protocol::pki::enrolment::EnrolmentId;
use protocol::time::UnixSeconds;
use sqlx::postgres::PgRow;
use sqlx::{PgExecutor, Row};

use super::{get_id, get_u64, to_db, StoreResult};

/// The four CMC messages of an enrolment, in the order they arrive (5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The user's `PKIData` with the certification requests (5.3.4).
    CertificationRequest = 0,
    /// The CA's `PKIResponse` with the challenge or a refusal (5.3.5).
    Challenge = 1,
    /// The user's `PKIData` with the decrypted challenge (5.3.6).
    DecryptedChallenge = 2,
    /// The CA's `PKIResponse` with the certificates or a refusal (5.3.7).
    Certificates = 3,
}

/// The message column of each step, indexed by the step.
const COLUMNS: [&str; 4] = [
    "certification_request",
    "challenge",
    "decrypted_challenge",
    "certificates",
];

/// A registered invitation to store.
pub struct NewInvite<'a> {
    pub id: &'a EnrolmentId,
    /// The `Invite` DER as received.
    pub invite: &'a [u8],
    pub expires_at: UnixSeconds,
    pub display_name: &'a str,
    pub validity_days: u32,
    pub registered_at: UnixSeconds,
}

/// What the certification requests name, stored with them for reading the table.
pub struct Requested {
    pub user_id: UserId,
    pub ski_sig: KeyId,
    pub ski_enc: KeyId,
}

/// What [`set_message`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOutcome {
    Stored,
    /// The row is absent, expired, out of turn or already has the message; the handler reads it
    /// to tell which.
    NotStored,
    /// Another enrolment already requested the same `PK_sig`.
    UserIdTaken,
}

/// A stored enrolment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolmentRow {
    pub id: EnrolmentId,
    pub invite: Vec<u8>,
    pub expires_at: UnixSeconds,
    /// The four message columns, `None` until set.
    pub steps: [Option<Vec<u8>>; 4],
}

impl EnrolmentRow {
    /// The message of `step`, if stored.
    pub fn message(&self, step: Step) -> Option<&[u8]> {
        self.steps[step as usize].as_deref()
    }

    /// The messages stored so far, in order.
    pub fn messages(&self) -> impl Iterator<Item = &[u8]> {
        self.steps.iter().map_while(|s| s.as_deref())
    }
}

/// Stores the invitation; `false` when a row for its id already exists.
pub async fn insert_invite(db: impl PgExecutor<'_>, n: &NewInvite<'_>) -> StoreResult<bool> {
    let done = sqlx::query(
        "INSERT INTO enrolments \
         (enrolment_id, invite, expires_at, display_name, validity_days, registered_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $6) ON CONFLICT DO NOTHING",
    )
    .bind(n.id.as_slice())
    .bind(n.invite)
    .bind(to_db(n.expires_at))
    .bind(n.display_name)
    .bind(i64::from(n.validity_days))
    .bind(to_db(n.registered_at))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Sets the message of `step` if its turn has come and the invitation has not expired at `now`;
/// the certification requests also store what they name.
pub async fn set_message(
    db: impl PgExecutor<'_>,
    id: &EnrolmentId,
    step: Step,
    message: &[u8],
    requested: Option<&Requested>,
    now: UnixSeconds,
) -> StoreResult<SetOutcome> {
    let column = COLUMNS[step as usize];
    let previous = match step as usize {
        0 => String::new(),
        i => format!(" AND {} IS NOT NULL", COLUMNS[i - 1]),
    };
    let extra = if requested.is_some() {
        ", user_id = $4, ski_sig = $5, ski_enc = $6"
    } else {
        ""
    };
    let sql = format!(
        "UPDATE enrolments SET {column} = $2, updated_at = $3{extra} \
         WHERE enrolment_id = $1 AND {column} IS NULL AND expires_at > $3{previous}"
    );
    let mut query = sqlx::query(&sql)
        .bind(id.as_slice())
        .bind(message)
        .bind(to_db(now));
    if let Some(r) = requested {
        query = query
            .bind(r.user_id.as_slice())
            .bind(r.ski_sig.as_slice())
            .bind(r.ski_enc.as_slice());
    }
    match query.execute(db).await {
        Ok(done) if done.rows_affected() == 1 => Ok(SetOutcome::Stored),
        Ok(_) => Ok(SetOutcome::NotStored),
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation()) =>
        {
            Ok(SetOutcome::UserIdTaken)
        }
        Err(e) => Err(e.into()),
    }
}

fn enrolment_row(r: &PgRow) -> StoreResult<EnrolmentRow> {
    let mut steps: [Option<Vec<u8>>; 4] = Default::default();
    for (slot, column) in steps.iter_mut().zip(COLUMNS) {
        *slot = r.try_get(column)?;
    }
    Ok(EnrolmentRow {
        id: get_id(r, "enrolment_id")?,
        invite: r.try_get("invite")?,
        expires_at: get_u64(r, "expires_at")?,
        steps,
    })
}

const SELECT: &str = "SELECT enrolment_id, invite, expires_at, certification_request, challenge, \
                      decrypted_challenge, certificates FROM enrolments";

/// The enrolment under `id`, if registered.
pub async fn get_enrolment(
    db: impl PgExecutor<'_>,
    id: &EnrolmentId,
) -> StoreResult<Option<EnrolmentRow>> {
    let r = sqlx::query(&format!("{SELECT} WHERE enrolment_id = $1"))
        .bind(id.as_slice())
        .fetch_optional(db)
        .await?;
    r.as_ref().map(enrolment_row).transpose()
}

/// The registered enrolments among `ids`, in no particular order.
pub async fn get_enrolments(
    db: impl PgExecutor<'_>,
    ids: &[EnrolmentId],
) -> StoreResult<Vec<EnrolmentRow>> {
    let ids: Vec<&[u8]> = ids.iter().map(|id| id.as_slice()).collect();
    let rows = sqlx::query(&format!("{SELECT} WHERE enrolment_id = ANY($1)"))
        .bind(&ids)
        .fetch_all(db)
        .await?;
    rows.iter().map(enrolment_row).collect()
}
