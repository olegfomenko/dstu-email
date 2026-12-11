# Server database

The Postgres schema of the server (`crates/server/migrations/`), as the `store` module uses it.

## Abbreviations

| Term         | Meaning                                                                     |
|--------------|-----------------------------------------------------------------------------|
| CA           | Certificate authority; signs invitations and answers                        |
| CRL          | Certificate revocation list issued by the CA (5.4)                          |
| SKI          | Subject key identifier                                                      |
| TTL          | Message lifetime, 24 h (5.12.1)                                             |
| `T_dup`      | TTL plus the clock skew: how long a message row is kept                     |
| `T_idle`     | 15 min: a session unused for longer ends (5.5.1)                            |
| `T_fail`     | 15 min: the longest gap between two failed authentications counted together |
| `N_fail`     | 5: the failed authentications in a row that start a cooldown (5.5.2)        |
| `T_cooldown` | 15 min: how long a cooldown lasts (5.5.2)                                   |
| `T_inactive` | 90 days without authentication, after which a user is disabled (4.6)        |

## Conventions

- **Types.**
    - Times are Unix seconds (`BIGINT`).
    - Identifiers, serials and certificates are raw bytes (`BYTEA`).
- **Statements.**
    - Each `store` function runs one statement: on the pool for a read, or inside one transaction for a write operation.
      The sweep, `delete_expired`, is the exception: one statement per table, on the pool.
    - The handler decides from what each statement reports.

## Concurrency

Uniqueness is decided by the primary keys:

- an insert runs `ON CONFLICT DO NOTHING` and reports whether the row went in;
- the CRL insert is guarded by its number;
- the one row that is read before it is written, a declared blob, is row-locked with `FOR UPDATE`.

So two concurrent requests about the same message, blob, user or CRL cannot both pass a uniqueness check.

Two table locks, both in `SHARE ROW EXCLUSIVE` mode, order what keys alone cannot:

- `messages`, taken by submits and blob uploads, which make messages visible: cursor values commit in the order they
  are taken;
- `crls`, taken by CRL and certificate uploads:
    - CRL numbers increase in commit order;
    - an upload sees every serial of a CRL applied before it.

## Diagram

```mermaid
erDiagram
    crls {
        bigint number PK "cRLNumber; the last applied is the greatest"
        bigint applied_at
    }
    users {
        bytea user_id PK "Kupyna-256(DER(SPKI of Cert_sig))"
        bytea cert_sig "DER"
        bytea cert_enc "DER"
        text display_name
        bytea serial_sig "serial of Cert_sig"
        bytea serial_enc "serial of Cert_enc"
        bytea ski_enc "SKI of Cert_enc; matched against rid on submission"
        bigint revoked_by FK "NULL while listed; never deleted"
        bigint not_after "earlier notAfter of the pair; listed only before it"
        bigint last_auth_at "last successful authentication; the upload of the pair until the first"
        int fail_count "failed authentications in a row, each within T_fail of the one before"
        bigint last_failed_at "time of the last failed authentication"
        bigint cooldown_until "end of the last cooldown; NULL if never in one"
    }
    revoked_serials {
        bytea serial PK "every serial of every applied CRL"
        bigint crl_number FK
    }
    nonces {
        bytea nonce PK "32 bytes, used once"
        bytea user_id
        bigint issued_at "expires after 60 s"
    }
    sessions {
        bytea nonce PK "SessionTokenBody.nonce, 16 bytes"
        bytea user_id
        bigint expires_at "SessionTokenBody.expiresAt"
        bigint last_used_at "time of the last request with the token"
        bigint ended_at "NULL while open; set by Logout, T_idle unused or a CRL"
    }
    messages {
        bytea message_id PK
        bytea submitter
        bytea body "OuterEnvelope DER as received"
        bytea body_hash "Kupyna-256 of the body"
        bigint submitted_at "readable for TTL, kept for T_dup"
        bigint cursor UK "NULL until visible; then the next value, the mailbox order"
    }
    message_recipients {
        bytea message_id PK, FK
        bytea user_id PK
    }
    message_blobs {
        bytea blob_id PK
        bytea message_id FK
        int position "index in OuterHeader.blobIds"
        bytea data "NULL until uploaded"
    }
    enrolments {
        bytea enrolment_id PK "16 bytes, derived from the one-time code"
        bytea invite "Invite DER as registered"
        bigint expires_at "InviteBody.expiresAt; every enrolment message accepted only before it"
        text display_name "InviteBody.displayName"
        bigint validity_days "InviteBody.validityDays; CHECK > 0"
        bytea user_id UK "UserID of PK_sig in the certification requests; NULL until submitted"
        bytea ski_sig "SKI of PK_sig in the certification requests; NULL until submitted"
        bytea ski_enc "SKI of PK_enc in the certification requests; NULL until submitted"
        bytea certification_request "PKIData with the certification requests; NULL until submitted"
        bytea challenge "PKIResponse with the challenge or a rejection; NULL until posted"
        bytea decrypted_challenge "PKIData with the decrypted challenge; NULL until submitted"
        bytea certificates "PKIResponse with the certificates or a rejection; NULL until posted"
        bigint registered_at "time the invitation was registered"
        bigint updated_at "time of the last message"
    }

    messages ||--|{ message_recipients: "listed in OuterHeader.recipients"
    messages ||--o{ message_blobs: "declared in OuterHeader.blobIds"
    crls ||--o{ revoked_serials: "carried"
    crls |o--o{ users: "removed by"
    users ||..o{ nonces: "challenge issued to"
    users ||..o{ sessions: "opened by"
```

- Solid lines are foreign keys. The message children have `ON DELETE CASCADE`.
- Dotted lines are relations the store enforces in SQL without a constraint, because the two sides have different
  lifetimes.

## Tables by concern

### Directory (4.6, 5.4)

- **`crls`**: one row per applied CRL, with its `cRLNumber` and when it was applied.
    - The last applied number is the greatest.
    - A CRL whose number is not greater is answered `409 staleCrl`.
- **`users`**: one row per user ever listed.
    - Columns:
        - the pair `Cert_sig`/`Cert_enc` as DER, and the display name;
        - the two serial numbers, so a CRL can find the user by serial without parsing certificates;
        - `revoked_by`: the CRL that removed the user;
        - `not_after`: the earlier `notAfter` of the pair;
        - `last_auth_at`: starts when the CA uploads the pair and moves on with every successful authentication.
    - A user is *listed* while all of these hold (4.6):
        - `revoked_by` is `NULL`;
        - `not_after` is in the future;
        - `last_auth_at` is within `T_inactive`.
    - Sessions, lookups and the recipient check see listed users only.
    - When a user is not listed, the handler reads the row and answers:
        - `403 userInactive` if the pair is neither revoked nor expired;
        - `403 senderRevoked` otherwise.
    - A CRL sets `revoked_by` to its number instead of deleting the row, so:
        - the same `UserID` can never be listed again (`409 certificateRevoked`);
        - the server keeps which CRL removed whom.
- **`revoked_serials`**: every serial of every applied CRL with the CRL that carried it, whether or not a listed user
  held it.
    - An upload whose pair carries a revoked serial is refused even though the user id is new.

### Authentication (5.5)

- **`nonces`**: challenge nonces with the user they were issued to and the issue time.
    - *Submit auth response* deletes the row in the same statement that reads it (`DELETE ... RETURNING`), so a nonce is
      used exactly once whatever the outcome.
    - Rows older than the challenge validity are swept every minute.
- **`sessions`**: one row per session issued (5.5.1), under the nonce of its token, kept until the token's `expiresAt`.
    - `ended_at` is set by *Logout*, and by a CRL for every session of the users it removes, in the same transaction.
    - One statement checks every request with a token. It either:
        - sets `last_used_at` to now;
        - or sets `ended_at`, when the session went unused for longer than `T_idle`.
    - Refusals:
        - a user the directory no longer lists: `403 senderRevoked` or `403 userInactive` (see `users`), checked first;
        - a token whose row is missing, ended or expired: `401 sessionInvalid`.
- **`users.fail_count`, `last_failed_at` and `cooldown_until`**: the failed authentications of a user (5.5.2).
    - Each `401 authenticationFailed`:
        - adds one to `fail_count` when `last_failed_at` is within `T_fail`, and starts it at 1 otherwise;
        - when it makes `N_fail`, sets `cooldown_until` to now + `T_cooldown`.
    - While `cooldown_until` is in the future, challenges and responses for the user are refused (`403 authCooldown`).
    - As `T_cooldown` is at least `T_fail`, the count starts again after a cooldown.
    - A successful authentication sets `fail_count` to 0.
    - Each failure is one update of the user's row, so concurrent failures count each other.

### Messages (5.6, 5.7)

- **`messages`**: the stored `OuterEnvelope`, exactly the bytes received, and its Kupyna-256 hash.
    - The cursor gives the order *List new messages* pages through:
        - it is `NULL` until the message is visible: at submit when there are no blobs, else at the last blob upload;
        - it then takes the next value of `messages_cursor_seq`;
        - so a recipient's cursor never passes a message that is not visible yet.
    - The bodies and blobs of a submitter's unexpired messages count against their 1 GiB quota.
    - A row is readable for TTL and kept for `T_dup`. In the 5 minutes between, it only holds the id for the duplicate
      check.
    - The row decides `409 duplicate` versus a transparent retry:
        - the same submitter with the same hash is answered with the original `submitted_at`;
        - anyone else, or another body, is a duplicate.
    - Rows older than `T_dup` are swept every minute.
- **`message_recipients`**: the `UserID`s of `OuterHeader.recipients`.
    - The index on `user_id` is what makes a mailbox query a lookup.
    - It is not a foreign key to `users`, on purpose:
        - recipients are checked against the directory at submit time (`404 recipientUnknown`);
        - a recipient removed later keeps the message until it expires.
- **`message_blobs`**: the blobs declared in `OuterHeader.blobIds`, one row each with its position.
    - `data` is `NULL` until *Upload blob* fills it.
    - A message is *visible* only when no declared blob is `NULL`, so a recipient never sees a message whose attachments
      are not all there.
    - A second upload with different bytes is answered `409 duplicate`; with the same bytes it is a no-op.

Both child tables cascade on the deletion of their message, so the expiry of a `messages` row removes its recipients
and blobs in one statement.

### Enrolment (5.3)

- **`enrolments`**: one row per invitation the CA registered, with the four CMC messages of the enrolment (5.3).
    - The messages fill in as they arrive, in column order:
        1. `certification_request`;
        2. `challenge`;
        3. `decrypted_challenge`;
        4. `certificates`.
    - Reading:
        - *Fetch enrolments* reads rows by `enrolment_id` only, the primary key, which the user's app and the CA derive
          from the one-time code;
        - there is no listing.
    - What the server checks:
        - only the outer form of the messages, and the CA signature on the responses;
        - the identity proof, the challenge and the certificates inside are for the CA and the user.
    - Writing:
        - the invitation is an `INSERT ... ON CONFLICT DO NOTHING`;
        - each message has its own operation: *Submit certification requests*, *CA answer certification requests*,
          *Submit decrypted challenge*, *CA answer decrypted challenge*;
        - each is one guarded `UPDATE` that sets its column only when the column before it is set, its own is `NULL` and
          `expires_at` is in the future, so the four arrive in turn whatever runs concurrently;
        - a message repeated with the same bytes is a retry and is answered as the first was.
    - Rows are kept for good, finished or not, as the record of every enrolment.
    - No row refers to `users`: the pair is listed only by *CA upload certificates*.
    - Columns kept for reading:
        - `display_name`, `validity_days` and `expires_at` repeat the fields of the stored invitation;
        - `user_id` (4.4), `ski_sig` and `ski_enc` (4.3) are computed from the two public keys of the certification
          requests when they are stored;
        - so the table can be read without decoding DER, and an enrolment joined to its user by `user_id` once the pair
          is listed;
        - `registered_at` and `updated_at` show when the enrolment started and last moved;
        - they are copies: every answer is built from the stored DER, and the keys behind the SKIs are only those
          requested, not yet proven by the CA.
    - `user_id` is unique, so one key pair is requested under one invitation only (`409 duplicate`).

## Lifetimes

| Table                     | Removed when                                                     |
|---------------------------|------------------------------------------------------------------|
| `nonces`                  | `issued_at` + 60 s has passed, or on first use                   |
| `sessions`                | `expires_at` has passed                                          |
| `messages` and children   | `submitted_at` + T_dup has passed; unreadable after TTL          |
| `users`                   | never; `revoked_by` is set when a CRL revokes one of its serials |
| `crls`, `revoked_serials` | never                                                            |
| `enrolments`              | never; answered, rejected and expired rows are kept              |

- Every read filters on TTL, so:
    - a message is never served after its TTL, whether or not the sweep ran;
    - no blob can be uploaded into an expired message during the `T_dup` window.
- The sweep (`store::delete_expired`) is housekeeping. The server runs it every minute from a background task, and it
  deletes:
    - messages older than `T_dup`, with their children;
    - nonces past the challenge validity;
    - expired sessions.
- A submit that meets a message row older than `T_dup` that the sweep has not reached treats the id as free: it deletes
  the row and stores the new message.
