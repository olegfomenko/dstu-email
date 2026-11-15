# Server database

The Postgres schema of the server (`crates/server/migrations/0001_init.sql`), as the `store` module uses it:
one statement per function, run on the pool for a read or inside one transaction for a write operation, with the
handler deciding from what each statement reports. Uniqueness is decided by the primary keys: an insert runs
`ON CONFLICT DO NOTHING` and reports whether the row went in, the CRL insert is guarded by its number, and the one
row read before it is written, a declared blob, is row-locked with `FOR UPDATE`. Two concurrent requests about the
same message, blob, user or CRL therefore cannot both pass a uniqueness check without any advisory lock. Times
are Unix seconds (`BIGINT`); identifiers, serials and certificates are raw bytes (`BYTEA`).

## Abbreviations

| Term    | Meaning                                                                   |
|---------|---------------------------------------------------------------------------|
| CRL     | Certificate revocation list issued by the CA (5.4)                        |
| TTL     | Message lifetime, 24 h (5.12.1)                                           |
| T_dup   | TTL plus the clock skew, how long a message row is kept                    |
| SKI     | Subject key identifier                                                    |

## Diagram

```mermaid
erDiagram
    crls {
        bigint number PK "cRLNumber; the last applied is the greatest"
        bigint applied_at
    }
    users {
        bytea  user_id PK "Kupyna-256(DER(SPKI of Cert_sig))"
        bytea  cert_sig "DER"
        bytea  cert_enc "DER"
        text   display_name
        bytea  serial_sig "serial of Cert_sig"
        bytea  serial_enc "serial of Cert_enc"
        bigint revoked_by FK "NULL while listed; never deleted"
    }
    revoked_serials {
        bytea  serial PK "every serial of every applied CRL"
        bigint crl_number FK
    }
    nonces {
        bytea  nonce PK "32 bytes, used once"
        bytea  user_id
        bigint issued_at "expires after 60 s"
    }
    messages {
        bytea     message_id PK
        bytea     submitter
        bytea     body "OuterEnvelope DER as received"
        bytea     body_hash "Kupyna-256 of the body"
        bigint    submitted_at "readable for TTL, kept for T_dup"
        bigserial cursor UK "global mailbox order"
    }
    message_recipients {
        bytea message_id PK, FK
        bytea user_id PK
    }
    message_blobs {
        bytea blob_id PK
        bytea message_id FK
        int   position "index in OuterHeader.blobIds"
        bytea data "NULL until uploaded"
    }

    messages ||--|{ message_recipients : "listed in OuterHeader.recipients"
    messages ||--o{ message_blobs : "declared in OuterHeader.blobIds"
    crls ||--o{ revoked_serials : "carried"
    crls |o--o{ users : "removed by"
    users ||..o{ nonces : "challenge issued to"
```

Solid lines are foreign keys (the message children with `ON DELETE CASCADE`); the dotted line is a relation the
store enforces in SQL without a constraint, because the two sides have different lifetimes.

## Tables by concern

### Directory (4.6, 5.4)

- `crls`: one row per applied CRL with its `cRLNumber` and when it was applied. The last applied number is the
  greatest; a CRL whose number is not greater answers `409 staleCrl`.
- `users`: one row per user ever listed: the pair `Cert_sig`/`Cert_enc` as DER, the display name, the two serial
  numbers so a CRL can find the user by serial without parsing certificates, and `revoked_by`. A user is *listed*
  while `revoked_by` is `NULL`. A CRL sets it to its number instead of deleting the row, so the same `UserID` can
  never be listed again (`409 certificateRevoked`) and the server keeps which CRL removed whom.
- `revoked_serials`: every serial of every applied CRL with the CRL that carried it, whether or not a listed user
  held it. An upload whose pair carries a revoked serial is refused even though the user id is new.

### Authentication (5.5)

- `nonces`: challenge nonces with the user they were issued to and the issue time. *Submit auth response* deletes
  the row in the same statement it reads it (`DELETE ... RETURNING`), so a nonce is used exactly once whatever the
  outcome. Rows older than the challenge validity are swept by every operation.

### Messages (5.6, 5.7)

- `messages`: the stored `OuterEnvelope`, exactly the bytes received, its Kupyna-256 hash, and a `BIGSERIAL`
  cursor that gives the global order *List new messages* pages through. A row is readable for TTL and kept for
  `T_dup`: in the 5 minutes between, it only holds the id for the duplicate check. The row decides `409 duplicate`
  versus a transparent retry: the same submitter with the same hash is answered with the original `submitted_at`,
  anyone else or another body is a duplicate. Rows older than `T_dup` are swept by every operation.
- `message_recipients`: the `UserID`s of `OuterHeader.recipients`; the index on `user_id` is what makes a mailbox
  query a lookup. Not a foreign key to `users` on purpose: recipients are checked against the directory at submit
  time (`404 recipientUnknown`), and a recipient removed later keeps the message until it expires.
- `message_blobs`: the blobs declared in `OuterHeader.blobIds`, one row each with its position, `data` `NULL`
  until *Upload blob* fills it. A message is *visible* only when no declared blob is `NULL`, so a recipient never
  sees a message whose attachments are not all there. A second upload with different bytes answers
  `409 duplicate`; with the same bytes it is a no-op.

Both child tables cascade on the deletion of their message, so expiry of a `messages` row removes its recipients
and blobs in one statement.

## Lifetimes

| Table                      | Removed when                                               |
|----------------------------|------------------------------------------------------------|
| `nonces`                   | `issued_at` + 60 s has passed, or on first use              |
| `messages` and children    | `submitted_at` + T_dup has passed; unreadable after TTL     |
| `users`                    | never; `revoked_by` is set when a CRL revokes one of its serials |
| `crls`, `revoked_serials`  | never                                                      |

Every read filters on TTL, so a message is never served after its TTL whether or not the sweep ran, and no blob
can be uploaded into an expired message during the `T_dup` window. The sweep (`store::delete_expired`) is housekeeping: the
server runs it every minute from a background task, deleting messages older than `T_dup` with their children and
nonces past the challenge validity. A submit that meets a message row older than `T_dup` the sweep has not reached
treats the id as free, deletes the row and stores the new message.

One race is not closed by the keys: an upload of a pair whose serial is in a CRL being applied at the same instant
can read `revoked_serials` before the CRL's rows land and list the user after the CRL's `UPDATE` ran. The next
CRL, which carries the serial again, revokes the user; a CA client that uploads one thing at a time never triggers
it.
