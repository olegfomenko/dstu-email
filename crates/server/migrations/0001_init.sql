-- The server's tables, one group per concern of the store. Times are Unix seconds, ids and
-- certificates are DER bytes.

-- Applied CRLs (5.4); the last applied cRLNumber is the greatest.
CREATE TABLE crls (
    number     BIGINT PRIMARY KEY,
    applied_at BIGINT NOT NULL
);

-- Users (4.6). A row is never deleted: revoked_by names the CRL that removed the user, and the
-- UserID can never be listed again. not_after is the earlier notAfter of the pair. A user is listed
-- while not removed by a CRL, before not_after, and within T_inactive of last_auth_at, which starts
-- when the CA uploads the pair and moves on with every successful authentication.
-- Failed authentications (5.5.2): fail_count of them in a row, each within T_fail of the one
-- before; last_failed_at, the time of the last one; cooldown_until, the end of the last cooldown.
CREATE TABLE users (
    user_id        BYTEA   PRIMARY KEY,
    cert_sig       BYTEA   NOT NULL,
    cert_enc       BYTEA   NOT NULL,
    display_name   TEXT    NOT NULL,
    serial_sig     BYTEA   NOT NULL,
    serial_enc     BYTEA   NOT NULL,
    ski_enc        BYTEA   NOT NULL,
    not_after      BIGINT  NOT NULL,
    last_auth_at   BIGINT  NOT NULL,
    revoked_by     BIGINT  REFERENCES crls (number),
    fail_count     INTEGER NOT NULL DEFAULT 0,
    last_failed_at BIGINT,
    cooldown_until BIGINT
);

-- Every serial of every applied CRL, whether or not a listed user carried it.
CREATE TABLE revoked_serials (
    serial     BYTEA  PRIMARY KEY,
    crl_number BIGINT NOT NULL REFERENCES crls (number)
);

-- Challenge nonces (5.5), each used once.
CREATE TABLE nonces (
    nonce     BYTEA  PRIMARY KEY,
    user_id   BYTEA  NOT NULL,
    issued_at BIGINT NOT NULL
);
CREATE INDEX nonces_issued_at ON nonces (issued_at);

-- Sessions (5.5.1): one row per session token issued, by the token's nonce, kept until expires_at.
-- last_used_at is the time of the last request with the token. ended_at is set when the session
-- ends before expires_at: by Logout, by T_idle without use, or by a CRL that removes the user.
CREATE TABLE sessions (
    nonce        BYTEA  PRIMARY KEY,
    user_id      BYTEA  NOT NULL,
    expires_at   BIGINT NOT NULL,
    last_used_at BIGINT NOT NULL,
    ended_at     BIGINT
);
CREATE INDEX sessions_user_id ON sessions (user_id);
CREATE INDEX sessions_expires_at ON sessions (expires_at);

-- Stored messages. A row is readable for TTL and kept for T_dup, so the id stays taken for the
-- skew window after expiry and a retry of the same body by the same submitter is still recognised
-- (5.7). cursor is the global mailbox order: a message takes it from messages_cursor_seq when it
-- becomes visible (server-api Submit message), not when stored, so a recipient's cursor never
-- passes a message still awaiting blobs. NULL until then.
CREATE TABLE messages (
    message_id   BYTEA  PRIMARY KEY,
    submitter    BYTEA  NOT NULL,
    body         BYTEA  NOT NULL,
    body_hash    BYTEA  NOT NULL,
    submitted_at BIGINT NOT NULL,
    cursor       BIGINT UNIQUE
);
CREATE SEQUENCE messages_cursor_seq OWNED BY messages.cursor;
CREATE INDEX messages_submitted_at ON messages (submitted_at);

CREATE TABLE message_recipients (
    message_id BYTEA NOT NULL REFERENCES messages (message_id) ON DELETE CASCADE,
    user_id    BYTEA NOT NULL,
    PRIMARY KEY (message_id, user_id)
);
CREATE INDEX message_recipients_user_id ON message_recipients (user_id);

-- Declared blobs; data is NULL until uploaded.
CREATE TABLE message_blobs (
    blob_id    BYTEA PRIMARY KEY,
    message_id BYTEA NOT NULL REFERENCES messages (message_id) ON DELETE CASCADE,
    position   INT   NOT NULL,
    data       BYTEA
);
CREATE INDEX message_blobs_message_id ON message_blobs (message_id);

-- Enrolments (5.3): one row per invitation the CA registered, with the four CMC messages filled in
-- as they arrive, in column order. The messages are DER as received; display_name, validity_days
-- and expires_at repeat the invitation, and user_id and the SKIs are computed from the requested
-- keys, for reading the table. Rows are kept for good.
CREATE TABLE enrolments (
    enrolment_id          BYTEA  PRIMARY KEY,
    invite                BYTEA  NOT NULL,
    expires_at            BIGINT NOT NULL,
    display_name          TEXT   NOT NULL,
    validity_days         BIGINT NOT NULL CHECK (validity_days > 0),
    user_id               BYTEA  UNIQUE,
    ski_sig               BYTEA,
    ski_enc               BYTEA,
    certification_request BYTEA,
    challenge             BYTEA,
    decrypted_challenge   BYTEA,
    certificates          BYTEA,
    registered_at         BIGINT NOT NULL,
    updated_at            BIGINT NOT NULL
);
