-- The server's tables, one group per concern of the Store trait. Times are Unix seconds, ids and
-- certificates are DER bytes.

-- Applied CRLs (5.4); the last applied cRLNumber is the greatest.
CREATE TABLE crls (
    number     BIGINT PRIMARY KEY,
    applied_at BIGINT NOT NULL
);

-- Users (4.6). A row is never deleted: revoked_by names the CRL that removed the user, and the
-- UserID can never be listed again.
CREATE TABLE users (
    user_id      BYTEA PRIMARY KEY,
    cert_sig     BYTEA NOT NULL,
    cert_enc     BYTEA NOT NULL,
    display_name TEXT  NOT NULL,
    serial_sig   BYTEA NOT NULL,
    serial_enc   BYTEA NOT NULL,
    ski_enc      BYTEA NOT NULL,
    revoked_by   BIGINT REFERENCES crls (number)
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

-- Stored messages; cursor is the global mailbox order. A row is readable for TTL and kept for T_dup,
-- so the id stays taken for the skew window after expiry and a retry of the same body by the same
-- submitter is still recognised (5.7).
CREATE TABLE messages (
    message_id   BYTEA     PRIMARY KEY,
    submitter    BYTEA     NOT NULL,
    body         BYTEA     NOT NULL,
    body_hash    BYTEA     NOT NULL,
    submitted_at BIGINT    NOT NULL,
    cursor       BIGSERIAL NOT NULL UNIQUE
);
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
