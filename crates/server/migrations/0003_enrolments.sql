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
