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

-- Failed authentications of the user (5.5.2): fail_count of them in a row, each within T_fail of
-- the one before; last_failed_at, the time of the last one; cooldown_until, the end of the last
-- cooldown.
ALTER TABLE users
    ADD COLUMN fail_count     INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN last_failed_at BIGINT,
    ADD COLUMN cooldown_until BIGINT;
