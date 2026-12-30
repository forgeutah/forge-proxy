-- +goose Up
-- A check in flight can now be a sign-in, which has no session yet: the
-- session column becomes optional and the row says which it is. The table
-- only ever holds the last few minutes of round-trips, so it is replaced
-- rather than altered; a member caught mid-trip starts again.
--   mode 0: a human check for the session that started it
--   mode 1: a sign-in
-- +goose StatementBegin
DROP TABLE linkkeys_pending;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TABLE linkkeys_pending (
    handle             TEXT    PRIMARY KEY,
    mode               INTEGER NOT NULL DEFAULT 0,
    session_id         TEXT    REFERENCES sessions(id) ON DELETE CASCADE,
    stage              INTEGER NOT NULL DEFAULT 0,
    nonce              TEXT    NOT NULL,
    home_domain        TEXT    NOT NULL,
    api_base           TEXT    NOT NULL,
    return_to          TEXT    NOT NULL,
    expires_at         INTEGER NOT NULL,
    lk_user_id         TEXT,
    display_name       TEXT,
    email              TEXT,
    human_until        INTEGER,
    ticket             BLOB,
    ticket_expires_at  INTEGER,
    CHECK ((mode = 0) = (session_id IS NOT NULL))
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE linkkeys_pending;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TABLE linkkeys_pending (
    handle             TEXT    PRIMARY KEY,
    session_id         TEXT    NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    stage              INTEGER NOT NULL DEFAULT 0,
    nonce              TEXT    NOT NULL,
    home_domain        TEXT    NOT NULL,
    api_base           TEXT    NOT NULL,
    return_to          TEXT    NOT NULL,
    expires_at         INTEGER NOT NULL,
    lk_user_id         TEXT,
    display_name       TEXT,
    human_until        INTEGER,
    ticket             BLOB,
    ticket_expires_at  INTEGER
);
-- +goose StatementEnd
