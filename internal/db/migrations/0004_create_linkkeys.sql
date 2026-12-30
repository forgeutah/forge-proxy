-- +goose Up
-- The LinkKeys account a member has linked: a permanent account id (a UUID)
-- at a home domain. One per member, and one member per account.
-- +goose StatementBegin
CREATE TABLE linkkeys_identities (
    user_id     INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    lk_user_id  TEXT    NOT NULL,
    lk_domain   TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    UNIQUE (lk_domain, lk_user_id)
);
-- +goose StatementEnd

-- A human check in flight, from the moment a member is sent to their home
-- domain until they are back and it is settled. Bound to the session that
-- started it, and gone with that session.
--   stage 0: started, the browser is away
--   stage 1: the callback has been taken (a handle is taken once)
--   stage 2: verified, waiting for the member's session to claim it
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

-- The human decision a session currently holds and the ticket that renews
-- it. Deleted with the session: sign-out, expiry and force-logout all end it.
-- +goose StatementBegin
CREATE TABLE linkkeys_human (
    session_id         TEXT    PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    lk_user_id         TEXT    NOT NULL,
    lk_domain          TEXT    NOT NULL,
    human_until        INTEGER NOT NULL,
    ticket             BLOB    NOT NULL,
    ticket_expires_at  INTEGER NOT NULL
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE linkkeys_human;
-- +goose StatementEnd

-- +goose StatementBegin
DROP TABLE linkkeys_pending;
-- +goose StatementEnd

-- +goose StatementBegin
DROP TABLE linkkeys_identities;
-- +goose StatementEnd
