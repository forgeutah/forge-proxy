-- +goose Up
-- The callback now only receives the home domain's token and answers at
-- once; the checking happens on the next, same-site, request. The token
-- waits here in between, for seconds, and is cleared once checked. It is
-- sealed to the RP server's key and useless without it.
-- +goose StatementBegin
ALTER TABLE linkkeys_pending ADD COLUMN token TEXT;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE linkkeys_pending DROP COLUMN token;
-- +goose StatementEnd
