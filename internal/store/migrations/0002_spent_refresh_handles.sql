-- Spent refresh handles, kept so that presenting one again can be recognised.
--
-- Rotation alone only refuses the request: the session carries the current hash, and an
-- old one simply does not match anything. But a legitimate client never presents a spent
-- handle, so seeing one is the signature of a stolen handle being used alongside the real
-- one — and the right response is to end the whole chain, not to fail one request and
-- leave the thief and the victim both signed in.
CREATE TABLE spent_refresh_handles (
    handle_hash TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES ext_sessions (id) ON DELETE CASCADE,
    spent_at    TEXT NOT NULL
);
CREATE INDEX spent_refresh_handles_session_idx ON spent_refresh_handles (session_id);
