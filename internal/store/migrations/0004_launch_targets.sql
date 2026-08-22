-- Where a credential's application actually lives, so a portal tile can lead somewhere.
--
-- A host pattern is not enough: *.intern names a set, not a page. Without an address the
-- enrollment flow has nowhere to send somebody after setting them up, and the whole point
-- of starting from a tile is that they end up where they were going.
ALTER TABLE credentials ADD COLUMN launch_url TEXT;

-- Enrollment tokens: what somebody was heading for, remembered across an installation.
--
-- The target is stored as a credential identifier and resolved server-side. A token that
-- could carry a URL would be an open redirect, and at exactly the moment somebody is being
-- asked to trust the thing.
CREATE TABLE enrolment_targets (
    id            TEXT PRIMARY KEY,
    principal_id  TEXT REFERENCES principals (id) ON DELETE CASCADE,
    credential_id TEXT REFERENCES credentials (id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    -- Single use. A link that stays valid is a link that can be replayed out of a browser
    -- history or a chat message.
    consumed_at   TEXT
);
CREATE INDEX enrolment_targets_expiry_idx ON enrolment_targets (expires_at);
