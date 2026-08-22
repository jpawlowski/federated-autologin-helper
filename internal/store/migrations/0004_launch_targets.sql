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
--
-- Redeeming deletes the row: single use is enforced by its absence rather than by a flag,
-- which also means a record of where somebody was sent does not outlive its one use.
CREATE TABLE enrolment_targets (
    id            TEXT PRIMARY KEY,
    principal_id  TEXT NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    credential_id TEXT REFERENCES credentials (id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL
);
CREATE INDEX enrolment_targets_expiry_idx ON enrolment_targets (expires_at);
