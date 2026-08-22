-- The raw group values seen at the last sign-in.
--
-- Roles and groups are not the same thing and cannot substitute for one another. Roles
-- decide what someone may do in the administration interface; entitlement to a specific
-- credential is matched against the group value an administrator typed against it, which
-- is the untranslated claim value from the identity provider. Keeping only the derived
-- roles would make group-based entitlement impossible.
ALTER TABLE principals ADD COLUMN last_groups_json TEXT NOT NULL DEFAULT '[]';
