-- Core schema: principals, credentials, login profiles and the audit trail.
--
-- Two conventions run through all of it:
--   * Secrets are never stored here. Columns ending in _ref hold an opaque SecretRef
--     URI; the material lives wherever that reference points. There is deliberately no
--     column a plaintext secret could be written to by mistake.
--   * Roles are absent. They are derived from identity provider claims on every
--     request, so there is nothing here for a compromised admin session to change.
--     See ADR 0005.

-- A principal is a person. They may hold several authentication bindings.
CREATE TABLE principals (
    id                 TEXT PRIMARY KEY,
    display_name       TEXT NOT NULL DEFAULT '',
    email              TEXT NOT NULL DEFAULT '',

    -- 'token' for federated identities, 'local' for the bootstrap owner created before
    -- an identity provider exists.
    roles_source       TEXT NOT NULL CHECK (roles_source IN ('token', 'local')),

    -- Snapshot of the roles seen at the last successful sign-in. Break-glass runs when
    -- the identity provider is unreachable and cannot read the group claim, so it falls
    -- back to this — bounded by an age limit, or a departed owner would keep access.
    cached_roles_json  TEXT NOT NULL DEFAULT '[]',
    roles_verified_at  TEXT,

    -- Everything issued before this instant is rejected. This is the revocation
    -- primitive: cheaper and more complete than listing individual tokens.
    tokens_not_before  TEXT,

    last_seen_at       TEXT,
    last_acr           TEXT NOT NULL DEFAULT '',
    last_amr           TEXT NOT NULL DEFAULT '',

    -- Set when the principal has been erased. The audit trail keeps referring to
    -- surrogate_id so it stays countable without naming anyone.
    erased_at          TEXT,
    surrogate_id       TEXT NOT NULL,

    created_at         TEXT NOT NULL
);
CREATE UNIQUE INDEX principals_surrogate_idx ON principals (surrogate_id);
CREATE INDEX principals_email_idx            ON principals (email) WHERE email <> '';
CREATE INDEX principals_last_seen_idx        ON principals (last_seen_at);

-- How a principal proves who they are. A passkey is an additional binding to a person,
-- not an identity of its own — which is what lets a local bootstrap owner later sign in
-- through OIDC as well, and what makes losing the owner role disable the passkey while
-- leaving the federated login intact.
CREATE TABLE principal_bindings (
    id                     TEXT PRIMARY KEY,
    principal_id           TEXT NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    kind                   TEXT NOT NULL CHECK (kind IN ('oidc', 'passkey')),

    issuer                 TEXT,   -- kind = 'oidc'
    subject                TEXT,   -- kind = 'oidc'

    webauthn_credential_id BLOB,   -- kind = 'passkey'
    public_key             BLOB,
    aaguid                 TEXT,
    sign_count             INTEGER NOT NULL DEFAULT 0,

    created_at             TEXT NOT NULL,
    last_used_at           TEXT,
    disabled_at            TEXT,
    disabled_reason        TEXT,

    CHECK (
        (kind = 'oidc'    AND issuer IS NOT NULL AND subject IS NOT NULL) OR
        (kind = 'passkey' AND webauthn_credential_id IS NOT NULL AND public_key IS NOT NULL)
    )
);
CREATE UNIQUE INDEX principal_bindings_oidc_idx    ON principal_bindings (issuer, subject) WHERE kind = 'oidc';
CREATE UNIQUE INDEX principal_bindings_passkey_idx ON principal_bindings (webauthn_credential_id) WHERE kind = 'passkey';
CREATE INDEX principal_bindings_principal_idx      ON principal_bindings (principal_id);

-- A login profile describes how to sign in to one application: the step sequence and
-- the locator bundles. flow_json is pure data and is never executed. See ADR 0011.
CREATE TABLE login_profiles (
    id                       TEXT PRIMARY KEY,
    name                     TEXT NOT NULL,
    host_pattern             TEXT NOT NULL,
    url_pattern              TEXT NOT NULL DEFAULT '',

    flow_json                TEXT NOT NULL,
    login_frame_origins_json TEXT NOT NULL DEFAULT '[]',

    auto_login_policy        TEXT NOT NULL DEFAULT 'default_confirm'
                             CHECK (auto_login_policy IN (
                                 'forced_immediate', 'default_immediate',
                                 'default_confirm', 'forced_confirm', 'disabled')),

    default_input_strategy   TEXT NOT NULL DEFAULT 'native_setter'
                             CHECK (default_input_strategy IN ('native_setter', 'synthetic_keys', 'cdp_input')),
    max_escalation           TEXT NOT NULL DEFAULT 'synthetic_keys'
                             CHECK (max_escalation IN ('native_setter', 'synthetic_keys', 'cdp_input')),
    allow_cdp                INTEGER NOT NULL DEFAULT 0,
    needs_focus              INTEGER NOT NULL DEFAULT 0,

    -- Immediate sign-in requires a reviewed profile. Heuristic detection alone may only
    -- ever offer the click path.
    approved                 INTEGER NOT NULL DEFAULT 0,
    approved_by              TEXT,
    approved_at              TEXT,

    version                  INTEGER NOT NULL DEFAULT 1,
    learned_by               TEXT,
    learned_at               TEXT,
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL
);
CREATE INDEX login_profiles_host_idx ON login_profiles (host_pattern);

CREATE TABLE profile_versions (
    profile_id TEXT NOT NULL REFERENCES login_profiles (id) ON DELETE CASCADE,
    version    INTEGER NOT NULL,
    flow_json  TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (profile_id, version)
);

-- Envelope-encrypted secret material, used only when FALH_SECRET_STORE = sqlite.
-- With an external backend this table stays empty and credentials hold a reference
-- pointing outward instead.
CREATE TABLE secret_blobs (
    id          TEXT PRIMARY KEY,
    ciphertext  BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    wrapped_dek BLOB NOT NULL,
    key_id      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE credentials (
    id                TEXT PRIMARY KEY,
    label             TEXT NOT NULL,
    host_pattern      TEXT NOT NULL,
    login_profile_id  TEXT REFERENCES login_profiles (id) ON DELETE SET NULL,

    -- Opaque SecretRef URIs. Never plaintext.
    username_ref      TEXT NOT NULL,
    password_ref      TEXT NOT NULL,
    totp_seed_ref     TEXT,

    -- Exactly one of these decides who may use the credential: a group for a shared
    -- service account, or a subject for a personal account.
    allowed_group     TEXT,
    allowed_user_sub  TEXT,

    -- Optional step-up requirement for particularly sensitive entries.
    require_acr       TEXT,

    enabled           INTEGER NOT NULL DEFAULT 1,
    paused_reason     TEXT,
    fail_count        INTEGER NOT NULL DEFAULT 0,
    fail_window_start TEXT,

    created_by        TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    updated_by        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,

    CHECK ((allowed_group IS NOT NULL) <> (allowed_user_sub IS NOT NULL))
);
CREATE INDEX credentials_host_idx  ON credentials (host_pattern);
CREATE INDEX credentials_group_idx ON credentials (allowed_group) WHERE allowed_group IS NOT NULL;
CREATE INDEX credentials_user_idx  ON credentials (allowed_user_sub) WHERE allowed_user_sub IS NOT NULL;

-- Human-readable names for opaque group values, such as Entra object GUIDs. Cosmetic
-- only: authorization always compares the raw claim value.
CREATE TABLE group_alias (
    group_value  TEXT PRIMARY KEY,
    display_name TEXT NOT NULL
);

CREATE TABLE admin_sessions (
    id                  TEXT PRIMARY KEY,
    principal_id        TEXT NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    roles_json          TEXT NOT NULL,
    auth_method         TEXT NOT NULL CHECK (auth_method IN ('oidc', 'passkey')),
    idp_sid             TEXT,
    ip                  TEXT NOT NULL DEFAULT '',
    ua                  TEXT NOT NULL DEFAULT '',
    created_at          TEXT NOT NULL,
    idle_expires_at     TEXT NOT NULL,
    absolute_expires_at TEXT NOT NULL
);
CREATE INDEX admin_sessions_principal_idx ON admin_sessions (principal_id);
CREATE INDEX admin_sessions_expiry_idx    ON admin_sessions (absolute_expires_at);

-- Sessions FALH issues to the browser extension. Short-lived access tokens plus a
-- rotating refresh handle, both bound to a DPoP key. See ADR 0014.
CREATE TABLE ext_sessions (
    id                  TEXT PRIMARY KEY,
    principal_id        TEXT NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    idp_sid             TEXT,
    dpop_jkt            TEXT NOT NULL,
    refresh_handle_hash TEXT NOT NULL,
    generation          INTEGER NOT NULL DEFAULT 1,
    ext_id              TEXT NOT NULL DEFAULT '',
    ext_version         TEXT NOT NULL DEFAULT '',
    client_ip           TEXT NOT NULL DEFAULT '',
    created_at          TEXT NOT NULL,
    last_used_at        TEXT,
    idp_revalidated_at  TEXT,
    revoked_at          TEXT,
    revoked_by          TEXT,
    revoked_reason      TEXT
);
CREATE UNIQUE INDEX ext_sessions_handle_idx    ON ext_sessions (refresh_handle_hash);
CREATE INDEX ext_sessions_principal_idx        ON ext_sessions (principal_id);
CREATE INDEX ext_sessions_sid_idx              ON ext_sessions (idp_sid) WHERE idp_sid IS NOT NULL;

-- Replay protection for back-channel logout tokens.
CREATE TABLE logout_tokens_seen (
    jti         TEXT NOT NULL,
    iss         TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (jti, iss)
);

CREATE TABLE revocations (
    subject_or_jti TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('subject', 'jti')),
    reason         TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL,
    expires_at     TEXT,
    PRIMARY KEY (subject_or_jti, kind)
);

-- The raw, append-only event stream. Nothing updates a row here.
CREATE TABLE audit_log (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                 TEXT NOT NULL,
    actor_principal_id TEXT,
    actor_label        TEXT NOT NULL DEFAULT '',
    auth_method        TEXT,
    action             TEXT NOT NULL,

    -- Retention is staged by class, and size trimming never touches 'security'.
    event_class        TEXT NOT NULL DEFAULT 'access'
                       CHECK (event_class IN ('security', 'access', 'operational')),

    credential_id      TEXT,
    host               TEXT NOT NULL DEFAULT '',
    client_ip          TEXT NOT NULL DEFAULT '',
    client_kind        TEXT NOT NULL DEFAULT '',
    result             TEXT NOT NULL DEFAULT '',
    detail             TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_log_ts_idx     ON audit_log (ts);
CREATE INDEX audit_log_actor_idx  ON audit_log (actor_principal_id);
CREATE INDEX audit_log_class_idx  ON audit_log (event_class, ts);
CREATE INDEX audit_log_cred_idx   ON audit_log (credential_id);

-- Correlated view over the raw stream, one row per attempt.
--
-- Only the server-observed stages are authoritative. The outcome is reported by the
-- extension and is labelled as such; when none arrives it is recorded as 'undetermined'
-- rather than dropped. page_matched is absent on purpose — it would tell the server when
-- someone visited a page, which is browsing data with no operational value.
CREATE TABLE login_attempts (
    id             TEXT PRIMARY KEY,
    principal_id   TEXT REFERENCES principals (id) ON DELETE SET NULL,
    credential_id  TEXT,
    host           TEXT NOT NULL,
    profile_id     TEXT,

    ts_requested   TEXT NOT NULL,
    ts_released    TEXT,
    ts_outcome     TEXT,

    stage          TEXT NOT NULL CHECK (stage IN (
                       'credential_requested', 'credential_denied', 'credential_released')),
    outcome        TEXT CHECK (outcome IN ('success', 'failed', 'aborted', 'undetermined')),
    failure_reason TEXT,
    reported_by    TEXT CHECK (reported_by IN ('server', 'client')),

    client_ip      TEXT NOT NULL DEFAULT '',
    client_kind    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX login_attempts_principal_idx ON login_attempts (principal_id, ts_requested);
CREATE INDEX login_attempts_cred_idx      ON login_attempts (credential_id, ts_requested);
CREATE INDEX login_attempts_ts_idx        ON login_attempts (ts_requested);

-- Aggregated at write time rather than stored per event: one row per flow step per
-- sign-in would be the fastest growing table in the system. See ADR 0012.
CREATE TABLE locator_stats (
    profile_id   TEXT NOT NULL REFERENCES login_profiles (id) ON DELETE CASCADE,
    step_index   INTEGER NOT NULL,
    locator_rank INTEGER NOT NULL,
    day          TEXT NOT NULL,
    ok_count     INTEGER NOT NULL DEFAULT 0,
    fail_count   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (profile_id, step_index, locator_rank, day)
);

-- Counters with no personal reference, kept longer than the detailed events so that
-- operational insight survives the retention cut-off.
CREATE TABLE usage_rollups (
    period        TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    uses          INTEGER NOT NULL DEFAULT 0,
    failures      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (period, credential_id, host)
);

-- Per-user behaviour of the banner. The choice of server, when several are configured,
-- is deliberately absent: it lives only in the extension, because storing it here would
-- tell one server that another also holds credentials for the same host.
CREATE TABLE user_preferences (
    principal_id TEXT NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    scope        TEXT NOT NULL CHECK (scope IN ('global', 'host')),
    host         TEXT NOT NULL DEFAULT '',
    mode         TEXT NOT NULL CHECK (mode IN ('immediate', 'confirm')),
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (principal_id, scope, host)
);

CREATE TABLE learning_sessions (
    id              TEXT PRIMARY KEY,
    admin_sub       TEXT NOT NULL,
    host            TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('recording', 'submitted', 'discarded')),
    draft_flow_json TEXT,
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL
);

-- Entries found in a password manager vault. They do nothing until approved, and a later
-- change to the entitlement-relevant fields requires re-approval. See ADR 0013.
CREATE TABLE discovered_items (
    external_id               TEXT NOT NULL,
    source                    TEXT NOT NULL,
    title                     TEXT NOT NULL DEFAULT '',
    tags_json                 TEXT NOT NULL DEFAULT '[]',

    proposed_host             TEXT NOT NULL DEFAULT '',
    proposed_group            TEXT NOT NULL DEFAULT '',
    proposed_profile          TEXT NOT NULL DEFAULT '',

    entitlement_hash          TEXT NOT NULL,
    approved_entitlement_hash TEXT,

    state                     TEXT NOT NULL CHECK (state IN (
                                  'new', 'approved', 'change_pending', 'ignored', 'stale')),
    linked_credential_id      TEXT REFERENCES credentials (id) ON DELETE SET NULL,
    first_seen_at             TEXT NOT NULL,
    last_seen_at              TEXT NOT NULL,
    PRIMARY KEY (source, external_id)
);
