// Package extsession issues and revokes the sessions FALH grants to the browser
// extension.
//
// After PKCE against the identity provider, the extension exchanges the result once for
// a FALH session: a short-lived access token carrying role and capabilities, plus a
// server-side refresh handle that can be revoked immediately.
//
// Using the identity provider's own token directly would be less code, but revocation
// would then mean waiting for expiry, and the five supported providers differ sharply in
// refresh semantics. Ending those differences at the system boundary is worth the token
// issuing. See ADR 0014.
package extsession

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
)

var (
	// ErrUnknown reports a session that does not exist.
	ErrUnknown = errors.New("extsession: unknown session")

	// ErrRevoked reports a session that has been ended.
	ErrRevoked = errors.New("extsession: the session has been revoked")

	// ErrHandleReused reports a refresh handle presented twice. This is the classic
	// indication that a handle was stolen, so the whole chain is revoked rather than
	// only the request refused.
	ErrHandleReused = errors.New("extsession: this refresh handle has already been used")

	// ErrKeyMismatch reports a request presenting a different key from the one the
	// session is bound to.
	ErrKeyMismatch = errors.New("extsession: the request is signed with a different key")
)

// Options configures lifetimes.
type Options struct {
	// AccessTokenTTL is deliberately short. The extension can always refresh, and a
	// short life bounds how long a revocation takes to bite.
	AccessTokenTTL time.Duration

	// RefreshTTL is how long a session may live without any use at all.
	RefreshTTL time.Duration

	// RevalidateAfter is how often membership is re-checked against the identity
	// provider. Group changes take effect within this interval without a round trip on
	// every request.
	RevalidateAfter time.Duration
}

func (o Options) withDefaults() Options {
	if o.AccessTokenTTL == 0 {
		o.AccessTokenTTL = 5 * time.Minute
	}
	if o.RefreshTTL == 0 {
		o.RefreshTTL = 30 * 24 * time.Hour
	}
	if o.RevalidateAfter == 0 {
		o.RevalidateAfter = 15 * time.Minute
	}
	return o
}

// Grant is what the extension receives.
type Grant struct {
	AccessToken   string
	ExpiresIn     int
	RefreshHandle string
	Roles         []string
	SessionID     string
}

// Claims are what an access token carries.
type Claims struct {
	SessionID   string   `json:"sid"`
	PrincipalID string   `json:"sub"`
	Roles       []string `json:"roles"`
	Thumbprint  string   `json:"cnf_jkt"`
	IssuedAt    int64    `json:"iat"`
	ExpiresAt   int64    `json:"exp"`
	ACR         string   `json:"acr,omitempty"`
}

// Manager issues and validates sessions.
type Manager struct {
	db      *sql.DB
	clock   clock.Clock
	rand    io.Reader
	opts    Options
	signKey []byte
}

// NewManager builds a Manager. The signing key is generated per process: an access token
// only has to survive minutes, and a restart invalidating outstanding tokens is
// acceptable, because the extension simply refreshes.
func NewManager(db *sql.DB, src clock.Source, opts Options) (*Manager, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(src.Rand, key); err != nil {
		return nil, fmt.Errorf("extsession: generating the signing key: %w", err)
	}
	return &Manager{db: db, clock: src.Clock, rand: src.Rand, opts: opts.withDefaults(), signKey: key}, nil
}

// Issue creates a session bound to the presented key.
func (m *Manager) Issue(ctx context.Context, principalID string, roles principal.RoleSet, thumbprint, acr, idpSID, extID, extVersion, clientIP string) (*Grant, error) {
	sessionID, err := m.newID()
	if err != nil {
		return nil, err
	}
	handle, err := m.newHandle()
	if err != nil {
		return nil, err
	}

	now := m.clock.Now().UTC()
	if _, err := m.db.ExecContext(ctx, `
		INSERT INTO ext_sessions
			(id, principal_id, idp_sid, dpop_jkt, refresh_handle_hash, generation,
			 ext_id, ext_version, client_ip, created_at, last_used_at, idp_revalidated_at)
		VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`,
		sessionID, principalID, nullable(idpSID), thumbprint, hashHandle(handle),
		extID, extVersion, clientIP, ts(now), ts(now), ts(now),
	); err != nil {
		return nil, fmt.Errorf("extsession: creating: %w", err)
	}

	return m.grant(sessionID, principalID, roles, thumbprint, acr, handle, now), nil
}

// Refresh rotates a session.
//
// Handles are single use. Presenting a spent one revokes the entire chain rather than
// merely failing: a legitimate client never does this, so it is the signature of a stolen
// handle being used alongside the real one.
func (m *Manager) Refresh(ctx context.Context, handle, thumbprint string, roles principal.RoleSet, acr string) (*Grant, error) {
	var (
		sessionID, principalID, boundKey string
		generation                       int
		revokedAt                        sql.NullString
	)
	err := m.db.QueryRowContext(ctx, `
		SELECT id, principal_id, dpop_jkt, generation, revoked_at
		FROM ext_sessions WHERE refresh_handle_hash = ?`, hashHandle(handle),
	).Scan(&sessionID, &principalID, &boundKey, &generation, &revokedAt)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		// Not the current handle. If it is one we have already spent, this is the
		// signature of a stolen handle being used alongside the real one, and the whole
		// chain goes. Refusing the request alone would leave both parties signed in.
		if sessionID, spent := m.spentHandleSession(ctx, handle); spent {
			_ = m.revoke(ctx, sessionID, "system", "a spent refresh handle was presented again")
		}
		return nil, ErrHandleReused
	case err != nil:
		return nil, fmt.Errorf("extsession: looking up the handle: %w", err)
	case revokedAt.Valid:
		return nil, ErrRevoked
	}

	// The handle alone is not enough: it is bound to the key that obtained it.
	if !hmac.Equal([]byte(boundKey), []byte(thumbprint)) {
		_ = m.revoke(ctx, sessionID, "system", "refresh presented with a different key")
		return nil, ErrKeyMismatch
	}

	next, err := m.newHandle()
	if err != nil {
		return nil, err
	}
	now := m.clock.Now().UTC()

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("extsession: rotating: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		"INSERT OR IGNORE INTO spent_refresh_handles (handle_hash, session_id, spent_at) VALUES (?, ?, ?)",
		hashHandle(handle), sessionID, ts(now),
	); err != nil {
		return nil, fmt.Errorf("extsession: recording the spent handle: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE ext_sessions
		SET refresh_handle_hash = ?, generation = generation + 1, last_used_at = ?, idp_revalidated_at = ?
		WHERE id = ?`,
		hashHandle(next), ts(now), ts(now), sessionID,
	); err != nil {
		return nil, fmt.Errorf("extsession: rotating: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("extsession: rotating: %w", err)
	}

	return m.grant(sessionID, principalID, roles, thumbprint, acr, next, now), nil
}

// spentHandleSession reports which session a previously used handle belonged to.
func (m *Manager) spentHandleSession(ctx context.Context, handle string) (string, bool) {
	var sessionID string
	err := m.db.QueryRowContext(ctx,
		"SELECT session_id FROM spent_refresh_handles WHERE handle_hash = ?", hashHandle(handle)).Scan(&sessionID)
	if err != nil {
		return "", false
	}
	return sessionID, true
}

func (m *Manager) grant(sessionID, principalID string, roles principal.RoleSet, thumbprint, acr, handle string, now time.Time) *Grant {
	claims := Claims{
		SessionID:   sessionID,
		PrincipalID: principalID,
		Roles:       roles.Strings(),
		Thumbprint:  thumbprint,
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(m.opts.AccessTokenTTL).Unix(),
		ACR:         acr,
	}
	return &Grant{
		AccessToken:   m.sign(claims),
		ExpiresIn:     int(m.opts.AccessTokenTTL.Seconds()),
		RefreshHandle: handle,
		Roles:         claims.Roles,
		SessionID:     sessionID,
	}
}

// Validate checks an access token and the key it is bound to.
func (m *Manager) Validate(ctx context.Context, token, thumbprint string) (*Claims, error) {
	claims, err := m.verify(token)
	if err != nil {
		return nil, err
	}

	if !hmac.Equal([]byte(claims.Thumbprint), []byte(thumbprint)) {
		// This is what makes a stolen token worthless.
		return nil, ErrKeyMismatch
	}
	if m.clock.Now().Unix() > claims.ExpiresAt {
		return nil, errors.New("extsession: the access token has expired")
	}

	var revokedAt, notBefore sql.NullString
	err = m.db.QueryRowContext(ctx, `
		SELECT s.revoked_at, p.tokens_not_before
		FROM ext_sessions s JOIN principals p ON p.id = s.principal_id
		WHERE s.id = ?`, claims.SessionID).Scan(&revokedAt, &notBefore)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrUnknown
	case err != nil:
		return nil, fmt.Errorf("extsession: checking the session: %w", err)
	case revokedAt.Valid:
		return nil, ErrRevoked
	}

	// The not-before marker is the revocation primitive: one value invalidates
	// everything issued to a person before it, across every session they hold.
	if notBefore.Valid {
		if cutoff, err := time.Parse(time.RFC3339Nano, notBefore.String); err == nil {
			if time.Unix(claims.IssuedAt, 0).Before(cutoff) {
				return nil, ErrRevoked
			}
		}
	}

	return claims, nil
}

// NeedsRevalidation reports whether membership should be re-checked with the identity
// provider before the next refresh.
func (m *Manager) NeedsRevalidation(ctx context.Context, sessionID string) (bool, error) {
	var last sql.NullString
	if err := m.db.QueryRowContext(ctx,
		"SELECT idp_revalidated_at FROM ext_sessions WHERE id = ?", sessionID).Scan(&last); err != nil {
		return false, fmt.Errorf("extsession: reading the revalidation time: %w", err)
	}
	if !last.Valid {
		return true, nil
	}
	at, err := time.Parse(time.RFC3339Nano, last.String)
	if err != nil {
		// A timestamp we cannot read means we do not know when membership was last
		// checked, and the safe answer to that is to check again.
		return true, nil //nolint:nilerr // answering in the fail-safe direction
	}
	return m.clock.Now().UTC().Sub(at) > m.opts.RevalidateAfter, nil
}

// Revoke ends one session.
func (m *Manager) Revoke(ctx context.Context, sessionID, by, reason string) error {
	return m.revoke(ctx, sessionID, by, reason)
}

func (m *Manager) revoke(ctx context.Context, sessionID, by, reason string) error {
	_, err := m.db.ExecContext(ctx,
		"UPDATE ext_sessions SET revoked_at = ?, revoked_by = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL",
		ts(m.clock.Now().UTC()), by, reason, sessionID)
	if err != nil {
		return fmt.Errorf("extsession: revoking: %w", err)
	}
	return nil
}

// RevokeByIdPSession ends the sessions belonging to one identity provider session. This
// is what a back-channel logout token carrying a sid acts on.
func (m *Manager) RevokeByIdPSession(ctx context.Context, sid, reason string) (int64, error) {
	if sid == "" {
		return 0, nil
	}
	res, err := m.db.ExecContext(ctx,
		"UPDATE ext_sessions SET revoked_at = ?, revoked_by = 'idp', revoked_reason = ? WHERE idp_sid = ? AND revoked_at IS NULL",
		ts(m.clock.Now().UTC()), reason, sid)
	if err != nil {
		return 0, fmt.Errorf("extsession: revoking by provider session: %w", err)
	}
	return res.RowsAffected()
}

// Sweep removes sessions that have gone unused for longer than the refresh lifetime.
func (m *Manager) Sweep(ctx context.Context) (int64, error) {
	cutoff := m.clock.Now().UTC().Add(-m.opts.RefreshTTL)
	res, err := m.db.ExecContext(ctx, "DELETE FROM ext_sessions WHERE last_used_at < ?", ts(cutoff))
	if err != nil {
		return 0, fmt.Errorf("extsession: sweeping: %w", err)
	}
	return res.RowsAffected()
}

// sign produces a compact, self-contained access token. It is not a JWT: nothing outside
// FALH consumes it, and a bespoke format avoids the algorithm-confusion pitfalls that
// come with a general one.
func (m *Manager) sign(c Claims) string {
	payload, _ := json.Marshal(c)
	encoded := base64.RawURLEncoding.EncodeToString(payload)

	mac := hmac.New(sha256.New, m.signKey)
	mac.Write([]byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (m *Manager) verify(token string) (*Claims, error) {
	encoded, signature, found := strings.Cut(token, ".")
	if !found {
		return nil, errors.New("extsession: malformed access token")
	}

	mac := hmac.New(sha256.New, m.signKey)
	mac.Write([]byte(encoded))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(signature), []byte(want)) {
		return nil, errors.New("extsession: the access token signature does not verify")
	}

	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("extsession: malformed access token")
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, errors.New("extsession: malformed access token")
	}
	return &c, nil
}

func (m *Manager) newID() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(m.rand, buf); err != nil {
		return "", fmt.Errorf("extsession: generating an identifier: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func (m *Manager) newHandle() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(m.rand, buf); err != nil {
		return "", fmt.Errorf("extsession: generating a handle: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// hashHandle stores a digest rather than the handle itself, so reading the database does
// not yield a usable refresh handle.
func hashHandle(handle string) string {
	sum := sha256.Sum256([]byte("falh/refresh-handle/v1\x00" + handle))
	return hex.EncodeToString(sum[:])
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
