// Package session manages server-side sessions for the administration interface.
//
// Sessions are stored, not signed into a cookie, so that revoking one takes effect
// immediately rather than at the next expiry. The cookie carries an opaque identifier
// and nothing else.
package session

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
)

// ErrNoSession reports that there is no valid session.
var ErrNoSession = errors.New("session: none")

// CookieName is the session cookie.
const CookieName = "falh_admin_session"

// Options configures lifetimes.
type Options struct {
	// IdleTimeout ends a session that has gone quiet.
	IdleTimeout time.Duration

	// AbsoluteTimeout ends it regardless of activity, so a session cannot be kept
	// alive indefinitely by a background tab.
	AbsoluteTimeout time.Duration

	// BreakGlassAbsoluteTimeout is deliberately shorter. A local sign-in bypasses
	// federation and should not be a comfortable place to stay.
	BreakGlassAbsoluteTimeout time.Duration

	// Secure marks the cookie as HTTPS-only. It is off only for local development,
	// and the deployment documentation says so.
	Secure bool
}

func (o Options) withDefaults() Options {
	if o.IdleTimeout == 0 {
		o.IdleTimeout = 30 * time.Minute
	}
	if o.AbsoluteTimeout == 0 {
		o.AbsoluteTimeout = 8 * time.Hour
	}
	if o.BreakGlassAbsoluteTimeout == 0 {
		o.BreakGlassAbsoluteTimeout = 30 * time.Minute
	}
	return o
}

// Session is an authenticated administration session.
type Session struct {
	ID           string
	PrincipalID  string
	Roles        principal.RoleSet
	AuthMethod   string
	IdPSessionID string
	IP           string
	UserAgent    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// IsBreakGlass reports whether this session was established without the identity
// provider. The interface marks such sessions throughout, so nobody is left unaware of
// how they got in.
func (s *Session) IsBreakGlass() bool { return s.AuthMethod == "passkey" }

// Manager creates, loads and ends sessions.
type Manager struct {
	db    *sql.DB
	clock clock.Clock
	rand  io.Reader
	opts  Options
}

// NewManager builds a Manager.
func NewManager(db *sql.DB, src clock.Source, opts Options) *Manager {
	return &Manager{db: db, clock: src.Clock, rand: src.Rand, opts: opts.withDefaults()}
}

// Create starts a session and returns the value to put in the cookie.
//
// The stored identifier is a digest of the cookie value. Anyone reading the database
// therefore cannot mint a working cookie from it.
func (m *Manager) Create(ctx context.Context, s Session) (cookieValue string, err error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(m.rand, raw); err != nil {
		return "", fmt.Errorf("session: generating an identifier: %w", err)
	}
	cookieValue = base64.RawURLEncoding.EncodeToString(raw)

	absolute := m.opts.AbsoluteTimeout
	if s.AuthMethod == "passkey" {
		absolute = m.opts.BreakGlassAbsoluteTimeout
	}

	now := m.clock.Now().UTC()
	rolesJSON, _ := json.Marshal(s.Roles.Strings())

	if _, err := m.db.ExecContext(ctx, `
		INSERT INTO admin_sessions
			(id, principal_id, roles_json, auth_method, idp_sid, ip, ua,
			 created_at, idle_expires_at, absolute_expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		hashOf(cookieValue), s.PrincipalID, string(rolesJSON), s.AuthMethod,
		nullable(s.IdPSessionID), s.IP, s.UserAgent,
		ts(now), ts(now.Add(m.opts.IdleTimeout)), ts(now.Add(absolute)),
	); err != nil {
		return "", fmt.Errorf("session: creating: %w", err)
	}
	return cookieValue, nil
}

// Load resolves a cookie value to a session, extending the idle window.
//
// An expired session is deleted rather than merely rejected: leaving it behind would
// grow the table and offer nothing.
func (m *Manager) Load(ctx context.Context, cookieValue string) (*Session, error) {
	if cookieValue == "" {
		return nil, ErrNoSession
	}
	id := hashOf(cookieValue)

	var (
		s                                Session
		rolesJSON                        string
		idpSID                           sql.NullString
		createdAt, idleExpiry, absExpiry string
	)
	err := m.db.QueryRowContext(ctx, `
		SELECT id, principal_id, roles_json, auth_method, idp_sid, ip, ua,
		       created_at, idle_expires_at, absolute_expires_at
		FROM admin_sessions WHERE id = ?`, id,
	).Scan(&s.ID, &s.PrincipalID, &rolesJSON, &s.AuthMethod, &idpSID, &s.IP, &s.UserAgent,
		&createdAt, &idleExpiry, &absExpiry)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNoSession
	case err != nil:
		return nil, fmt.Errorf("session: loading: %w", err)
	}

	now := m.clock.Now().UTC()
	idle, absolute := parseTS(idleExpiry), parseTS(absExpiry)
	if now.After(idle) || now.After(absolute) {
		_, _ = m.db.ExecContext(ctx, "DELETE FROM admin_sessions WHERE id = ?", id)
		return nil, ErrNoSession
	}

	var names []string
	_ = json.Unmarshal([]byte(rolesJSON), &names)
	for _, n := range names {
		s.Roles = append(s.Roles, principal.Role(n))
	}
	s.IdPSessionID = idpSID.String
	s.CreatedAt = parseTS(createdAt)
	s.ExpiresAt = absolute

	// The idle window slides; the absolute one never does.
	newIdle := now.Add(m.opts.IdleTimeout)
	if newIdle.After(absolute) {
		newIdle = absolute
	}
	if _, err := m.db.ExecContext(ctx, "UPDATE admin_sessions SET idle_expires_at = ? WHERE id = ?", ts(newIdle), id); err != nil {
		return nil, fmt.Errorf("session: extending: %w", err)
	}

	return &s, nil
}

// Destroy ends one session.
func (m *Manager) Destroy(ctx context.Context, cookieValue string) error {
	if cookieValue == "" {
		return nil
	}
	if _, err := m.db.ExecContext(ctx, "DELETE FROM admin_sessions WHERE id = ?", hashOf(cookieValue)); err != nil {
		return fmt.Errorf("session: destroying: %w", err)
	}
	return nil
}

// DestroyByIdPSession ends the sessions belonging to one identity provider session. This
// is what a back-channel logout token carrying a sid acts on.
func (m *Manager) DestroyByIdPSession(ctx context.Context, sid string) (int64, error) {
	if sid == "" {
		return 0, nil
	}
	res, err := m.db.ExecContext(ctx, "DELETE FROM admin_sessions WHERE idp_sid = ?", sid)
	if err != nil {
		return 0, fmt.Errorf("session: destroying by provider session: %w", err)
	}
	return res.RowsAffected()
}

// Sweep removes expired sessions. Called by the maintenance job.
func (m *Manager) Sweep(ctx context.Context) (int64, error) {
	now := ts(m.clock.Now().UTC())
	res, err := m.db.ExecContext(ctx,
		"DELETE FROM admin_sessions WHERE idle_expires_at < ? OR absolute_expires_at < ?", now, now)
	if err != nil {
		return 0, fmt.Errorf("session: sweeping: %w", err)
	}
	return res.RowsAffected()
}

// Cookie builds the session cookie.
func (m *Manager) Cookie(value string, authMethod string) *http.Cookie {
	maxAge := int(m.opts.AbsoluteTimeout.Seconds())
	if authMethod == "passkey" {
		maxAge = int(m.opts.BreakGlassAbsoluteTimeout.Seconds())
	}
	return &http.Cookie{
		Name:     CookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   m.opts.Secure,
		// Lax rather than Strict: the sign-in returns from the identity provider by
		// top-level navigation, which Strict would drop, leaving the user in a loop.
		SameSite: http.SameSiteLaxMode,
	}
}

// ClearCookie builds the cookie that removes the session client-side.
func (m *Manager) ClearCookie() *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   m.opts.Secure,
		SameSite: http.SameSiteLaxMode,
	}
}

func hashOf(cookieValue string) string {
	sum := sha256.Sum256([]byte("falh/admin-session/v1\x00" + cookieValue))
	return hex.EncodeToString(sum[:])
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
