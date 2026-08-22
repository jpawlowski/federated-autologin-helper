// Package learn manages the recording sessions used to learn a sign-in profile.
//
// The recorder captures an interaction sequence, not a snapshot of selectors. That
// distinction is the whole point: a snapshot breaks the first time the application is
// rebuilt, whereas a sequence of steps described by locator bundles degrades and reports
// that it is degrading. See ADR 0008.
//
// **No entered value is ever stored.** The recorder notes that a field was typed into,
// never what was typed. An administrator learning a profile is signing in for real, with
// a real credential, and capturing it would turn a convenience into a second copy of the
// vault.
package learn

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
)

var (
	// ErrNotFound reports an unknown or finished session.
	ErrNotFound = errors.New("learn: no such recording session")

	// ErrExpired reports a session past its window.
	ErrExpired = errors.New("learn: this recording session has expired")

	// ErrValuesPresent reports a draft carrying entered values. It is refused rather
	// than stripped: something produced it, and that something needs fixing.
	ErrValuesPresent = errors.New("learn: the recording contains entered values, which must never be captured")
)

// Lifetime is how long a recording session stays open.
const Lifetime = 30 * time.Minute

// Session is an open recording.
type Session struct {
	ID        string
	AdminSub  string
	Host      string
	State     string
	Draft     json.RawMessage
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Service manages recording sessions.
type Service struct {
	db    *sql.DB
	clock clock.Clock
	rand  io.Reader
}

// NewService builds one.
func NewService(db *sql.DB, src clock.Source) *Service {
	return &Service{db: db, clock: src.Clock, rand: src.Rand}
}

// Start opens a recording session for one host.
func (s *Service) Start(ctx context.Context, adminSub, host string) (*Session, error) {
	id, err := s.newID()
	if err != nil {
		return nil, err
	}

	now := s.clock.Now().UTC()
	expires := now.Add(Lifetime)

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO learning_sessions (id, admin_sub, host, state, created_at, expires_at)
		VALUES (?, ?, ?, 'recording', ?, ?)`,
		id, adminSub, host, ts(now), ts(expires),
	); err != nil {
		return nil, fmt.Errorf("learn: starting a recording: %w", err)
	}

	return &Session{ID: id, AdminSub: adminSub, Host: host, State: "recording", CreatedAt: now, ExpiresAt: expires}, nil
}

// Active returns the open recording for an administrator, if there is one.
//
// The extension asks for this on every navigation while recording is possible, which is
// how it knows to show the recorder rather than the ordinary banner.
func (s *Service) Active(ctx context.Context, adminSub string) (*Session, error) {
	var (
		session              Session
		draft                sql.NullString
		createdAt, expiresAt string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, admin_sub, host, state, draft_flow_json, created_at, expires_at
		FROM learning_sessions
		WHERE admin_sub = ? AND state = 'recording'
		ORDER BY created_at DESC LIMIT 1`, adminSub,
	).Scan(&session.ID, &session.AdminSub, &session.Host, &session.State, &draft, &createdAt, &expiresAt)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNotFound
	case err != nil:
		return nil, fmt.Errorf("learn: reading the recording: %w", err)
	}

	session.CreatedAt = parseTS(createdAt)
	session.ExpiresAt = parseTS(expiresAt)
	if draft.Valid {
		session.Draft = json.RawMessage(draft.String)
	}

	if s.clock.Now().UTC().After(session.ExpiresAt) {
		_ = s.Discard(ctx, session.ID)
		return nil, ErrExpired
	}
	return &session, nil
}

// Submit stores the recorded draft.
//
// The draft is checked for entered values before anything else. Refusing rather than
// stripping is deliberate: a draft carrying values means the recorder captured something
// it must not, and quietly cleaning it up would hide that.
func (s *Service) Submit(ctx context.Context, id, adminSub string, draft json.RawMessage) error {
	if err := RejectCapturedValues(draft); err != nil {
		return err
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE learning_sessions SET state = 'submitted', draft_flow_json = ?
		WHERE id = ? AND admin_sub = ? AND state = 'recording'`,
		string(draft), id, adminSub)
	if err != nil {
		return fmt.Errorf("learn: storing the recording: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Discard ends a recording without keeping it.
func (s *Service) Discard(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE learning_sessions SET state = 'discarded' WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("learn: discarding the recording: %w", err)
	}
	return nil
}

// Sweep removes recordings that have expired or finished.
func (s *Service) Sweep(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		"DELETE FROM learning_sessions WHERE state <> 'recording' OR expires_at < ?",
		ts(s.clock.Now().UTC()))
	if err != nil {
		return 0, fmt.Errorf("learn: sweeping recordings: %w", err)
	}
	return res.RowsAffected()
}

// unambiguouslySecret names fields that could only ever hold something typed. A locator
// legitimately carries a `value` — the id, name or label it matches on — so that key
// alone cannot be the test; these cannot mean anything else.
var unambiguouslySecret = map[string]bool{
	"secret": true, "password": true, "typed": true,
	"enteredValue": true, "entered_value": true,
	"inputValue": true, "input_value": true,
	"fieldValue": true, "field_value": true,
}

// stepValueKeys are keys that must not appear on a step. A step says which field was
// filled and in what order, never with what.
var stepValueKeys = []string{"value", "text", "data", "content"}

// RejectCapturedValues reports whether a draft carries anything that was typed.
//
// The recorder is written not to capture values; this checks that it did not. Both are
// needed. The first is the intent, the second is what keeps it true after somebody edits
// the recorder without thinking about this — and an administrator learning a profile is
// signing in with a real credential, so capturing it would create a second copy of the
// vault.
func RejectCapturedValues(draft json.RawMessage) error {
	var decoded any
	if err := json.Unmarshal(draft, &decoded); err != nil {
		return fmt.Errorf("learn: the recording could not be read: %w", err)
	}
	if found := findCapturedValue(decoded, 0); found != "" {
		return fmt.Errorf("%w: found %q", ErrValuesPresent, found)
	}
	return nil
}

func findCapturedValue(node any, depth int) string {
	if depth > 12 {
		return ""
	}

	switch typed := node.(type) {
	case map[string]any:
		for key, child := range typed {
			if unambiguouslySecret[key] {
				if text, ok := child.(string); ok && text != "" {
					return key
				}
			}
		}

		// A step is recognised by carrying a role. Anything value-shaped alongside a
		// role is what somebody typed into that field.
		if _, isStep := typed["role"]; isStep {
			for _, key := range stepValueKeys {
				if text, ok := typed[key].(string); ok && text != "" {
					return key
				}
			}
		}

		for _, child := range typed {
			if found := findCapturedValue(child, depth+1); found != "" {
				return found
			}
		}

	case []any:
		for _, child := range typed {
			if found := findCapturedValue(child, depth+1); found != "" {
				return found
			}
		}
	}
	return ""
}

func (s *Service) newID() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(s.rand, buf); err != nil {
		return "", fmt.Errorf("learn: generating an identifier: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
