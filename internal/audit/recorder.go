package audit

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
)

// IPMode controls how much of a client address is kept. The address is the most
// sensitive field in the trail, and most investigations do not need the host part.
type IPMode string

const (
	IPFull      IPMode = "full"
	IPTruncated IPMode = "truncated"
	IPNone      IPMode = "none"
)

// Event is one entry in the append-only stream.
type Event struct {
	Action       Action
	PrincipalID  string
	ActorLabel   string
	AuthMethod   string
	CredentialID string
	Host         string
	ClientIP     string
	ClientKind   string
	Result       string
	Detail       string
}

// Recorder writes the audit trail. Nothing updates a row once written.
type Recorder struct {
	db     *sql.DB
	clock  clock.Clock
	ipMode IPMode
}

// NewRecorder builds a Recorder.
func NewRecorder(db *sql.DB, c clock.Clock, mode IPMode) *Recorder {
	return &Recorder{db: db, clock: c, ipMode: mode}
}

// Record appends an event. The retention class is derived from the action rather than
// supplied by the caller, so a new call site cannot accidentally give an event the wrong
// lifetime.
func (r *Recorder) Record(ctx context.Context, e Event) error {
	class, err := ClassOf(e.Action)
	if err != nil {
		return err
	}

	_, err = r.db.ExecContext(ctx, `
		INSERT INTO audit_log
			(ts, actor_principal_id, actor_label, auth_method, action, event_class,
			 credential_id, host, client_ip, client_kind, result, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.now(), nullable(e.PrincipalID), e.ActorLabel, nullable(e.AuthMethod),
		string(e.Action), string(class), nullable(e.CredentialID), e.Host,
		TruncateIP(e.ClientIP, r.ipMode), e.ClientKind, e.Result, e.Detail,
	)
	if err != nil {
		return fmt.Errorf("audit: recording %s: %w", e.Action, err)
	}
	return nil
}

// Attempt is the correlated view of one credential request, from the server's side.
type Attempt struct {
	ID           string
	PrincipalID  string
	CredentialID string
	Host         string
	ProfileID    string
	ClientIP     string
	ClientKind   string
}

// BeginAttempt records that a credential was requested.
func (r *Recorder) BeginAttempt(ctx context.Context, a Attempt) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO login_attempts
			(id, principal_id, credential_id, host, profile_id, ts_requested, stage,
			 reported_by, client_ip, client_kind)
		VALUES (?, ?, ?, ?, ?, ?, 'credential_requested', 'server', ?, ?)`,
		a.ID, nullable(a.PrincipalID), nullable(a.CredentialID), a.Host, nullable(a.ProfileID),
		r.now(), TruncateIP(a.ClientIP, r.ipMode), a.ClientKind,
	)
	if err != nil {
		return fmt.Errorf("audit: beginning attempt: %w", err)
	}
	return nil
}

// MarkDenied records a refusal and its reason.
func (r *Recorder) MarkDenied(ctx context.Context, attemptID string, reason DenialReason) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE login_attempts SET stage = 'credential_denied', failure_reason = ? WHERE id = ?`,
		string(reason), attemptID)
	if err != nil {
		return fmt.Errorf("audit: marking attempt denied: %w", err)
	}
	return nil
}

// MarkReleased records that the secret left the server. This is the authoritative record
// of usage; everything after it is reported by the client.
func (r *Recorder) MarkReleased(ctx context.Context, attemptID string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE login_attempts SET stage = 'credential_released', ts_released = ? WHERE id = ?`,
		r.now(), attemptID)
	if err != nil {
		return fmt.Errorf("audit: marking attempt released: %w", err)
	}
	return nil
}

// RecordOutcome stores the result the extension reported. It is marked as client
// reported, because the extension could stay silent or misreport, and a reader of the
// trail needs to know which parts the server observed itself.
func (r *Recorder) RecordOutcome(ctx context.Context, attemptID string, outcome Outcome, reason FailureReason) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE login_attempts
		 SET outcome = ?, failure_reason = ?, ts_outcome = ?, reported_by = 'client'
		 WHERE id = ? AND outcome IS NULL`,
		string(outcome), nullable(string(reason)), r.now(), attemptID)
	if err != nil {
		return fmt.Errorf("audit: recording outcome: %w", err)
	}
	return nil
}

// CloseStaleAttempts writes down attempts whose outcome never arrived.
//
// Recording them as undetermined rather than leaving them open is the honest option: the
// server released a secret and does not know what happened next, and a usage report that
// quietly omitted those would understate what was handed out.
func (r *Recorder) CloseStaleAttempts(ctx context.Context, after time.Duration) (int64, error) {
	cutoff := r.clock.Now().UTC().Add(-after).Format(time.RFC3339Nano)

	res, err := r.db.ExecContext(ctx, `
		UPDATE login_attempts
		SET outcome = 'undetermined', ts_outcome = ?, reported_by = 'server'
		WHERE outcome IS NULL AND stage = 'credential_released' AND ts_released < ?`,
		r.now(), cutoff)
	if err != nil {
		return 0, fmt.Errorf("audit: closing stale attempts: %w", err)
	}
	return res.RowsAffected()
}

func (r *Recorder) now() string { return r.clock.Now().UTC().Format(time.RFC3339Nano) }

// TruncateIP applies the configured level of detail. Truncation keeps the network part,
// which is what distinguishes "from the office" from "from somewhere else", and drops
// the host part, which identifies a machine.
func TruncateIP(raw string, mode IPMode) string {
	if raw == "" || mode == IPNone {
		return ""
	}
	if mode == IPFull {
		return raw
	}

	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// Not an address at all. Keeping an unparsed value would defeat the setting,
		// so it is dropped.
		return ""
	}

	if v4 := ip.To4(); v4 != nil {
		return ip.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

func nullable(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}
