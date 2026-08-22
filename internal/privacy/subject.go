package privacy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
)

// Export is everything FALH holds about one person.
//
// Cheap to produce and worth having ready: the alternative, assembled under time pressure
// from a live database, is where mistakes happen.
type Export struct {
	GeneratedAt time.Time        `json:"generated_at"`
	Principal   map[string]any   `json:"principal"`
	Bindings    []map[string]any `json:"authentication_bindings"`
	Preferences []map[string]any `json:"preferences"`
	Sessions    []map[string]any `json:"sessions"`
	Attempts    []map[string]any `json:"credential_usage"`
	AuditEvents []map[string]any `json:"audit_events"`
}

// Subject handles requests about one person.
type Subject struct {
	db *sql.DB
}

// NewSubject builds one.
func NewSubject(db *sql.DB) *Subject { return &Subject{db: db} }

// Export gathers everything held about a principal.
func (s *Subject) Export(ctx context.Context, principalID string) (*Export, error) {
	out := &Export{GeneratedAt: time.Now().UTC()}

	row, err := s.rowsFrom(ctx, `
		SELECT id, display_name, email, roles_source, cached_roles_json, last_groups_json,
		       roles_verified_at, last_seen_at, last_acr, last_amr, surrogate_id, created_at
		FROM principals WHERE id = ?`, principalID)
	if err != nil {
		return nil, err
	}
	if len(row) == 0 {
		return nil, principal.ErrNotFound
	}
	out.Principal = row[0]

	// The public key of a passkey is included; nothing here is private key material.
	if out.Bindings, err = s.rowsFrom(ctx, `
		SELECT kind, issuer, subject, aaguid, created_at, last_used_at, disabled_at, disabled_reason
		FROM principal_bindings WHERE principal_id = ?`, principalID); err != nil {
		return nil, err
	}
	if out.Preferences, err = s.rowsFrom(ctx,
		"SELECT scope, host, mode, updated_at FROM user_preferences WHERE principal_id = ?", principalID); err != nil {
		return nil, err
	}
	if out.Sessions, err = s.rowsFrom(ctx, `
		SELECT ext_id, ext_version, client_ip, created_at, last_used_at, revoked_at, revoked_reason
		FROM ext_sessions WHERE principal_id = ?`, principalID); err != nil {
		return nil, err
	}
	if out.Attempts, err = s.rowsFrom(ctx, `
		SELECT credential_id, host, ts_requested, ts_released, stage, outcome, failure_reason, client_ip
		FROM login_attempts WHERE principal_id = ? ORDER BY ts_requested DESC`, principalID); err != nil {
		return nil, err
	}
	if out.AuditEvents, err = s.rowsFrom(ctx, `
		SELECT ts, action, event_class, credential_id, host, client_ip, result, detail
		FROM audit_log WHERE actor_principal_id = ? ORDER BY ts DESC`, principalID); err != nil {
		return nil, err
	}

	return out, nil
}

// Erase removes the personal record and replaces the person's identity in the audit trail
// with a stable surrogate.
//
// This is the ordinary path. The security record — who reached which secret, when —
// remains countable and internally consistent, while nothing in it names anybody. An
// access log for a credential vault has a keeping interest of its own, and gaps in it are
// hard to defend to an auditor.
func (s *Subject) Erase(ctx context.Context, principalID, by string) (*EraseResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("privacy: erasing: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var surrogate string
	if err := tx.QueryRowContext(ctx,
		"SELECT surrogate_id FROM principals WHERE id = ?", principalID).Scan(&surrogate); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, principal.ErrNotFound
		}
		return nil, fmt.Errorf("privacy: erasing: %w", err)
	}

	result := &EraseResult{PrincipalID: principalID, Surrogate: surrogate}

	// Audit rows keep pointing at the surrogate, which is what makes them still
	// auditable without naming anyone.
	if res, err := tx.ExecContext(ctx,
		"UPDATE audit_log SET actor_principal_id = NULL, actor_label = ? WHERE actor_principal_id = ?",
		surrogate, principalID); err == nil {
		result.AuditEventsPseudonymised, _ = res.RowsAffected()
	} else {
		return nil, fmt.Errorf("privacy: pseudonymising the audit trail: %w", err)
	}

	if res, err := tx.ExecContext(ctx,
		"UPDATE login_attempts SET principal_id = NULL WHERE principal_id = ?", principalID); err == nil {
		result.AttemptsPseudonymised, _ = res.RowsAffected()
	} else {
		return nil, fmt.Errorf("privacy: pseudonymising usage: %w", err)
	}

	// The principal row and everything hanging off it goes.
	if _, err := tx.ExecContext(ctx, "DELETE FROM principals WHERE id = ?", principalID); err != nil {
		return nil, fmt.Errorf("privacy: removing the principal: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("privacy: erasing: %w", err)
	}
	return result, nil
}

// EraseResult reports what was done.
type EraseResult struct {
	PrincipalID              string
	Surrogate                string
	AuditEventsPseudonymised int64
	AttemptsPseudonymised    int64
}

// Purge removes the audit rows as well.
//
// Owner-only, and a reason is required. A record of the purge itself remains, carrying the
// surrogate, the time, who did it and why — otherwise the gap in the access log is
// invisible, which is worse than the gap.
func (s *Subject) Purge(ctx context.Context, principalID, by, reason string) (*PurgeResult, error) {
	if reason == "" {
		return nil, errors.New("privacy: a purge requires a reason; it is recorded and it is what makes the gap explicable")
	}

	erased, err := s.Erase(ctx, principalID, by)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("privacy: purging: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result := &PurgeResult{Surrogate: erased.Surrogate, Reason: reason}

	if res, err := tx.ExecContext(ctx, "DELETE FROM audit_log WHERE actor_label = ?", erased.Surrogate); err == nil {
		result.AuditEventsRemoved, _ = res.RowsAffected()
	} else {
		return nil, fmt.Errorf("privacy: purging the audit trail: %w", err)
	}

	// The purge itself is recorded, and the record names nobody.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log (ts, actor_label, action, event_class, result, detail)
		VALUES (?, ?, 'principal_purged', 'security', 'ok', ?)`,
		time.Now().UTC().Format(time.RFC3339Nano), by,
		fmt.Sprintf("records for %s were permanently removed on request; reason: %s", erased.Surrogate, reason),
	); err != nil {
		return nil, fmt.Errorf("privacy: recording the purge: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("privacy: purging: %w", err)
	}
	return result, nil
}

// PurgeResult reports what was done.
type PurgeResult struct {
	Surrogate          string
	Reason             string
	AuditEventsRemoved int64
}

func (s *Subject) rowsFrom(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("privacy: reading records: %w", err)
	}
	defer func() { _ = rows.Close() }()

	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	var out []map[string]any
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, err
		}

		record := make(map[string]any, len(columns))
		for i, column := range columns {
			if raw, ok := values[i].([]byte); ok {
				record[column] = string(raw)
			} else {
				record[column] = values[i]
			}
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

// MarshalExport renders an export as indented JSON.
func MarshalExport(e *Export) ([]byte, error) {
	return json.MarshalIndent(e, "", "  ")
}
