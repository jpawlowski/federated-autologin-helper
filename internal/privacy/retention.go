// Package privacy runs retention, the personless rollups, inactivity cleanup, and the
// export, erase and purge paths.
//
// Two concerns run through it that must not be conflated. Retention limits the personal
// reference and is a legal matter; size trimming limits bytes and is an operational one.
// They share a nightly job and follow different rules.
package privacy

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
)

// Policy is how long each class of thing is kept.
type Policy struct {
	// SecurityDays applies to break-glass sign-ins, reveals, role changes and refusals.
	// Longest, and never trimmed to save space: a busy period must not be able to push
	// out the entry an investigation would start from.
	SecurityDays int

	// AccessDays applies to credential releases and denials. This is the figure with a
	// data-protection dimension.
	AccessDays int

	// OperationalDays applies to drift and similar. Short, then aggregated.
	OperationalDays int

	// RollupDays applies to the personless counters, kept long enough for a year-on-year
	// comparison.
	RollupDays int

	// InactivityDays is how long a principal record survives without a sign-in. It is
	// recreated on the next one, so deleting it costs nothing.
	InactivityDays int

	// MaxSizeBytes is a soft ceiling. Zero disables size-based trimming.
	MaxSizeBytes int64
}

// Result reports what a maintenance run did.
type Result struct {
	SecurityEventsRemoved    int64
	AccessEventsRemoved      int64
	OperationalEventsRemoved int64
	AttemptsRemoved          int64
	RollupsRemoved           int64
	PrincipalsRemoved        int64
	SessionsSwept            int64
	LocatorStatsRemoved      int64
	SizeTrimmed              int64
	OrphanBlobsRemoved       int64
	StaleAttemptsClosed      int64
	PagesReclaimed           bool
}

// Maintainer runs the nightly job.
type Maintainer struct {
	db     *sql.DB
	clock  clock.Clock
	policy Policy
}

// NewMaintainer builds one.
func NewMaintainer(db *sql.DB, c clock.Clock, p Policy) *Maintainer {
	return &Maintainer{db: db, clock: c, policy: p}
}

// batchSize bounds each delete so the job never holds a long write lock and never bloats
// the write-ahead log.
const batchSize = 500

// Run performs retention, rollups and size trimming.
func (m *Maintainer) Run(ctx context.Context, dryRun bool) (*Result, error) {
	result := &Result{}

	// Rollups first: aggregating before deleting is what preserves operational insight
	// after the personal reference is gone.
	if !dryRun {
		if err := m.updateRollups(ctx); err != nil {
			return result, err
		}
	}

	for _, task := range []struct {
		name  string
		days  int
		query string
		count *int64
	}{
		{"security events", m.policy.SecurityDays,
			"DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE event_class = 'security' AND ts < ? LIMIT ?)",
			&result.SecurityEventsRemoved},
		{"access events", m.policy.AccessDays,
			"DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE event_class = 'access' AND ts < ? LIMIT ?)",
			&result.AccessEventsRemoved},
		{"operational events", m.policy.OperationalDays,
			"DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE event_class = 'operational' AND ts < ? LIMIT ?)",
			&result.OperationalEventsRemoved},
		{"attempts", m.policy.AccessDays,
			"DELETE FROM login_attempts WHERE id IN (SELECT id FROM login_attempts WHERE ts_requested < ? LIMIT ?)",
			&result.AttemptsRemoved},
		// These two have composite primary keys, so the batch is bounded by rowid.
		// SQLite only supports DELETE ... LIMIT when compiled with an optional flag,
		// which is not something to depend on.
		{"rollups", m.policy.RollupDays,
			"DELETE FROM usage_rollups WHERE rowid IN (SELECT rowid FROM usage_rollups WHERE period < ? LIMIT ?)",
			&result.RollupsRemoved},
		{"locator statistics", m.policy.OperationalDays,
			"DELETE FROM locator_stats WHERE rowid IN (SELECT rowid FROM locator_stats WHERE day < ? LIMIT ?)",
			&result.LocatorStatsRemoved},
	} {
		if task.days <= 0 {
			continue
		}
		cutoff := m.cutoff(task.days)
		if task.name == "rollups" || task.name == "locator statistics" {
			cutoff = m.clock.Now().UTC().AddDate(0, 0, -task.days).Format("2006-01-02")
		}

		n, err := m.deleteInBatches(ctx, task.query, cutoff, dryRun)
		if err != nil {
			return result, fmt.Errorf("privacy: removing expired %s: %w", task.name, err)
		}
		*task.count = n
	}

	inactive, err := m.removeInactivePrincipals(ctx, dryRun)
	if err != nil {
		return result, err
	}
	result.PrincipalsRemoved = inactive

	if m.policy.MaxSizeBytes > 0 {
		trimmed, err := m.trimToSize(ctx, dryRun)
		if err != nil {
			return result, err
		}
		result.SizeTrimmed = trimmed
	}

	return result, nil
}

func (m *Maintainer) cutoff(days int) string {
	return m.clock.Now().UTC().AddDate(0, 0, -days).Format(time.RFC3339Nano)
}

func (m *Maintainer) deleteInBatches(ctx context.Context, query, cutoff string, dryRun bool) (int64, error) {
	if dryRun {
		return m.countMatching(ctx, query, cutoff)
	}

	var total int64
	for {
		res, err := m.db.ExecContext(ctx, query, cutoff, batchSize)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < batchSize {
			return total, nil
		}
		// Yield between batches so a long run cannot starve request handling.
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		default:
		}
	}
}

// countMatching turns a delete into a count, so a dry run reports without changing
// anything. "Let me see first" has to be true or it is worse than not offering it.
func (m *Maintainer) countMatching(ctx context.Context, deleteQuery, cutoff string) (int64, error) {
	var table, where string
	switch {
	case contains(deleteQuery, "audit_log") && contains(deleteQuery, "security"):
		table, where = "audit_log", "event_class = 'security' AND ts < ?"
	case contains(deleteQuery, "audit_log") && contains(deleteQuery, "'access'"):
		table, where = "audit_log", "event_class = 'access' AND ts < ?"
	case contains(deleteQuery, "audit_log"):
		table, where = "audit_log", "event_class = 'operational' AND ts < ?"
	case contains(deleteQuery, "login_attempts"):
		table, where = "login_attempts", "ts_requested < ?"
	case contains(deleteQuery, "usage_rollups"):
		table, where = "usage_rollups", "period < ?"
	default:
		table, where = "locator_stats", "day < ?"
	}

	var n int64
	err := m.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE "+where, cutoff).Scan(&n)
	return n, err
}

// updateRollups aggregates usage into counters with no personal reference, so the
// operational picture survives the retention cut-off.
func (m *Maintainer) updateRollups(ctx context.Context) error {
	period := m.clock.Now().UTC().Format("2006-01")

	_, err := m.db.ExecContext(ctx, `
		INSERT INTO usage_rollups (period, credential_id, host, uses, failures)
		SELECT ?, COALESCE(credential_id, ''), host,
		       SUM(CASE WHEN stage = 'credential_released' THEN 1 ELSE 0 END),
		       SUM(CASE WHEN outcome = 'failed' THEN 1 ELSE 0 END)
		FROM login_attempts
		WHERE substr(ts_requested, 1, 7) = ?
		GROUP BY COALESCE(credential_id, ''), host
		ON CONFLICT (period, credential_id, host) DO UPDATE SET
			uses     = excluded.uses,
			failures = excluded.failures`,
		period, period)
	if err != nil {
		return fmt.Errorf("privacy: updating rollups: %w", err)
	}
	return nil
}

// removeInactivePrincipals deletes people who have not signed in for long enough.
//
// This is the whole of deprovisioning cleanup, and it needs no directory synchronisation:
// absence of a sign-in is the signal. The record is recreated on a next sign-in, so
// nothing is lost by deleting it.
func (m *Maintainer) removeInactivePrincipals(ctx context.Context, dryRun bool) (int64, error) {
	if m.policy.InactivityDays <= 0 {
		return 0, nil
	}
	cutoff := m.cutoff(m.policy.InactivityDays)

	// Never an owner who can still sign in locally: removing them could take the
	// deployment below the floor that prevents permanent lockout.
	const where = `
		last_seen_at IS NOT NULL AND last_seen_at < ?
		AND id NOT IN (
			SELECT principal_id FROM principal_bindings
			WHERE kind = 'passkey' AND disabled_at IS NULL
		)`

	if dryRun {
		var n int64
		err := m.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM principals WHERE"+where, cutoff).Scan(&n)
		return n, err
	}

	res, err := m.db.ExecContext(ctx, "DELETE FROM principals WHERE"+where, cutoff)
	if err != nil {
		return 0, fmt.Errorf("privacy: removing inactive principals: %w", err)
	}
	return res.RowsAffected()
}

// trimToSize removes the oldest lower-class entries when the file exceeds its ceiling.
//
// Security events are never touched. Age alone fails when usage spikes, but letting a
// burst of routine traffic push out a break-glass sign-in would defeat the point of
// keeping a record at all.
func (m *Maintainer) trimToSize(ctx context.Context, dryRun bool) (int64, error) {
	size, err := m.databaseSize(ctx)
	if err != nil {
		return 0, err
	}
	if size <= m.policy.MaxSizeBytes {
		return 0, nil
	}
	if dryRun {
		return 0, nil
	}

	var trimmed int64
	for _, class := range []string{"operational", "access"} {
		for size > m.policy.MaxSizeBytes {
			res, err := m.db.ExecContext(ctx, `
				DELETE FROM audit_log WHERE id IN (
					SELECT id FROM audit_log WHERE event_class = ? ORDER BY ts LIMIT ?)`,
				class, batchSize)
			if err != nil {
				return trimmed, fmt.Errorf("privacy: trimming to size: %w", err)
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				break
			}
			trimmed += n

			size, err = m.databaseSize(ctx)
			if err != nil {
				return trimmed, err
			}
		}
	}
	return trimmed, nil
}

func (m *Maintainer) databaseSize(ctx context.Context) (int64, error) {
	var pageCount, pageSize int64
	if err := m.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil {
		return 0, fmt.Errorf("privacy: reading the page count: %w", err)
	}
	if err := m.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("privacy: reading the page size: %w", err)
	}
	return pageCount * pageSize, nil
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
