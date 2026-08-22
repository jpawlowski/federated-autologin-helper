package privacy_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/privacy"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

func TestRun_RemovesEachClassOnItsOwnSchedule(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)
	m := privacy.NewMaintainer(db.DB, fixed, privacy.Policy{
		SecurityDays: 730, AccessDays: 90, OperationalDays: 14, RollupDays: 760,
	})

	// One of each class, all a month old.
	addEvent(t, db, "security", fixed.Now().AddDate(0, 0, -30))
	addEvent(t, db, "access", fixed.Now().AddDate(0, 0, -30))
	addEvent(t, db, "operational", fixed.Now().AddDate(0, 0, -30))

	result, err := m.Run(t.Context(), false)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Only the operational class is past its fourteen days.
	if result.OperationalEventsRemoved != 1 {
		t.Errorf("removed %d operational events, want 1", result.OperationalEventsRemoved)
	}
	if result.AccessEventsRemoved != 0 || result.SecurityEventsRemoved != 0 {
		t.Errorf("removed access=%d security=%d, want 0 and 0",
			result.AccessEventsRemoved, result.SecurityEventsRemoved)
	}
}

// Age alone fails when usage spikes, but letting a burst of routine traffic push out a
// break-glass sign-in would defeat the point of keeping a record at all.
func TestTrimToSize_MustNot_RemoveSecurityEvents(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)

	addEvent(t, db, "security", fixed.Now())
	for range 400 {
		addEvent(t, db, "access", fixed.Now())
	}

	// A ceiling below the current size, so trimming certainly runs.
	m := privacy.NewMaintainer(db.DB, fixed, privacy.Policy{
		SecurityDays: 730, AccessDays: 90, OperationalDays: 14, RollupDays: 760,
		MaxSizeBytes: 1024,
	})
	if _, err := m.Run(t.Context(), false); err != nil {
		t.Fatalf("Run: %v", err)
	}

	var security int
	if err := db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM audit_log WHERE event_class = 'security'").Scan(&security); err != nil {
		t.Fatalf("counting: %v", err)
	}
	if security != 1 {
		t.Errorf("%d security events remain, want 1 — size trimming must never touch them", security)
	}
}

// "Let me see first" has to be true, or it is worse than not offering it.
func TestRun_DryRunChangesNothing(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)
	m := privacy.NewMaintainer(db.DB, fixed, privacy.Policy{
		SecurityDays: 730, AccessDays: 90, OperationalDays: 14, RollupDays: 760,
	})

	for range 5 {
		addEvent(t, db, "operational", fixed.Now().AddDate(0, 0, -30))
	}

	result, err := m.Run(t.Context(), true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.OperationalEventsRemoved != 5 {
		t.Errorf("the dry run reported %d, want 5", result.OperationalEventsRemoved)
	}

	var remaining int
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM audit_log").Scan(&remaining); err != nil {
		t.Fatalf("counting: %v", err)
	}
	if remaining != 5 {
		t.Errorf("%d rows remain after a dry run, want 5", remaining)
	}
}

// Absence of a sign-in is the whole deprovisioning signal; no directory synchronisation
// is involved, and the record is recreated on the next sign-in.
func TestRun_RemovesInactivePrincipals(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)
	m := privacy.NewMaintainer(db.DB, fixed, privacy.Policy{
		SecurityDays: 730, AccessDays: 90, OperationalDays: 14, RollupDays: 760, InactivityDays: 180,
	})

	addPrincipal(t, db, "recent", fixed.Now().AddDate(0, 0, -10))
	addPrincipal(t, db, "gone", fixed.Now().AddDate(0, 0, -200))

	result, err := m.Run(t.Context(), false)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.PrincipalsRemoved != 1 {
		t.Errorf("removed %d principals, want 1", result.PrincipalsRemoved)
	}

	var remaining string
	if err := db.QueryRowContext(t.Context(), "SELECT id FROM principals").Scan(&remaining); err != nil {
		t.Fatalf("reading: %v", err)
	}
	if remaining != "recent" {
		t.Errorf("the wrong principal survived: %q", remaining)
	}
}

// Removing an owner who can still sign in locally could take the deployment below the
// floor that prevents permanent lockout.
func TestRun_MustNot_RemoveAnInactiveOwnerWithAPasskey(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)
	m := privacy.NewMaintainer(db.DB, fixed, privacy.Policy{
		SecurityDays: 730, AccessDays: 90, OperationalDays: 14, RollupDays: 760, InactivityDays: 180,
	})

	addPrincipal(t, db, "owner", fixed.Now().AddDate(0, 0, -400))
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO principal_bindings (id, principal_id, kind, webauthn_credential_id, public_key, created_at)
		VALUES ('b1', 'owner', 'passkey', x'6b31', x'706b', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("adding a passkey: %v", err)
	}

	if _, err := m.Run(t.Context(), false); err != nil {
		t.Fatalf("Run: %v", err)
	}

	var remaining int
	if err := db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM principals WHERE id = 'owner'").Scan(&remaining); err != nil {
		t.Fatalf("counting: %v", err)
	}
	if remaining != 1 {
		t.Error("an owner who can still sign in locally was removed by inactivity cleanup")
	}
}

// The security record must stay countable and internally consistent while naming nobody.
func TestErase_PseudonymisesRatherThanDeletesTheTrail(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)
	addPrincipal(t, db, "p1", fixed.Now())
	addEventFor(t, db, "p1", "access", fixed.Now())
	addAttempt(t, db, "p1", fixed.Now())

	subject := privacy.NewSubject(db.DB)
	result, err := subject.Erase(t.Context(), "p1", "owner@example.com")
	if err != nil {
		t.Fatalf("Erase: %v", err)
	}
	if result.AuditEventsPseudonymised != 1 {
		t.Errorf("pseudonymised %d events, want 1", result.AuditEventsPseudonymised)
	}

	var principals int
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM principals").Scan(&principals); err != nil {
		t.Fatalf("counting: %v", err)
	}
	if principals != 0 {
		t.Error("the principal record survived erasure")
	}

	// The row is still there, still countable, and names nobody.
	var label, actor *string
	if err := db.QueryRowContext(t.Context(),
		"SELECT actor_label, actor_principal_id FROM audit_log LIMIT 1").Scan(&label, &actor); err != nil {
		t.Fatalf("reading the audit row: %v", err)
	}
	if actor != nil {
		t.Error("the audit row still points at the principal")
	}
	if label == nil || *label != result.Surrogate {
		t.Errorf("actor_label = %v, want the surrogate %q", label, result.Surrogate)
	}
}

// A gap in an access log that nothing explains is worse than the gap.
func TestPurge_LeavesAnExplicableRecordBehind(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)
	addPrincipal(t, db, "p1", fixed.Now())
	addEventFor(t, db, "p1", "access", fixed.Now())

	subject := privacy.NewSubject(db.DB)

	if _, err := subject.Purge(t.Context(), "p1", "owner@example.com", ""); err == nil {
		t.Error("Purge accepted an empty reason")
	}

	result, err := subject.Purge(t.Context(), "p1", "owner@example.com", "court order 2026/117")
	if err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if result.AuditEventsRemoved != 1 {
		t.Errorf("removed %d events, want 1", result.AuditEventsRemoved)
	}

	var action, detail string
	if err := db.QueryRowContext(t.Context(),
		"SELECT action, detail FROM audit_log ORDER BY id DESC LIMIT 1").Scan(&action, &detail); err != nil {
		t.Fatalf("reading the record: %v", err)
	}
	if action != "principal_purged" {
		t.Errorf("action = %q, want principal_purged", action)
	}
	if !containsAll(detail, result.Surrogate, "court order 2026/117") {
		t.Errorf("the record does not explain the gap: %q", detail)
	}
}

func TestExport_GathersEverythingHeld(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)
	addPrincipal(t, db, "p1", fixed.Now())
	addEventFor(t, db, "p1", "access", fixed.Now())
	addAttempt(t, db, "p1", fixed.Now())

	export, err := privacy.NewSubject(db.DB).Export(t.Context(), "p1")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if export.Principal == nil {
		t.Error("no principal record in the export")
	}
	if len(export.AuditEvents) != 1 || len(export.Attempts) != 1 {
		t.Errorf("export holds %d events and %d attempts, want 1 and 1",
			len(export.AuditEvents), len(export.Attempts))
	}

	raw, err := privacy.MarshalExport(export)
	if err != nil || len(raw) == 0 {
		t.Fatalf("MarshalExport: %v", err)
	}
}

func newDB(t *testing.T) (*store.DB, *clock.Fixed) {
	t.Helper()

	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}
	return db, clock.NewFixed(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
}

func addEvent(t *testing.T, db *store.DB, class string, at time.Time) {
	t.Helper()
	addEventFor(t, db, "", class, at)
}

func addEventFor(t *testing.T, db *store.DB, principalID, class string, at time.Time) {
	t.Helper()
	var actor any
	if principalID != "" {
		actor = principalID
	}
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO audit_log (ts, actor_principal_id, action, event_class, result)
		VALUES (?, ?, 'credential_released', ?, 'ok')`,
		at.UTC().Format(time.RFC3339Nano), actor, class); err != nil {
		t.Fatalf("adding an event: %v", err)
	}
}

func addPrincipal(t *testing.T, db *store.DB, id string, lastSeen time.Time) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO principals (id, roles_source, surrogate_id, last_seen_at, created_at)
		VALUES (?, 'token', ?, ?, ?)`,
		id, "anon-"+id, lastSeen.UTC().Format(time.RFC3339Nano), lastSeen.UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("adding a principal: %v", err)
	}
}

func addAttempt(t *testing.T, db *store.DB, principalID string, at time.Time) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO login_attempts (id, principal_id, host, ts_requested, stage, reported_by)
		VALUES (?, ?, 'app.intern', ?, 'credential_released', 'server')`,
		"a-"+principalID, principalID, at.UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("adding an attempt: %v", err)
	}
}

func containsAll(haystack string, needles ...string) bool {
	for _, needle := range needles {
		found := false
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Documentation that drifts from the code is worse than none: a data protection officer
// reads the register, an operator reads the export, and the two disagreeing is discovered
// at the worst possible moment.
//
// This walks the export and checks that every field it can produce is named in the
// register, so adding a column without documenting it fails the build.
func TestExportedFieldsAreAllDocumented(t *testing.T) {
	t.Parallel()

	db, fixed := newDB(t)
	addPrincipal(t, db, "p1", fixed.Now())
	addEventFor(t, db, "p1", "access", fixed.Now())
	addAttempt(t, db, "p1", fixed.Now())
	addBinding(t, db, "p1")
	addPreference(t, db, "p1")
	addExtSession(t, db, "p1", fixed.Now())

	export, err := privacy.NewSubject(db.DB).Export(t.Context(), "p1")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}

	register, err := os.ReadFile(filepath.Join("..", "..", "docs", "en", "reference", "data-protection.md"))
	if err != nil {
		t.Fatalf("reading the data protection register: %v", err)
	}
	text := string(register)

	// Fields whose names are self-evidently not personal data and would only clutter the
	// register. Anything else must be named.
	exempt := map[string]bool{
		"generated_at":      true,
		"roles_source":      true,
		"created_at":        true,
		"revoked_at":        true,
		"revoked_reason":    true,
		"roles_verified_at": true,
	}

	var missing []string
	seen := map[string]bool{}

	check := func(records []map[string]any) {
		for _, record := range records {
			for field := range record {
				if exempt[field] || seen[field] {
					continue
				}
				seen[field] = true
				if !strings.Contains(text, "`"+field+"`") {
					missing = append(missing, field)
				}
			}
		}
	}

	check([]map[string]any{export.Principal})
	check(export.Bindings)
	check(export.Preferences)
	check(export.Sessions)
	check(export.Attempts)
	check(export.AuditEvents)

	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("these fields are exported but not named in docs/en/reference/data-protection.md:\n  %s",
			strings.Join(missing, "\n  "))
	}
}

func addBinding(t *testing.T, db *store.DB, principalID string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO principal_bindings (id, principal_id, kind, issuer, subject, created_at)
		VALUES (?, ?, 'oidc', 'https://idp', ?, '2026-01-01T00:00:00Z')`,
		"b-"+principalID, principalID, "sub-"+principalID); err != nil {
		t.Fatalf("adding a binding: %v", err)
	}
}

func addPreference(t *testing.T, db *store.DB, principalID string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO user_preferences (principal_id, scope, host, mode, updated_at)
		VALUES (?, 'host', 'app.intern', 'confirm', '2026-01-01T00:00:00Z')`, principalID); err != nil {
		t.Fatalf("adding a preference: %v", err)
	}
}

func addExtSession(t *testing.T, db *store.DB, principalID string, at time.Time) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO ext_sessions (id, principal_id, dpop_jkt, refresh_handle_hash,
		                          ext_id, ext_version, client_ip, created_at, last_used_at)
		VALUES (?, ?, 'jkt', 'hash', 'ext', '1.0', '203.0.113.0/24', ?, ?)`,
		"s-"+principalID, principalID,
		at.UTC().Format(time.RFC3339Nano), at.UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("adding an extension session: %v", err)
	}
}
