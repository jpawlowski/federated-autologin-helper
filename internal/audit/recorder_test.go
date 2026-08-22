package audit_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

func TestTruncateIP(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		mode audit.IPMode
		in   string
		want string
	}{
		{audit.IPFull, "203.0.113.42", "203.0.113.42"},
		{audit.IPTruncated, "203.0.113.42", "203.0.113.0/24"},
		{audit.IPTruncated, "203.0.113.42:51234", "203.0.113.0/24"},
		{audit.IPTruncated, "2001:db8:1234:5678::1", "2001:db8:1234::/48"},
		{audit.IPNone, "203.0.113.42", ""},
		{audit.IPTruncated, "", ""},
		// Keeping an unparsable value would quietly defeat the setting.
		{audit.IPTruncated, "not-an-address", ""},
	} {
		if got := audit.TruncateIP(tc.in, tc.mode); got != tc.want {
			t.Errorf("TruncateIP(%q, %s) = %q, want %q", tc.in, tc.mode, got, tc.want)
		}
	}
}

func TestRecord_DerivesTheClassFromTheAction(t *testing.T) {
	t.Parallel()

	db := newDB(t)
	rec := audit.NewRecorder(db.DB, clock.System().Clock, audit.IPTruncated)

	if err := rec.Record(t.Context(), audit.Event{
		Action:     audit.ActionBreakGlassSignIn,
		ActorLabel: "owner@example.com",
		ClientIP:   "203.0.113.42",
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}

	var class, ip string
	if err := db.QueryRowContext(t.Context(),
		"SELECT event_class, client_ip FROM audit_log WHERE action = ?",
		string(audit.ActionBreakGlassSignIn)).Scan(&class, &ip); err != nil {
		t.Fatalf("reading back: %v", err)
	}
	if class != string(audit.ClassSecurity) {
		t.Errorf("event_class = %q, want security", class)
	}
	if ip != "203.0.113.0/24" {
		t.Errorf("client_ip = %q; the configured truncation was not applied", ip)
	}
}

func TestRecord_RejectsAnUnclassifiedAction(t *testing.T) {
	t.Parallel()

	db := newDB(t)
	rec := audit.NewRecorder(db.DB, clock.System().Clock, audit.IPNone)

	if err := rec.Record(t.Context(), audit.Event{Action: audit.Action("invented")}); err == nil {
		t.Error("Record accepted an action with no retention class")
	}
}

func TestAttempt_ProgressesThroughItsStages(t *testing.T) {
	t.Parallel()

	db := newDB(t)
	rec := audit.NewRecorder(db.DB, clock.System().Clock, audit.IPTruncated)

	const id = "attempt-1"
	if err := rec.BeginAttempt(t.Context(), audit.Attempt{
		ID: id, CredentialID: "cred-1", Host: "app.intern", ClientIP: "203.0.113.9",
	}); err != nil {
		t.Fatalf("BeginAttempt: %v", err)
	}
	if got := stageOf(t, db, id); got != "credential_requested" {
		t.Fatalf("stage after BeginAttempt = %q", got)
	}

	if err := rec.MarkReleased(t.Context(), id); err != nil {
		t.Fatalf("MarkReleased: %v", err)
	}
	if got := stageOf(t, db, id); got != "credential_released" {
		t.Fatalf("stage after MarkReleased = %q", got)
	}

	if err := rec.RecordOutcome(t.Context(), id, audit.OutcomeSuccess, ""); err != nil {
		t.Fatalf("RecordOutcome: %v", err)
	}

	var outcome, reportedBy string
	if err := db.QueryRowContext(t.Context(),
		"SELECT outcome, reported_by FROM login_attempts WHERE id = ?", id).Scan(&outcome, &reportedBy); err != nil {
		t.Fatalf("reading back: %v", err)
	}
	if outcome != "success" {
		t.Errorf("outcome = %q", outcome)
	}
	// A reader has to be able to tell what the server saw from what it was told.
	if reportedBy != "client" {
		t.Errorf("reported_by = %q; a client-reported outcome must be labelled as such", reportedBy)
	}
}

// An extension can crash, be closed, or simply not answer. The server released a secret
// and does not know what happened next; leaving the row open would understate what was
// handed out.
func TestCloseStaleAttempts_RecordsSilenceAsUndetermined(t *testing.T) {
	t.Parallel()

	db := newDB(t)
	fixed := clock.NewFixed(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	rec := audit.NewRecorder(db.DB, fixed, audit.IPNone)

	if err := rec.BeginAttempt(t.Context(), audit.Attempt{ID: "quiet", Host: "app.intern"}); err != nil {
		t.Fatalf("BeginAttempt: %v", err)
	}
	if err := rec.MarkReleased(t.Context(), "quiet"); err != nil {
		t.Fatalf("MarkReleased: %v", err)
	}

	// Not yet stale.
	if n, err := rec.CloseStaleAttempts(t.Context(), 5*time.Minute); err != nil || n != 0 {
		t.Fatalf("CloseStaleAttempts too early: n=%d err=%v", n, err)
	}

	fixed.Advance(10 * time.Minute)
	n, err := rec.CloseStaleAttempts(t.Context(), 5*time.Minute)
	if err != nil {
		t.Fatalf("CloseStaleAttempts: %v", err)
	}
	if n != 1 {
		t.Fatalf("closed %d attempts, want 1", n)
	}

	var outcome, reportedBy string
	if err := db.QueryRowContext(t.Context(),
		"SELECT outcome, reported_by FROM login_attempts WHERE id = 'quiet'").Scan(&outcome, &reportedBy); err != nil {
		t.Fatalf("reading back: %v", err)
	}
	if outcome != "undetermined" || reportedBy != "server" {
		t.Errorf("got outcome=%q reported_by=%q, want undetermined/server", outcome, reportedBy)
	}
}

// A late report must not overwrite a decision already written down.
func TestRecordOutcome_MustNot_OverwriteASettledAttempt(t *testing.T) {
	t.Parallel()

	db := newDB(t)
	rec := audit.NewRecorder(db.DB, clock.System().Clock, audit.IPNone)

	if err := rec.BeginAttempt(t.Context(), audit.Attempt{ID: "a", Host: "app.intern"}); err != nil {
		t.Fatalf("BeginAttempt: %v", err)
	}
	if err := rec.RecordOutcome(t.Context(), "a", audit.OutcomeFailed, audit.FailBadCredentials); err != nil {
		t.Fatalf("first RecordOutcome: %v", err)
	}
	if err := rec.RecordOutcome(t.Context(), "a", audit.OutcomeSuccess, ""); err != nil {
		t.Fatalf("second RecordOutcome: %v", err)
	}

	var outcome string
	if err := db.QueryRowContext(t.Context(),
		"SELECT outcome FROM login_attempts WHERE id = 'a'").Scan(&outcome); err != nil {
		t.Fatalf("reading back: %v", err)
	}
	if outcome != "failed" {
		t.Errorf("outcome = %q; a settled attempt was overwritten", outcome)
	}
}

func stageOf(t *testing.T, db *store.DB, id string) string {
	t.Helper()
	var stage string
	if err := db.QueryRowContext(t.Context(), "SELECT stage FROM login_attempts WHERE id = ?", id).Scan(&stage); err != nil {
		t.Fatalf("reading stage: %v", err)
	}
	return stage
}

func newDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}
	return db
}
