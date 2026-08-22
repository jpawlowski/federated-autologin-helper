package learn_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/learn"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

func TestStartAndFindActive(t *testing.T) {
	t.Parallel()

	s, _, _ := newService(t)

	started, err := s.Start(t.Context(), "admin-1", "app.intern")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	found, err := s.Active(t.Context(), "admin-1")
	if err != nil {
		t.Fatalf("Active: %v", err)
	}
	if found.ID != started.ID || found.Host != "app.intern" {
		t.Errorf("found %+v, want the session just started", found)
	}

	// One administrator's recording is not another's.
	if _, err := s.Active(t.Context(), "admin-2"); !errors.Is(err, learn.ErrNotFound) {
		t.Errorf("Active for a different administrator returned %v", err)
	}
}

func TestActive_ExpiresAndTidiesUp(t *testing.T) {
	t.Parallel()

	s, _, fixed := newService(t)
	if _, err := s.Start(t.Context(), "admin-1", "app.intern"); err != nil {
		t.Fatalf("Start: %v", err)
	}

	fixed.Advance(learn.Lifetime + time.Minute)
	if _, err := s.Active(t.Context(), "admin-1"); !errors.Is(err, learn.ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
	// An expired recording is closed rather than left open to be found again.
	if _, err := s.Active(t.Context(), "admin-1"); !errors.Is(err, learn.ErrNotFound) {
		t.Errorf("the expired recording is still findable: %v", err)
	}
}

// The administrator learning a profile signs in with a real credential. Capturing what
// they typed would create a second copy of the vault, in a table nobody thinks of as one.
func TestSubmit_MustNot_AcceptARecordingCarryingEnteredValues(t *testing.T) {
	t.Parallel()

	s, _, _ := newService(t)
	started, _ := s.Start(t.Context(), "admin-1", "app.intern")

	for name, draft := range map[string]string{
		"a value on a fill step": `{"steps":[{"role":"password","value":"hunter2"}]}`,
		"a field called secret":  `{"steps":[{"role":"password","secret":"hunter2"}]}`,
		"nested deeper":          `{"steps":[{"detail":{"typed":"hunter2"}}]}`,
		"text alongside a role":  `{"steps":[{"role":"username","text":"alice"}]}`,
	} {
		err := s.Submit(t.Context(), started.ID, "admin-1", json.RawMessage(draft))
		if !errors.Is(err, learn.ErrValuesPresent) {
			t.Errorf("%s: want ErrValuesPresent, got %v", name, err)
		}
	}
}

// A locator legitimately carries the attribute value it matches on. Refusing those would
// reject every correct recording, which is a mistake this test exists to catch.
func TestSubmit_AcceptsARecordingWithLocatorValues(t *testing.T) {
	t.Parallel()

	s, _, _ := newService(t)
	started, _ := s.Start(t.Context(), "admin-1", "app.intern")

	draft := `{
		"steps": [
			{"role": "username", "locator": [
				{"rank": 1, "kind": "autocomplete", "value": "username"},
				{"rank": 2, "kind": "id", "value": "login-user"},
				{"rank": 5, "kind": "label", "value": "User name"}
			]},
			{"commit": {"locator": [{"rank": 2, "kind": "id", "value": "signin-button"}]}}
		]
	}`

	if err := s.Submit(t.Context(), started.ID, "admin-1", json.RawMessage(draft)); err != nil {
		t.Fatalf("a legitimate recording was refused: %v", err)
	}

	found, err := s.Active(t.Context(), "admin-1")
	if !errors.Is(err, learn.ErrNotFound) {
		t.Errorf("the recording is still open after submission: %+v %v", found, err)
	}
}

func TestSubmit_RejectsAForeignOrFinishedSession(t *testing.T) {
	t.Parallel()

	s, _, _ := newService(t)
	started, _ := s.Start(t.Context(), "admin-1", "app.intern")
	draft := json.RawMessage(`{"steps":[]}`)

	if err := s.Submit(t.Context(), started.ID, "admin-2", draft); !errors.Is(err, learn.ErrNotFound) {
		t.Errorf("another administrator submitted into this recording: %v", err)
	}
	if err := s.Submit(t.Context(), started.ID, "admin-1", draft); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if err := s.Submit(t.Context(), started.ID, "admin-1", draft); !errors.Is(err, learn.ErrNotFound) {
		t.Errorf("a finished recording accepted a second submission: %v", err)
	}
}

func TestSweep_RemovesFinishedAndExpiredRecordings(t *testing.T) {
	t.Parallel()

	s, db, fixed := newService(t)

	open, _ := s.Start(t.Context(), "admin-1", "a.intern")
	done, _ := s.Start(t.Context(), "admin-2", "b.intern")
	_ = s.Submit(t.Context(), done.ID, "admin-2", json.RawMessage(`{"steps":[]}`))

	fixed.Advance(time.Minute)
	n, err := s.Sweep(t.Context())
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if n != 1 {
		t.Errorf("swept %d recordings, want 1", n)
	}

	var remaining string
	if err := db.QueryRowContext(t.Context(), "SELECT id FROM learning_sessions").Scan(&remaining); err != nil {
		t.Fatalf("reading: %v", err)
	}
	if remaining != open.ID {
		t.Error("the open recording was swept")
	}
}

func newService(t *testing.T) (*learn.Service, *store.DB, *clock.Fixed) {
	t.Helper()

	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}

	fixed := clock.NewFixed(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	return learn.NewService(db.DB, clock.Source{Clock: fixed, Rand: rand.Reader}), db, fixed
}
