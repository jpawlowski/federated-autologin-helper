package extsession_test

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/extsession"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

const (
	thumbprint      = "key-thumbprint-abc"
	otherThumbprint = "key-thumbprint-xyz"
)

func TestIssueAndValidate(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	grant, err := m.Issue(t.Context(), "p1", principal.RoleSet{principal.RoleAdmin}, thumbprint, "phr", "sid-1", "ext", "1.0", "203.0.113.1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if grant.AccessToken == "" || grant.RefreshHandle == "" {
		t.Fatal("Issue returned an incomplete grant")
	}

	claims, err := m.Validate(t.Context(), grant.AccessToken, thumbprint)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if claims.PrincipalID != "p1" {
		t.Errorf("PrincipalID = %q", claims.PrincipalID)
	}
}

// This is the whole point of sender-constraining: a token lifted from anywhere is
// useless without the key it was issued to.
func TestValidate_MustNot_AcceptATokenPresentedWithAnotherKey(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	grant, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	if _, err := m.Validate(t.Context(), grant.AccessToken, otherThumbprint); !errors.Is(err, extsession.ErrKeyMismatch) {
		t.Fatalf("want ErrKeyMismatch, got %v", err)
	}
}

func TestValidate_MustNot_AcceptATamperedToken(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	grant, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	for name, tampered := range map[string]string{
		"payload altered":   "x" + grant.AccessToken[1:],
		"signature altered": grant.AccessToken[:len(grant.AccessToken)-1] + "x",
		"no signature":      "abc",
		"empty":             "",
	} {
		if _, err := m.Validate(t.Context(), tampered, thumbprint); err == nil {
			t.Errorf("Validate accepted a token with %s", name)
		}
	}
}

func TestRefresh_RotatesTheHandle(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	first, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	second, err := m.Refresh(t.Context(), first.RefreshHandle, thumbprint, nil, "")
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if second.RefreshHandle == first.RefreshHandle {
		t.Error("the handle was not rotated")
	}
	if _, err := m.Validate(t.Context(), second.AccessToken, thumbprint); err != nil {
		t.Errorf("the refreshed token does not validate: %v", err)
	}
}

// A legitimate client never presents a spent handle. Doing so is the signature of a
// stolen handle being used alongside the real one, so the whole chain goes rather than
// only the request failing.
func TestRefresh_MustNot_AcceptASpentHandleAndRevokesTheChain(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	first, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	second, err := m.Refresh(t.Context(), first.RefreshHandle, thumbprint, nil, "")
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	if _, err := m.Refresh(t.Context(), first.RefreshHandle, thumbprint, nil, ""); !errors.Is(err, extsession.ErrHandleReused) {
		t.Fatalf("want ErrHandleReused, got %v", err)
	}

	// The current handle must be dead too. Refusing only the replayed request would
	// leave the thief locked out but the victim signed in, which tells nobody anything
	// and lets the theft continue on the next rotation.
	if _, err := m.Refresh(t.Context(), second.RefreshHandle, thumbprint, nil, ""); !errors.Is(err, extsession.ErrRevoked) {
		t.Fatalf("the live handle survived the reuse detection: %v", err)
	}
	if _, err := m.Validate(t.Context(), second.AccessToken, thumbprint); !errors.Is(err, extsession.ErrRevoked) {
		t.Errorf("the access token survived the reuse detection: %v", err)
	}
}

// A handle alone is not enough: it is bound to the key that obtained it.
func TestRefresh_MustNot_AcceptAHandlePresentedWithAnotherKey(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	grant, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	if _, err := m.Refresh(t.Context(), grant.RefreshHandle, otherThumbprint, nil, ""); !errors.Is(err, extsession.ErrKeyMismatch) {
		t.Fatalf("want ErrKeyMismatch, got %v", err)
	}
	// Presenting it with the wrong key also ends the session: either the handle leaked
	// or something is badly wrong, and neither warrants carrying on.
	if _, err := m.Validate(t.Context(), grant.AccessToken, thumbprint); !errors.Is(err, extsession.ErrRevoked) {
		t.Errorf("the session survived a handle presented with a foreign key: %v", err)
	}
}

// One value invalidates everything issued to a person, across every session they hold.
func TestValidate_MustNot_AcceptATokenIssuedBeforeTheNotBeforeMarker(t *testing.T) {
	t.Parallel()

	m, db, fixed := newManager(t)
	makePrincipal(t, db, "p1")

	grant, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := m.Validate(t.Context(), grant.AccessToken, thumbprint); err != nil {
		t.Fatalf("Validate before revocation: %v", err)
	}

	fixed.Advance(time.Second)
	if _, err := db.ExecContext(t.Context(),
		"UPDATE principals SET tokens_not_before = ? WHERE id = 'p1'",
		fixed.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("setting the marker: %v", err)
	}

	if _, err := m.Validate(t.Context(), grant.AccessToken, thumbprint); !errors.Is(err, extsession.ErrRevoked) {
		t.Fatalf("want ErrRevoked, got %v", err)
	}
}

func TestValidate_RejectsAnExpiredToken(t *testing.T) {
	t.Parallel()

	m, db, fixed := newManager(t)
	makePrincipal(t, db, "p1")

	grant, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	fixed.Advance(6 * time.Minute)
	if _, err := m.Validate(t.Context(), grant.AccessToken, thumbprint); err == nil {
		t.Error("an expired access token was accepted")
	}
}

func TestRevokeByIdPSession_EndsOnlyThatProviderSession(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	keep, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "sid-a", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	drop, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "sid-b", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	n, err := m.RevokeByIdPSession(t.Context(), "sid-b", "signed out at the identity provider")
	if err != nil {
		t.Fatalf("RevokeByIdPSession: %v", err)
	}
	if n != 1 {
		t.Errorf("revoked %d sessions, want 1", n)
	}
	if _, err := m.Validate(t.Context(), drop.AccessToken, thumbprint); !errors.Is(err, extsession.ErrRevoked) {
		t.Error("the named provider session survived")
	}
	if _, err := m.Validate(t.Context(), keep.AccessToken, thumbprint); err != nil {
		t.Errorf("an unrelated session was revoked: %v", err)
	}
}

// Reading the database must not yield a usable refresh handle.
func TestIssue_MustNot_StoreTheHandleItself(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	grant, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	var stored string
	if err := db.QueryRowContext(t.Context(), "SELECT refresh_handle_hash FROM ext_sessions").Scan(&stored); err != nil {
		t.Fatalf("reading back: %v", err)
	}
	if stored == grant.RefreshHandle {
		t.Fatal("the refresh handle was stored verbatim")
	}
	if _, err := m.Refresh(t.Context(), stored, thumbprint, nil, ""); err == nil {
		t.Error("the stored value worked as a refresh handle")
	}
}

func TestNeedsRevalidation(t *testing.T) {
	t.Parallel()

	m, db, fixed := newManager(t)
	makePrincipal(t, db, "p1")

	grant, err := m.Issue(t.Context(), "p1", nil, thumbprint, "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	if need, err := m.NeedsRevalidation(t.Context(), grant.SessionID); err != nil || need {
		t.Errorf("a fresh session already needs revalidation (err %v)", err)
	}

	fixed.Advance(20 * time.Minute)
	if need, err := m.NeedsRevalidation(t.Context(), grant.SessionID); err != nil || !need {
		t.Errorf("an old session does not need revalidation (err %v)", err)
	}
}

func newManager(t *testing.T) (*extsession.Manager, *store.DB, *clock.Fixed) {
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
	m, err := extsession.NewManager(db.DB, clock.Source{Clock: fixed, Rand: rand.Reader}, extsession.Options{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m, db, fixed
}

func makePrincipal(t *testing.T, db *store.DB, id string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO principals (id, roles_source, surrogate_id, created_at)
		VALUES (?, 'token', ?, '2026-01-01T00:00:00Z')`, id, "anon-"+id); err != nil {
		t.Fatalf("creating a principal: %v", err)
	}
}
