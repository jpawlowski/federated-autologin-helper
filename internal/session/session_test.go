package session_test

import (
	"crypto/rand"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/session"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

func TestCreateAndLoad(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	value, err := m.Create(t.Context(), session.Session{
		PrincipalID: "p1",
		Roles:       principal.RoleSet{principal.RoleAdmin},
		AuthMethod:  "oidc",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	loaded, err := m.Load(t.Context(), value)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.PrincipalID != "p1" || !loaded.Roles.Has(principal.RoleAdmin) {
		t.Errorf("loaded %+v, want the admin session for p1", loaded)
	}
}

// Anyone who can read the database must not be able to mint a working cookie from what
// they find there.
func TestCreate_MustNot_StoreTheCookieValue(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	value, err := m.Create(t.Context(), session.Session{PrincipalID: "p1", AuthMethod: "oidc"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	var stored string
	if err := db.QueryRowContext(t.Context(), "SELECT id FROM admin_sessions").Scan(&stored); err != nil {
		t.Fatalf("reading the stored row: %v", err)
	}
	if stored == value {
		t.Fatal("the cookie value itself was stored")
	}
	if _, err := m.Load(t.Context(), stored); !errors.Is(err, session.ErrNoSession) {
		t.Error("the stored identifier worked as a cookie value")
	}
}

func TestLoad_EndsAnIdleSession(t *testing.T) {
	t.Parallel()

	m, db, fixed := newManager(t)
	makePrincipal(t, db, "p1")

	value, err := m.Create(t.Context(), session.Session{PrincipalID: "p1", AuthMethod: "oidc"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	fixed.Advance(31 * time.Minute)
	if _, err := m.Load(t.Context(), value); !errors.Is(err, session.ErrNoSession) {
		t.Fatalf("an idle session was still accepted: %v", err)
	}

	// Expiry also removes the row; leaving it would grow the table for nothing.
	var remaining int
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM admin_sessions").Scan(&remaining); err != nil {
		t.Fatalf("counting sessions: %v", err)
	}
	if remaining != 0 {
		t.Error("the expired session was left in the table")
	}
}

// Activity must not be able to keep a session alive forever.
func TestLoad_MustNot_ExtendPastTheAbsoluteLimit(t *testing.T) {
	t.Parallel()

	m, db, fixed := newManager(t)
	makePrincipal(t, db, "p1")

	value, err := m.Create(t.Context(), session.Session{PrincipalID: "p1", AuthMethod: "oidc"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Stay active well past the absolute limit.
	for range 20 {
		fixed.Advance(25 * time.Minute)
		if _, err := m.Load(t.Context(), value); err != nil {
			if errors.Is(err, session.ErrNoSession) {
				return // ended, as it must
			}
			t.Fatalf("Load: %v", err)
		}
	}
	t.Fatal("continuous activity kept the session alive past the absolute limit")
}

// A local sign-in bypasses federation entirely and should not be a comfortable place
// to stay.
func TestCreate_BreakGlassSessionsAreShorterLived(t *testing.T) {
	t.Parallel()

	m, db, fixed := newManager(t)
	makePrincipal(t, db, "p1")

	value, err := m.Create(t.Context(), session.Session{PrincipalID: "p1", AuthMethod: "passkey"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	loaded, err := m.Load(t.Context(), value)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.IsBreakGlass() {
		t.Error("a passkey session is not reported as break-glass")
	}

	fixed.Advance(31 * time.Minute)
	if _, err := m.Load(t.Context(), value); !errors.Is(err, session.ErrNoSession) {
		t.Error("the break-glass session outlived its shorter absolute limit")
	}
}

func TestDestroyByIdPSession_EndsOnlyThatProviderSession(t *testing.T) {
	t.Parallel()

	m, db, _ := newManager(t)
	makePrincipal(t, db, "p1")

	keep, err := m.Create(t.Context(), session.Session{PrincipalID: "p1", AuthMethod: "oidc", IdPSessionID: "sid-a"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	drop, err := m.Create(t.Context(), session.Session{PrincipalID: "p1", AuthMethod: "oidc", IdPSessionID: "sid-b"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	n, err := m.DestroyByIdPSession(t.Context(), "sid-b")
	if err != nil {
		t.Fatalf("DestroyByIdPSession: %v", err)
	}
	if n != 1 {
		t.Errorf("ended %d sessions, want 1", n)
	}
	if _, err := m.Load(t.Context(), drop); !errors.Is(err, session.ErrNoSession) {
		t.Error("the named provider session survived")
	}
	if _, err := m.Load(t.Context(), keep); err != nil {
		t.Errorf("an unrelated session was ended: %v", err)
	}
}

func TestCookie_IsHardenedAndLaxForTheSignInRedirect(t *testing.T) {
	t.Parallel()

	m, _, _ := newManager(t)
	c := m.Cookie("value", "oidc")

	if !c.HttpOnly {
		t.Error("the session cookie is readable from scripts")
	}
	if !c.Secure {
		t.Error("the session cookie is not marked secure")
	}
	// Strict would drop the cookie on the top-level redirect back from the identity
	// provider, leaving the user in a sign-in loop.
	if c.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, want Lax", c.SameSite)
	}
}

func newManager(t *testing.T) (*session.Manager, *store.DB, *clock.Fixed) {
	t.Helper()

	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}

	fixed := clock.NewFixed(time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC))
	m := session.NewManager(db.DB, clock.Source{Clock: fixed, Rand: rand.Reader}, session.Options{Secure: true})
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
