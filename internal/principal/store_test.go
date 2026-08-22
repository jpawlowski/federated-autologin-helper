package principal_test

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

func TestUpsertFromOIDC_CreatesThenRecognises(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t, principal.LinkStrictSeparate)
	id := identity("alice@example.com", "falh-admins")

	first, roles, err := s.UpsertFromOIDC(t.Context(), id, true)
	if err != nil {
		t.Fatalf("first sign-in: %v", err)
	}
	if !roles.Has(principal.RoleAdmin) {
		t.Errorf("roles = %v, want admin", roles)
	}

	second, _, err := s.UpsertFromOIDC(t.Context(), id, true)
	if err != nil {
		t.Fatalf("second sign-in: %v", err)
	}
	if second.ID != first.ID {
		t.Errorf("the same identity produced two principals: %s and %s", first.ID, second.ID)
	}
}

// Removing someone from a group in the identity provider must take effect in FALH
// without anything being changed here.
func TestUpsertFromOIDC_FollowsGroupChanges(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t, principal.LinkStrictSeparate)

	if _, roles, err := s.UpsertFromOIDC(t.Context(), identity("bob@example.com", "falh-owners"), true); err != nil {
		t.Fatalf("sign-in: %v", err)
	} else if !roles.Has(principal.RoleOwner) {
		t.Fatal("the owner group did not produce the owner role")
	}

	_, roles, err := s.UpsertFromOIDC(t.Context(), identity("bob@example.com"), true)
	if err != nil {
		t.Fatalf("sign-in after group removal: %v", err)
	}
	if roles.Has(principal.RoleOwner) {
		t.Error("the owner role survived removal from the group")
	}
}

// Losing the owner role must close the local path immediately, while leaving the
// federated login working with whatever role remains.
func TestUpsertFromOIDC_MustNot_LeaveAPasskeyUsableAfterTheRoleIsRemoved(t *testing.T) {
	t.Parallel()

	s, db := newStore(t, principal.LinkStrictSeparate)

	p, _, err := s.UpsertFromOIDC(t.Context(), identity("carol@example.com", "falh-owners"), true)
	if err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	addPasskey(t, db, p.ID, "key-1")
	addAdminSession(t, db, p.ID, "passkey")

	if _, _, err := s.UpsertFromOIDC(t.Context(), identity("carol@example.com", "falh-admins"), true); err != nil {
		t.Fatalf("sign-in after demotion: %v", err)
	}

	var disabled int
	if err := db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM principal_bindings WHERE principal_id = ? AND kind = 'passkey' AND disabled_at IS NOT NULL",
		p.ID).Scan(&disabled); err != nil {
		t.Fatalf("reading bindings: %v", err)
	}
	if disabled != 1 {
		t.Error("the passkey was left usable after the owner role was removed")
	}

	var sessions int
	if err := db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM admin_sessions WHERE principal_id = ? AND auth_method = 'passkey'",
		p.ID).Scan(&sessions); err != nil {
		t.Fatalf("reading sessions: %v", err)
	}
	if sessions != 0 {
		t.Error("an open passkey session outlived the role that justified it")
	}
}

// Automatic linking on an unverified address is a well-known route to taking over the
// highest role in a system.
func TestUpsertFromOIDC_MustNot_LinkOnAnUnverifiedEmail(t *testing.T) {
	t.Parallel()

	s, db := newStore(t, principal.LinkByVerifiedEmail)
	local := createLocalOwner(t, db, "owner@example.com")

	p, _, err := s.UpsertFromOIDC(t.Context(), identity("owner@example.com", "falh-admins"), false)
	if err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	if p.ID == local {
		t.Fatal("an unverified email claim was linked to the existing local owner")
	}
}

func TestUpsertFromOIDC_LinksOnAVerifiedEmailWhenConfigured(t *testing.T) {
	t.Parallel()

	s, db := newStore(t, principal.LinkByVerifiedEmail)
	local := createLocalOwner(t, db, "owner@example.com")

	p, _, err := s.UpsertFromOIDC(t.Context(), identity("owner@example.com", "falh-owners"), true)
	if err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	if p.ID != local {
		t.Errorf("a verified address did not link to the existing principal")
	}
}

// The default keeps the two apart, so the audit trail always shows which identity acted.
func TestUpsertFromOIDC_StrictSeparationKeepsThemApart(t *testing.T) {
	t.Parallel()

	s, db := newStore(t, principal.LinkStrictSeparate)
	local := createLocalOwner(t, db, "owner@example.com")

	p, _, err := s.UpsertFromOIDC(t.Context(), identity("owner@example.com", "falh-owners"), true)
	if err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	if p.ID == local {
		t.Error("strict separation linked the two identities anyway")
	}
}

// One owner is a single point of failure: a lost or broken key locks the deployment out
// permanently. The floor must hold on every path that can breach it, and it is easy to
// implement once and forget on the other three.
func TestEnsureOwnerFloorAfter_MustNot_LetTheLastOwnersBeRemoved(t *testing.T) {
	t.Parallel()

	s, db := newStore(t, principal.LinkStrictSeparate)
	signInOwner(t, s, db, "owner1@example.com", "key-1")
	signInOwner(t, s, db, "owner2@example.com", "key-2")

	if n, err := s.CountOwnersWithPasskey(t.Context()); err != nil || n != 2 {
		t.Fatalf("CountOwnersWithPasskey = %d (err %v), want 2", n, err)
	}

	for name, breach := range map[string]string{
		"deleting a passkey":  "UPDATE principal_bindings SET disabled_at = 'now' WHERE webauthn_credential_id = x'6b65792d32'",
		"erasing a principal": "DELETE FROM principals WHERE email = 'owner2@example.com'",
	} {
		t.Run(name, func(t *testing.T) {
			err := s.EnsureOwnerFloorAfter(t.Context(), func(ctx context.Context) error {
				_, err := db.ExecContext(ctx, breach)
				return err
			})
			if !errors.Is(err, principal.ErrOwnerFloor) {
				t.Fatalf("want ErrOwnerFloor, got %v", err)
			}
		})
	}
}

func TestEnsureOwnerFloorAfter_AllowsRemainingAtTheFloor(t *testing.T) {
	t.Parallel()

	s, db := newStore(t, principal.LinkStrictSeparate)
	signInOwner(t, s, db, "owner1@example.com", "key-1")
	signInOwner(t, s, db, "owner2@example.com", "key-2")
	signInOwner(t, s, db, "owner3@example.com", "key-3")

	err := s.EnsureOwnerFloorAfter(t.Context(), func(ctx context.Context) error {
		_, err := db.ExecContext(ctx,
			"UPDATE principal_bindings SET disabled_at = 'now' WHERE webauthn_credential_id = ?", []byte("key-3"))
		return err
	})
	if err != nil {
		t.Fatalf("removing the third owner was rejected: %v", err)
	}
}

func TestRevokeSessions_MarksEverythingIssuedEarlierAsInvalid(t *testing.T) {
	t.Parallel()

	s, db := newStore(t, principal.LinkStrictSeparate)
	p, _, err := s.UpsertFromOIDC(t.Context(), identity("dave@example.com", "falh-admins"), true)
	if err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	addAdminSession(t, db, p.ID, "oidc")

	if err := s.RevokeSessions(t.Context(), p.ID, "owner@example.com", "left the company"); err != nil {
		t.Fatalf("RevokeSessions: %v", err)
	}

	reloaded, _, err := s.ByID(t.Context(), p.ID)
	if err != nil {
		t.Fatalf("ByID: %v", err)
	}
	if reloaded.NotBefore.IsZero() {
		t.Error("the not-before marker was not set")
	}

	var sessions int
	if err := db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM admin_sessions WHERE principal_id = ?", p.ID).Scan(&sessions); err != nil {
		t.Fatalf("reading sessions: %v", err)
	}
	if sessions != 0 {
		t.Error("administration sessions survived revocation")
	}
}

func identity(email string, groups ...string) principal.Identity {
	return principal.Identity{
		Issuer:      "https://idp.example.com",
		Subject:     "sub-" + email,
		Email:       email,
		DisplayName: email,
		Groups:      groups,
		ACR:         "phr",
		AMR:         "hwk",
	}
}

func newStore(t *testing.T, linking principal.LinkingMode) (*principal.Store, *store.DB) {
	t.Helper()

	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}

	mapping := principal.RoleMapping{
		Owner: []string{"falh-owners"},
		Admin: []string{"falh-admins"},
	}
	return principal.NewStore(db.DB, clock.Source{Clock: clock.System().Clock, Rand: rand.Reader}, mapping, linking), db
}

func createLocalOwner(t *testing.T, db *store.DB, email string) string {
	t.Helper()
	const id = "local-owner"
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO principals (id, display_name, email, roles_source, cached_roles_json,
		                        surrogate_id, created_at)
		VALUES (?, ?, ?, 'local', '["owner"]', 'anon-local', ?)`,
		id, email, email, time.Now().Format(time.RFC3339)); err != nil {
		t.Fatalf("creating the local owner: %v", err)
	}
	return id
}

func signInOwner(t *testing.T, s *principal.Store, db *store.DB, email, key string) string {
	t.Helper()
	p, _, err := s.UpsertFromOIDC(t.Context(), identity(email, "falh-owners"), true)
	if err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	addPasskey(t, db, p.ID, key)
	return p.ID
}

func addPasskey(t *testing.T, db *store.DB, principalID, credentialID string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO principal_bindings (id, principal_id, kind, webauthn_credential_id, public_key, created_at)
		VALUES (?, ?, 'passkey', ?, ?, ?)`,
		"b-"+credentialID, principalID, []byte(credentialID), []byte("pk"), time.Now().Format(time.RFC3339)); err != nil {
		t.Fatalf("adding a passkey: %v", err)
	}
}

func addAdminSession(t *testing.T, db *store.DB, principalID, method string) {
	t.Helper()
	now := time.Now().Format(time.RFC3339)
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO admin_sessions (id, principal_id, roles_json, auth_method, created_at,
		                            idle_expires_at, absolute_expires_at)
		VALUES (?, ?, '["owner"]', ?, ?, ?, ?)`,
		"sess-"+principalID+"-"+method, principalID, method, now, now, now); err != nil {
		t.Fatalf("adding an administration session: %v", err)
	}
}
