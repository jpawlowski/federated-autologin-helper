package enrol_test

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/enrol"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/sqlitestore"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

func TestRememberAndRedeem(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "https://app.intern/start")

	who := vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}

	token, target, err := s.Remember(t.Context(), who, "c1")
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	if target.LaunchURL != "https://app.intern/start" {
		t.Errorf("LaunchURL = %q", target.LaunchURL)
	}

	redeemed, err := s.Redeem(t.Context(), who, token)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if redeemed.LaunchURL != "https://app.intern/start" || redeemed.Label != "c1" {
		t.Errorf("redeemed %+v", redeemed)
	}
}

// A link left in a browser history or pasted into a chat must be worthless afterwards.
func TestRedeem_MustNot_WorkTwice(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")
	who := vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}

	token, _, err := s.Remember(t.Context(), who, "c1")
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	if _, err := s.Redeem(t.Context(), who, token); err != nil {
		t.Fatalf("first Redeem: %v", err)
	}
	if _, err := s.Redeem(t.Context(), who, token); !errors.Is(err, enrol.ErrNoTarget) {
		t.Fatalf("want ErrNoTarget on the second use, got %v", err)
	}
}

func TestRedeem_MustNot_WorkForSomebodyElse(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")

	token, _, err := s.Remember(t.Context(),
		vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}, "c1")
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}

	// Same entitlement, different person. However the token was obtained, it is not theirs.
	_, err = s.Redeem(t.Context(),
		vault.Requester{PrincipalID: "p2", Groups: []string{"it-admins"}}, token)
	if !errors.Is(err, enrol.ErrNoTarget) {
		t.Fatalf("want ErrNoTarget for a different person, got %v", err)
	}
}

func TestRedeem_MustNot_WorkAfterExpiry(t *testing.T) {
	t.Parallel()

	s, db, fixed := newService(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")
	who := vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}

	token, _, err := s.Remember(t.Context(), who, "c1")
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}

	fixed.Advance(enrol.TargetLifetime + time.Minute)
	if _, err := s.Redeem(t.Context(), who, token); !errors.Is(err, enrol.ErrNoTarget) {
		t.Fatalf("want ErrNoTarget after expiry, got %v", err)
	}
}

// Being able to name a credential is not the same as being entitled to it. Refusing at the
// start also avoids walking somebody through an entire installation for nothing.
func TestRemember_MustNot_AcceptACredentialTheyAreNotEntitledTo(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "c1", "app.intern", "finance", "")

	_, _, err := s.Remember(t.Context(),
		vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}, "c1")
	if !errors.Is(err, enrol.ErrNotEntitled) {
		t.Fatalf("want ErrNotEntitled, got %v", err)
	}
}

// Entitlement is checked again on redemption, because a group can change in between and
// the second check is the one that decides.
func TestRedeem_MustNot_HonourATokenAfterEntitlementIsLost(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")

	token, _, err := s.Remember(t.Context(),
		vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}, "c1")
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}

	// The same person, no longer in the group.
	_, err = s.Redeem(t.Context(), vault.Requester{PrincipalID: "p1", Groups: []string{"other"}}, token)
	if !errors.Is(err, enrol.ErrNotEntitled) {
		t.Fatalf("want ErrNotEntitled, got %v", err)
	}
}

// The whole reason the target is a credential identifier rather than a URL: a parameter
// that could carry one would be an open redirect, at exactly the moment somebody is being
// asked to trust this.
func TestResolve_MustNot_SendAnybodyOutsideTheCredentialsHost(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	who := vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}

	for name, launchURL := range map[string]string{
		"another host entirely": "https://evil.example.com/steal",
		"a look-alike host":     "https://evil-app.intern/",
		"a host as a subdomain": "https://app.intern.evil.com/",
		"not a web address":     "javascript:alert(1)",
		"no host":               "https:///path",
	} {
		t.Run(name, func(t *testing.T) {
			id := "c-" + strings.ReplaceAll(name, " ", "-")
			addCredential(t, db, id, "app.intern", "it-admins", launchURL)

			if _, _, err := s.Remember(t.Context(), who, id); err == nil {
				t.Errorf("a launch address %q was accepted", launchURL)
			}
		})
	}
}

// A wildcard names a set, and guessing a member of it is how somebody ends up on the wrong
// system.
func TestResolve_MustNot_GuessAHostFromAWildcardPattern(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "c1", "*.intern", "it-admins", "")

	_, _, err := s.Remember(t.Context(),
		vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}, "c1")
	if err == nil {
		t.Fatal("a wildcard credential with no launch address produced a destination")
	}
	if !strings.Contains(err.Error(), "launch address") {
		t.Errorf("the error does not say what to do about it: %v", err)
	}
}

func TestResolve_DerivesADestinationFromAnExactHost(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")

	_, target, err := s.Remember(t.Context(),
		vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}, "c1")
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	if target.LaunchURL != "https://app.intern/" {
		t.Errorf("LaunchURL = %q, want it derived from the exact host", target.LaunchURL)
	}
}

// A person may hold a personal credential for a host and also be entitled to a group one.
// Resolving the tile by host would return the personal credential, and comparing that to
// the identifier they clicked would refuse them their own application.
func TestRemember_GroupCredential_WhenAPersonalOneCoversTheSameHost(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "shared", "app.intern", "it-admins", "https://app.intern/start")
	addPersonalCredential(t, db, "mine", "app.intern", "user-1")

	who := vault.Requester{PrincipalID: "p1", Subject: "user-1", Groups: []string{"it-admins"}}

	if _, _, err := s.Remember(t.Context(), who, "shared"); err != nil {
		t.Fatalf("Remember the group credential: %v", err)
	}
}

func TestRedeem_RemovesTheRow(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")
	who := vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}

	token, _, _ := s.Remember(t.Context(), who, "c1")
	if _, err := s.Redeem(t.Context(), who, token); err != nil {
		t.Fatalf("Redeem: %v", err)
	}

	// Single use is enforced by the row's absence, which also means a record of where
	// somebody was sent does not linger once it has served its one purpose.
	var left int
	if err := db.QueryRowContext(t.Context(),
		"SELECT count(*) FROM enrolment_targets WHERE id = ?", token).Scan(&left); err != nil {
		t.Fatalf("counting: %v", err)
	}
	if left != 0 {
		t.Errorf("the redeemed target is still stored")
	}
}

func TestSweep_RemovesExpiredTargets(t *testing.T) {
	t.Parallel()

	s, db, fixed := newService(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")
	who := vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}

	if _, _, err := s.Remember(t.Context(), who, "c1"); err != nil {
		t.Fatalf("Remember: %v", err)
	}

	// Still usable, so still there.
	if n, err := s.Sweep(t.Context()); err != nil || n != 0 {
		t.Fatalf("Sweep before expiry = %d, %v", n, err)
	}

	fixed.Advance(enrol.TargetLifetime + time.Minute)
	n, err := s.Sweep(t.Context())
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if n != 1 {
		t.Errorf("swept %d, want the expired one", n)
	}
}

func newService(t *testing.T) (*enrol.Service, *store.DB, *clock.Fixed) {
	t.Helper()

	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}

	key := make([]byte, local.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	provider, err := local.NewFromKey(key)
	if err != nil {
		t.Fatalf("NewFromKey: %v", err)
	}

	fixed := clock.NewFixed(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	src := clock.Source{Clock: fixed, Rand: rand.Reader}
	secretStore := sqlitestore.New(db.DB, crypto.NewEnvelope(provider, rand.Reader), src)

	for _, id := range []string{"p1", "p2"} {
		makePrincipal(t, db, id)
	}

	return enrol.NewService(db.DB, src, vault.NewResolver(db.DB, secretStore, fixed)), db, fixed
}

// makePrincipal creates the person a target is remembered for. The foreign key is what
// makes an enrollment token disappear with them.
func makePrincipal(t *testing.T, db *store.DB, id string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `
		INSERT OR IGNORE INTO principals (id, roles_source, surrogate_id, created_at)
		VALUES (?, 'token', ?, '2026-01-01T00:00:00Z')`, id, "anon-"+id); err != nil {
		t.Fatalf("creating a principal: %v", err)
	}
}

func addPersonalCredential(t *testing.T, db *store.DB, id, host, subject string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO credentials (id, label, host_pattern, username_ref, password_ref,
		                         allowed_user_sub, created_by, created_at, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 'admin', ?, 'admin', ?)`,
		id, id, host,
		"falh+sqlite://"+id+"#username", "falh+sqlite://"+id+"#password",
		subject, now, now); err != nil {
		t.Fatalf("adding a personal credential: %v", err)
	}
}

func addCredential(t *testing.T, db *store.DB, id, host, group, launchURL string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)

	var launch any
	if launchURL != "" {
		launch = launchURL
	}
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO credentials (id, label, host_pattern, launch_url, username_ref, password_ref,
		                         allowed_group, created_by, created_at, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'admin', ?, 'admin', ?)`,
		id, id, host, launch,
		"falh+sqlite://"+id+"#username", "falh+sqlite://"+id+"#password",
		group, now, now); err != nil {
		t.Fatalf("adding a credential: %v", err)
	}
}
