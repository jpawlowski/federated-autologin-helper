package vault_test

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/sqlitestore"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// A personal account is a deliberate exception to the shared default, so it must win.
func TestFind_PersonalBeatsGroup(t *testing.T) {
	t.Parallel()

	r, db, _ := newResolver(t)
	addCredential(t, db, "shared", "app.intern", "it-admins", "")
	addCredential(t, db, "mine", "app.intern", "", "sub-alice")

	got, err := r.Find(t.Context(), vault.Requester{Subject: "sub-alice", Groups: []string{"it-admins"}}, "app.intern")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if got.ID != "mine" {
		t.Errorf("selected %q, want the personal credential", got.ID)
	}
}

// A narrow entry must not be shadowed by a broad wildcard that happens to be listed
// first.
func TestFind_MoreSpecificHostWins(t *testing.T) {
	t.Parallel()

	r, db, _ := newResolver(t)
	addCredential(t, db, "wildcard", "*.intern", "it-admins", "")
	addCredential(t, db, "exact", "app.intern", "it-admins", "")

	got, err := r.Find(t.Context(), vault.Requester{Groups: []string{"it-admins"}}, "app.intern")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if got.ID != "exact" {
		t.Errorf("selected %q, want the exact host match", got.ID)
	}
}

// "Nothing configured here" and "configured, but not for you" are different problems.
// Collapsing them would send an administrator looking in the wrong place.
func TestFind_DistinguishesNoCredentialFromNoEntitlement(t *testing.T) {
	t.Parallel()

	r, db, _ := newResolver(t)
	addCredential(t, db, "theirs", "app.intern", "finance", "")

	_, err := r.Find(t.Context(), vault.Requester{Groups: []string{"it-admins"}}, "app.intern")
	assertDenial(t, err, audit.DenyNoEntitlement)

	_, err = r.Find(t.Context(), vault.Requester{Groups: []string{"it-admins"}}, "other.intern")
	assertDenial(t, err, audit.DenyNoCredential)
}

func TestFind_RefusesDisabledAndPausedCredentials(t *testing.T) {
	t.Parallel()

	r, db, _ := newResolver(t)
	addCredential(t, db, "off", "off.intern", "it-admins", "")
	if _, err := db.ExecContext(t.Context(), "UPDATE credentials SET enabled = 0 WHERE id = 'off'"); err != nil {
		t.Fatalf("disabling: %v", err)
	}
	addCredential(t, db, "paused", "paused.intern", "it-admins", "")
	if _, err := db.ExecContext(t.Context(),
		"UPDATE credentials SET paused_reason = 'stale password' WHERE id = 'paused'"); err != nil {
		t.Fatalf("pausing: %v", err)
	}

	who := vault.Requester{Groups: []string{"it-admins"}}

	_, err := r.Find(t.Context(), who, "off.intern")
	assertDenial(t, err, audit.DenyCredentialDisabled)

	_, err = r.Find(t.Context(), who, "paused.intern")
	assertDenial(t, err, audit.DenyCredentialPaused)
}

// The suffix bypass, checked through the full resolution path rather than only against
// the matcher.
func TestFind_MustNot_MatchALookAlikeHost(t *testing.T) {
	t.Parallel()

	r, db, _ := newResolver(t)
	addCredential(t, db, "real", "app.intern", "it-admins", "")

	_, err := r.Find(t.Context(), vault.Requester{Groups: []string{"it-admins"}}, "evil-app.intern")
	assertDenial(t, err, audit.DenyNoCredential)
}

func TestRelease_ReturnsTheStoredSecretsAndAFreshCode(t *testing.T) {
	t.Parallel()

	r, db, secretStore := newResolver(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")
	putSecret(t, secretStore, "c1", "username", "service-account")
	putSecret(t, secretStore, "c1", "password", "hunter2")
	putSecret(t, secretStore, "c1", "totp_seed", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	if _, err := db.ExecContext(t.Context(),
		"UPDATE credentials SET totp_seed_ref = 'falh+sqlite://c1#totp_seed' WHERE id = 'c1'"); err != nil {
		t.Fatalf("linking the seed: %v", err)
	}

	candidate, err := r.Find(t.Context(), vault.Requester{Groups: []string{"it-admins"}}, "app.intern")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	got, err := r.Release(t.Context(), candidate)
	if err != nil {
		t.Fatalf("Release: %v", err)
	}

	if got.Username != "service-account" || got.Password != "hunter2" {
		t.Errorf("released %q/%q", got.Username, got.Password)
	}
	if got.OTP == nil || len(got.OTP.Value) != 6 {
		t.Fatalf("no usable one-time code: %+v", got.OTP)
	}
	if got.OTP.ValidFor <= 0 || got.OTP.ValidFor > 30*time.Second {
		t.Errorf("ValidFor = %v, outside a step", got.OTP.ValidFor)
	}
}

// Pausing on a detection failure would take a working credential out of service because
// somebody redesigned a login page. Only a wrong secret pauses anything.
func TestRecordFailure_PausesOnlyForTheRightReason(t *testing.T) {
	t.Parallel()

	r, db, _ := newResolver(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")

	paused, err := r.RecordFailure(t.Context(), "c1", audit.FailFormNotFound, 3, time.Hour)
	if err != nil {
		t.Fatalf("RecordFailure: %v", err)
	}
	if paused {
		t.Error("a detection failure paused the credential")
	}

	for i := 1; i <= 3; i++ {
		paused, err = r.RecordFailure(t.Context(), "c1", audit.FailBadCredentials, 3, time.Hour)
		if err != nil {
			t.Fatalf("RecordFailure %d: %v", i, err)
		}
	}
	if !paused {
		t.Fatal("repeated bad-credential failures did not pause the credential")
	}

	// A paused credential must stop being handed out, which is what prevents FALH from
	// submitting a stale password until the account behind it locks.
	_, err = r.Find(t.Context(), vault.Requester{Groups: []string{"it-admins"}}, "app.intern")
	assertDenial(t, err, audit.DenyCredentialPaused)
}

func TestRecordSuccess_ClearsTheFailureCount(t *testing.T) {
	t.Parallel()

	r, db, _ := newResolver(t)
	addCredential(t, db, "c1", "app.intern", "it-admins", "")

	if _, err := r.RecordFailure(t.Context(), "c1", audit.FailBadCredentials, 3, time.Hour); err != nil {
		t.Fatalf("RecordFailure: %v", err)
	}
	if err := r.RecordSuccess(t.Context(), "c1"); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}

	var count int
	if err := db.QueryRowContext(t.Context(), "SELECT fail_count FROM credentials WHERE id = 'c1'").Scan(&count); err != nil {
		t.Fatalf("reading the count: %v", err)
	}
	if count != 0 {
		t.Errorf("fail_count = %d after a success, want 0", count)
	}
}

func assertDenial(t *testing.T, err error, want audit.DenialReason) {
	t.Helper()
	var d *vault.Denial
	if !errors.As(err, &d) {
		t.Fatalf("want a Denial, got %v", err)
	}
	if d.Reason != want {
		t.Errorf("denial reason = %q, want %q", d.Reason, want)
	}
}

func newResolver(t *testing.T) (*vault.Resolver, *store.DB, secrets.SecretStore) {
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
	secretStore := sqlitestore.New(db.DB, crypto.NewEnvelope(provider, rand.Reader), clock.System())

	return vault.NewResolver(db.DB, secretStore, clock.System().Clock), db, secretStore
}

func addCredential(t *testing.T, db *store.DB, id, host, group, user string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)

	var g, u any
	if group != "" {
		g = group
	}
	if user != "" {
		u = user
	}

	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO credentials (id, label, host_pattern, username_ref, password_ref,
		                         allowed_group, allowed_user_sub,
		                         created_by, created_at, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'admin', ?, 'admin', ?)`,
		id, id, host,
		"falh+sqlite://"+id+"#username", "falh+sqlite://"+id+"#password",
		g, u, now, now); err != nil {
		t.Fatalf("adding a credential: %v", err)
	}
}

func putSecret(t *testing.T, s secrets.SecretStore, credentialID, field, value string) {
	t.Helper()
	if _, err := s.Put(t.Context(), secrets.Ref{
		Backend: secrets.BackendSQLite, Path: credentialID, Field: field,
	}, []byte(value)); err != nil {
		t.Fatalf("storing %s: %v", field, err)
	}
}
