package sqlitestore_test

import (
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/sqlitestore"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/storetest"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

func TestConformance(t *testing.T) {
	storetest.RunConformance(t,
		func(t *testing.T) secrets.SecretStore { s, _ := newStore(t); return s },
		func(name, field string) secrets.Ref {
			return secrets.Ref{Backend: secrets.BackendSQLite, Path: name, Field: field}
		},
	)
}

// The whole point of this backend is that the database file is useless on its own.
func TestPut_MustNot_LeavePlaintextInTheDatabase(t *testing.T) {
	t.Parallel()

	s, db := newStore(t)
	secret := []byte("hunter2-correct-horse-battery-staple")

	ref, err := s.Put(t.Context(), refFor("app-intern", "password"), secret)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	var ciphertext []byte
	if err := db.QueryRowContext(t.Context(),
		"SELECT ciphertext FROM secret_blobs WHERE id = ?", ref.Path+"#password",
	).Scan(&ciphertext); err != nil {
		t.Fatalf("reading the stored row: %v", err)
	}
	if string(ciphertext) == string(secret) {
		t.Fatal("the secret was stored in the clear")
	}

	// Nothing anywhere in the file may contain the plaintext.
	var found int
	if err := db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM secret_blobs WHERE instr(CAST(ciphertext AS TEXT), ?) > 0", string(secret),
	).Scan(&found); err != nil {
		t.Fatalf("scanning for plaintext: %v", err)
	}
	if found != 0 {
		t.Errorf("found the plaintext in %d stored blob(s)", found)
	}
}

// A backup taken without the key must be inert. This is the property that makes the
// operational advice — keep the key somewhere other than next to the backup — meaningful.
func TestGet_MustNot_SucceedWithADifferentKey(t *testing.T) {
	t.Parallel()

	s, db := newStore(t)
	ref, err := s.Put(t.Context(), refFor("app-intern", "password"), []byte("secret"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	otherKey := make([]byte, local.KeySize)
	if _, err := rand.Read(otherKey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	provider, err := local.NewFromKey(otherKey)
	if err != nil {
		t.Fatalf("NewFromKey: %v", err)
	}
	wrongStore := sqlitestore.New(db.DB, crypto.NewEnvelope(provider, rand.Reader), clock.System())

	if _, err := wrongStore.Get(t.Context(), ref); err == nil {
		t.Fatal("a store configured with a different key read the secret")
	}
}

func TestRewrap_KeepsSecretsReadableUnderANewKey(t *testing.T) {
	t.Parallel()

	s, db := newStore(t)
	ref, err := s.Put(t.Context(), refFor("app-intern", "password"), []byte("secret"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	var before []byte
	if err := db.QueryRowContext(t.Context(),
		"SELECT wrapped_dek FROM secret_blobs WHERE id = ?", ref.Path+"#password").Scan(&before); err != nil {
		t.Fatalf("reading the wrapped key: %v", err)
	}

	count, err := s.Rewrap(t.Context())
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	if count != 1 {
		t.Errorf("Rewrap reported %d secrets, want 1", count)
	}

	var after []byte
	if err := db.QueryRowContext(t.Context(),
		"SELECT wrapped_dek FROM secret_blobs WHERE id = ?", ref.Path+"#password").Scan(&after); err != nil {
		t.Fatalf("reading the wrapped key: %v", err)
	}
	// The same provider produces a fresh nonce each time, so the stored form changes
	// even without a key change — and the secret must still open.
	if string(before) == string(after) {
		t.Error("Rewrap left the wrapped key byte-identical")
	}

	got, err := s.Get(t.Context(), ref)
	if err != nil {
		t.Fatalf("Get after Rewrap: %v", err)
	}
	if string(got) != "secret" {
		t.Errorf("after Rewrap, Get returned %q, want %q", got, "secret")
	}
}

func TestGarbageCollect_RemovesOnlyUnreferencedBlobs(t *testing.T) {
	t.Parallel()

	s, db := newStore(t)

	referenced, err := s.Put(t.Context(), refFor("in-use", "password"), []byte("kept"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := s.Put(t.Context(), refFor("abandoned", "password"), []byte("orphan")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO credentials (id, label, host_pattern, username_ref, password_ref,
		                         allowed_group, created_by, created_at, updated_by, updated_at)
		VALUES ('c1', 'x', 'app.intern', 'in-use#password', 'in-use#password', 'grp', 'admin', ?, 'admin', ?)`,
		time.Now().Format(time.RFC3339), time.Now().Format(time.RFC3339)); err != nil {
		t.Fatalf("inserting the credential: %v", err)
	}

	dry, err := s.GarbageCollect(t.Context(), true)
	if err != nil {
		t.Fatalf("GarbageCollect dry run: %v", err)
	}
	if len(dry) != 1 || dry[0] != "abandoned#password" {
		t.Fatalf("dry run reported %v, want exactly the abandoned blob", dry)
	}

	// A dry run must change nothing, or "let me see first" is a lie.
	if _, err := s.Get(t.Context(), refFor("abandoned", "password")); err != nil {
		t.Errorf("the dry run deleted the blob: %v", err)
	}

	if _, err := s.GarbageCollect(t.Context(), false); err != nil {
		t.Fatalf("GarbageCollect: %v", err)
	}
	if _, err := s.Get(t.Context(), refFor("abandoned", "password")); err == nil {
		t.Error("the orphan survived collection")
	}
	if _, err := s.Get(t.Context(), referenced); err != nil {
		t.Errorf("collection removed a referenced blob: %v", err)
	}
}

func TestPut_RejectsAReferenceForAnotherBackend(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t)
	foreign := secrets.Ref{Backend: secrets.BackendVault, Path: "secret/app", Field: "password"}

	if _, err := s.Put(t.Context(), foreign, []byte("secret")); err == nil {
		t.Error("the SQLite store accepted a Vault reference")
	}
}

func refFor(name, field string) secrets.Ref {
	return secrets.Ref{Backend: secrets.BackendSQLite, Path: name, Field: field}
}

func newStore(t *testing.T) (*sqlitestore.Store, *store.DB) {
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

	return sqlitestore.New(db.DB, crypto.NewEnvelope(provider, rand.Reader), clock.System()), db
}

// Starting with the wrong key must fail loudly at startup. Without this check the
// deployment looks healthy and then fails on the first sign-in with an authentication
// error that gives an operator nothing to go on.
func TestVerifyKey_MustNot_AcceptADifferentKey(t *testing.T) {
	t.Parallel()

	first, db := newStore(t)
	if err := first.VerifyKey(t.Context()); err != nil {
		t.Fatalf("VerifyKey on a fresh database: %v", err)
	}
	// Idempotent: a restart with the right key is not a first run.
	if err := first.VerifyKey(t.Context()); err != nil {
		t.Fatalf("VerifyKey on restart: %v", err)
	}

	otherKey := make([]byte, local.KeySize)
	if _, err := rand.Read(otherKey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	provider, err := local.NewFromKey(otherKey)
	if err != nil {
		t.Fatalf("NewFromKey: %v", err)
	}
	wrong := sqlitestore.New(db.DB, crypto.NewEnvelope(provider, rand.Reader), clock.System())

	err = wrong.VerifyKey(t.Context())
	if err == nil {
		t.Fatal("VerifyKey accepted a database created with a different key")
	}
	// The message has to point at the cause; this is read by someone at 3am.
	if !strings.Contains(err.Error(), "FALH_MASTER_KEY") {
		t.Errorf("the error does not name the setting to check: %v", err)
	}
}

// The key check belongs to no credential, so a naive orphan sweep removes it — and the
// next start would quietly write a new one, leaving a wrong key undetected.
func TestGarbageCollect_MustNot_RemoveTheKeyCheck(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t)
	if err := s.VerifyKey(t.Context()); err != nil {
		t.Fatalf("VerifyKey: %v", err)
	}

	orphans, err := s.GarbageCollect(t.Context(), false)
	if err != nil {
		t.Fatalf("GarbageCollect: %v", err)
	}
	for _, id := range orphans {
		if strings.Contains(id, "key_check") {
			t.Fatalf("the key check value was collected as an orphan: %q", id)
		}
	}

	// Still there, and still doing its job.
	if err := s.VerifyKey(t.Context()); err != nil {
		t.Errorf("VerifyKey after collection: %v", err)
	}
}
