// End-to-end migration between backends, against a real Vault-compatible server.
//
// Skipped unless FALH_TEST_VAULT_ADDR is set, so an ordinary `go test ./...` stays fast
// and offline. CI sets it against an OpenBao container: the free, API-compatible fork is
// what lets the Vault path be exercised without a licence.
package migratetest

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/sqlitestore"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/vaultstore"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

func TestMigrate_LocalToVaultAndBack(t *testing.T) {
	address := os.Getenv("FALH_TEST_VAULT_ADDR")
	token := os.Getenv("FALH_TEST_VAULT_TOKEN")
	if address == "" || token == "" {
		t.Skip("set FALH_TEST_VAULT_ADDR and FALH_TEST_VAULT_TOKEN to run this")
	}

	db := newDB(t)
	sqlite := newSQLiteStore(t, db)
	vault, err := vaultstore.New(vaultstore.Config{
		Address: address, Token: token, Mount: "secret", Prefix: "falh-test",
	})
	if err != nil {
		t.Fatalf("vaultstore.New: %v", err)
	}
	if err := vault.Health(t.Context()); err != nil {
		t.Fatalf("the vault under test is not usable: %v", err)
	}

	want := map[string]string{
		"username":  "service-account",
		"password":  "hunter2-correct-horse",
		"totp_seed": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
	}
	addCredential(t, db, "c1", want, sqlite)

	// A dry run must change nothing, or "let me see first" is a lie.
	dry, err := secrets.Migrate(t.Context(), db.DB, sqlite, vault, secrets.BackendVault, true, os.Stderr)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if dry.Moved != len(want) {
		t.Errorf("dry run reported %d moves, want %d", dry.Moved, len(want))
	}
	for field, value := range want {
		got, err := sqlite.Get(t.Context(), ref(secrets.BackendSQLite, "c1", field))
		if err != nil || string(got) != value {
			t.Errorf("the dry run disturbed %s: %q %v", field, got, err)
		}
	}

	// The real thing.
	result, err := secrets.Migrate(t.Context(), db.DB, sqlite, vault, secrets.BackendVault, false, os.Stderr)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if result.Moved != len(want) || result.Failed != 0 {
		t.Fatalf("migrate reported %+v", result)
	}

	// Every reference now names the new backend and resolves through it.
	for column, field := range map[string]string{
		"username_ref": "username", "password_ref": "password", "totp_seed_ref": "totp_seed",
	} {
		var raw string
		if err := db.QueryRowContext(t.Context(),
			"SELECT "+column+" FROM credentials WHERE id = 'c1'").Scan(&raw); err != nil {
			t.Fatalf("reading %s: %v", column, err)
		}
		parsed, err := secrets.ParseRef(raw)
		if err != nil {
			t.Fatalf("the stored reference is unreadable: %v", err)
		}
		if parsed.Backend != secrets.BackendVault {
			t.Errorf("%s still names %s", column, parsed.Backend)
		}

		got, err := vault.Get(t.Context(), parsed)
		if err != nil {
			t.Fatalf("reading %s from the vault: %v", field, err)
		}
		if string(got) != want[field] {
			t.Errorf("%s = %q, want %q", field, got, want[field])
		}
	}

	// The old copies are gone: a migration that leaves the secret in both places has
	// widened the exposure rather than moved it.
	for field := range want {
		if _, err := sqlite.Get(t.Context(), ref(secrets.BackendSQLite, "c1", field)); err == nil {
			t.Errorf("%s is still readable from the local store after migration", field)
		}
	}

	// And back again, because a one-way migration is a trap.
	back, err := secrets.Migrate(t.Context(), db.DB, vault, sqlite, secrets.BackendSQLite, false, os.Stderr)
	if err != nil {
		t.Fatalf("migrating back: %v", err)
	}
	if back.Moved != len(want) {
		t.Errorf("migrating back reported %+v", back)
	}
	for field, value := range want {
		got, err := sqlite.Get(t.Context(), ref(secrets.BackendSQLite, "c1", field))
		if err != nil || string(got) != value {
			t.Errorf("after returning, %s = %q (%v), want %q", field, got, err, value)
		}
	}
}

func ref(backend, path, field string) secrets.Ref {
	return secrets.Ref{Backend: backend, Path: path, Field: field}
}

func newDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating the schema: %v", err)
	}
	return db
}

func newSQLiteStore(t *testing.T, db *store.DB) *sqlitestore.Store {
	t.Helper()
	key := make([]byte, local.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	provider, err := local.NewFromKey(key)
	if err != nil {
		t.Fatalf("NewFromKey: %v", err)
	}
	return sqlitestore.New(db.DB, crypto.NewEnvelope(provider, rand.Reader), clock.System())
}

func addCredential(t *testing.T, db *store.DB, id string, fields map[string]string, into secrets.SecretStore) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)

	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO credentials (id, label, host_pattern, username_ref, password_ref, totp_seed_ref,
		                         allowed_group, created_by, created_at, updated_by, updated_at)
		VALUES (?, 'App', 'app.intern', ?, ?, ?, 'it-admins', 'admin', ?, 'admin', ?)`,
		id,
		"falh+sqlite://"+id+"#username",
		"falh+sqlite://"+id+"#password",
		"falh+sqlite://"+id+"#totp_seed",
		now, now); err != nil {
		t.Fatalf("adding the credential: %v", err)
	}

	for field, value := range fields {
		if _, err := into.Put(t.Context(), ref(secrets.BackendSQLite, id, field), []byte(value)); err != nil {
			t.Fatalf("storing %s: %v", field, err)
		}
	}
}
