package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

func TestOpen_SetsIncrementalAutoVacuumOnCreation(t *testing.T) {
	t.Parallel()

	db := openFile(t)

	mode, err := db.AutoVacuum(t.Context())
	if err != nil {
		t.Fatalf("AutoVacuum: %v", err)
	}
	// 2 is INCREMENTAL. Without it DELETE never returns space to the filesystem, and
	// the setting cannot be changed later without a full VACUUM.
	if mode != 2 {
		t.Fatalf("auto_vacuum = %d, want 2 (incremental)", mode)
	}
}

// Reopening must not disturb an existing database, and must report it as not fresh so
// creation-only pragmas are skipped.
func TestOpen_ReportsAnExistingDatabaseAsNotFresh(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "falh.db")

	first, err := store.Open(t.Context(), store.Options{Path: path})
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if !first.FreshlyCreated {
		t.Error("a new database must be reported as freshly created")
	}
	if _, err := first.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second, err := store.Open(t.Context(), store.Options{Path: path})
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer func() { _ = second.Close() }()

	if second.FreshlyCreated {
		t.Error("an existing database must not be reported as freshly created")
	}
	if mode, err := second.AutoVacuum(t.Context()); err != nil || mode != 2 {
		t.Errorf("auto_vacuum after reopen = %d (err %v), want 2", mode, err)
	}
}

func TestMigrate_IsIdempotent(t *testing.T) {
	t.Parallel()

	db := openFile(t)

	applied, err := db.Migrate(t.Context())
	if err != nil {
		t.Fatalf("first Migrate: %v", err)
	}
	if applied == 0 {
		t.Fatal("the first Migrate applied nothing")
	}

	again, err := db.Migrate(t.Context())
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if again != 0 {
		t.Errorf("the second Migrate applied %d migrations, want 0", again)
	}
}

func TestMigrate_EnforcesTheCredentialOwnershipRule(t *testing.T) {
	t.Parallel()

	db := openFile(t)
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	insert := `INSERT INTO credentials
		(id, label, host_pattern, username_ref, password_ref, allowed_group, allowed_user_sub,
		 created_by, created_at, updated_by, updated_at)
		VALUES (?, 'x', 'app.intern', 'falh+sqlite://u', 'falh+sqlite://p', ?, ?, 'admin', '', 'admin', '')`

	// A credential belongs either to a group or to one person. Both, or neither, would
	// make the entitlement rule ambiguous at exactly the point where it decides who may
	// read a password.
	if _, err := db.ExecContext(t.Context(), insert, "both", "grp", "sub"); err == nil {
		t.Error("a credential with both a group and a subject was accepted")
	}
	if _, err := db.ExecContext(t.Context(), insert, "neither", nil, nil); err == nil {
		t.Error("a credential with neither a group nor a subject was accepted")
	}
	if _, err := db.ExecContext(t.Context(), insert, "group-only", "grp", nil); err != nil {
		t.Errorf("a group credential was rejected: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), insert, "user-only", nil, "sub"); err != nil {
		t.Errorf("a personal credential was rejected: %v", err)
	}
}

func TestBackupTo_ProducesAReadableCopy(t *testing.T) {
	t.Parallel()

	db := openFile(t)
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	backup := filepath.Join(t.TempDir(), "backup", "falh.db")
	if err := db.BackupTo(t.Context(), backup); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}

	info, err := os.Stat(backup)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("the backup is empty")
	}

	restored, err := store.Open(t.Context(), store.Options{Path: backup})
	if err != nil {
		t.Fatalf("opening the backup: %v", err)
	}
	defer func() { _ = restored.Close() }()

	applied, err := restored.Migrate(t.Context())
	if err != nil {
		t.Fatalf("Migrate on the restored copy: %v", err)
	}
	if applied != 0 {
		t.Errorf("the restored copy needed %d migrations; the schema did not survive", applied)
	}
}

// Overwriting a backup silently is how a good copy gets replaced by a broken one.
func TestBackupTo_MustNot_OverwriteAnExistingFile(t *testing.T) {
	t.Parallel()

	db := openFile(t)
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	path := filepath.Join(t.TempDir(), "falh.db")
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatalf("writing the existing file: %v", err)
	}
	if err := db.BackupTo(t.Context(), path); err == nil {
		t.Fatal("BackupTo overwrote an existing file")
	}
}

func TestIncrementalVacuum_RejectsNonPositivePageCounts(t *testing.T) {
	t.Parallel()

	db := openFile(t)
	if err := db.IncrementalVacuum(t.Context(), 0); err == nil {
		t.Error("IncrementalVacuum accepted a page count of zero")
	}
}

func openFile(t *testing.T) *store.DB {
	t.Helper()

	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
