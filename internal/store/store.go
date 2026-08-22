// Package store provides SQLite access, the embedded migration runner and backup.
//
// auto_vacuum is set at creation and cannot be changed afterwards without a full VACUUM,
// which is why it belongs here rather than in an operational task. See ADR 0004.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite" // pure Go driver: keeps the binary statically linked
)

// Options configures how the database file is opened.
type Options struct {
	// Path is the database file. The special value ":memory:" opens a private
	// in-memory database, which tests use.
	Path string

	// BusyTimeoutMS is how long a writer waits for a lock before failing.
	BusyTimeoutMS int
}

func (o Options) withDefaults() Options {
	if o.BusyTimeoutMS == 0 {
		o.BusyTimeoutMS = 5000
	}
	return o
}

// DB is the database handle plus what we know about how it was opened.
type DB struct {
	*sql.DB

	// FreshlyCreated reports whether Open created the file. Some settings can only be
	// applied to an empty database, so callers occasionally need to know.
	FreshlyCreated bool
}

// Open opens or creates the database and applies the pragmas that matter.
//
// auto_vacuum is set to INCREMENTAL, and it must be set before the first table is
// created: changing it afterwards requires a full VACUUM, which rewrites the whole file,
// needs roughly twice the disk space and takes an exclusive lock. Getting this wrong is
// only discovered months later, when deleting rows turns out not to shrink anything.
// See ADR 0004.
func Open(ctx context.Context, opts Options) (*DB, error) {
	opts = opts.withDefaults()
	if opts.Path == "" {
		return nil, errors.New("store: no database path configured")
	}

	inMemory := opts.Path == ":memory:"
	fresh := true

	if !inMemory {
		if err := os.MkdirAll(filepath.Dir(opts.Path), 0o700); err != nil {
			return nil, fmt.Errorf("store: creating data directory: %w", err)
		}
		if info, err := os.Stat(opts.Path); err == nil && info.Size() > 0 {
			fresh = false
		} else if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("store: checking database file: %w", err)
		}
	}

	handle, err := sql.Open("sqlite", dsn(opts, inMemory))
	if err != nil {
		return nil, fmt.Errorf("store: opening database: %w", err)
	}

	// SQLite tolerates exactly one writer. Allowing the pool to open several
	// connections buys nothing and produces lock contention that looks like a bug.
	handle.SetMaxOpenConns(1)

	db := &DB{DB: handle, FreshlyCreated: fresh}
	if err := db.applyPragmas(ctx, fresh); err != nil {
		_ = handle.Close()
		return nil, err
	}
	return db, nil
}

func dsn(opts Options, inMemory bool) string {
	path := opts.Path
	if inMemory {
		// A shared cache keeps the single pooled connection pointing at the same
		// in-memory database for the lifetime of the handle.
		path = ":memory:"
	}
	q := url.Values{}
	q.Set("_pragma", fmt.Sprintf("busy_timeout(%d)", opts.BusyTimeoutMS))
	return "file:" + path + "?" + q.Encode()
}

func (db *DB) applyPragmas(ctx context.Context, fresh bool) error {
	// auto_vacuum first, and only on an empty database: SQLite silently ignores the
	// change once a table exists, which is exactly how deployments end up with a file
	// that never shrinks.
	if fresh {
		if _, err := db.ExecContext(ctx, "PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
			return fmt.Errorf("store: setting auto_vacuum: %w", err)
		}
	}

	for _, pragma := range []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = NORMAL",
		"PRAGMA foreign_keys = ON",
		"PRAGMA wal_autocheckpoint = 1000",
	} {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			return fmt.Errorf("store: %s: %w", pragma, err)
		}
	}
	return nil
}

// AutoVacuum reports the mode the database was created with: 0 none, 1 full,
// 2 incremental. Operations use it to confirm the file can actually be shrunk.
func (db *DB) AutoVacuum(ctx context.Context) (int, error) {
	var mode int
	if err := db.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return 0, fmt.Errorf("store: reading auto_vacuum: %w", err)
	}
	return mode, nil
}

// IncrementalVacuum returns up to pages of free pages to the filesystem. Bounded on
// purpose: the nightly job must stay short rather than hold the database for a full
// rewrite.
func (db *DB) IncrementalVacuum(ctx context.Context, pages int) error {
	if pages <= 0 {
		return errors.New("store: page count must be positive")
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", pages)); err != nil {
		return fmt.Errorf("store: incremental vacuum: %w", err)
	}
	return nil
}

// Checkpoint truncates the write-ahead log. Without this the -wal file grows quietly
// alongside the database.
func (db *DB) Checkpoint(ctx context.Context) error {
	if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("store: wal checkpoint: %w", err)
	}
	return nil
}

// BackupTo writes a consistent copy while the database is in use.
//
// Copying the file with cp is not equivalent: with WAL active it captures a torn state.
func (db *DB) BackupTo(ctx context.Context, path string) error {
	if path == "" {
		return errors.New("store: no backup path given")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("store: creating backup directory: %w", err)
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("store: refusing to overwrite an existing backup at %s", path)
	}
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return fmt.Errorf("store: writing backup: %w", err)
	}
	return nil
}
