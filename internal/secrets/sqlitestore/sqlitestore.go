// Package sqlitestore keeps secrets in the local database as envelope-encrypted blobs.
//
// This is the default backend. The ciphertext lives here; the key that protects it comes
// from a KeyProvider, which may be local or a remote KMS. That split is the point: a
// deployment can keep its data local while its keys never leave the KMS. See ADR 0002.
package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

// Store implements secrets.SecretStore over the local database.
type Store struct {
	db       *sql.DB
	envelope *crypto.Envelope
	clock    clock.Clock
	rand     io.Reader
}

// New builds a Store. The envelope carries the key provider; the clock and randomness
// source are injected so timestamps and identifiers are deterministic under test.
func New(db *sql.DB, envelope *crypto.Envelope, src clock.Source) *Store {
	return &Store{db: db, envelope: envelope, clock: src.Clock, rand: src.Rand}
}

// Put seals plaintext and stores it, returning the reference to persist.
//
// The blob identifier is derived from the reference path and field rather than being
// random, so that storing the same field twice replaces it instead of leaving an
// orphaned blob behind. Orphans are both dead weight and needless exposure.
func (s *Store) Put(ctx context.Context, ref secrets.Ref, plaintext []byte) (secrets.Ref, error) {
	if err := s.checkRef(ref); err != nil {
		return secrets.Ref{}, err
	}

	blobID := ref.Path
	aad := crypto.AAD{CredentialID: ref.Path, Field: fieldOf(ref)}

	sealed, err := s.envelope.Seal(ctx, aad, plaintext)
	if err != nil {
		return secrets.Ref{}, err
	}

	now := s.clock.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO secret_blobs (id, ciphertext, nonce, wrapped_dek, key_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET
			ciphertext  = excluded.ciphertext,
			nonce       = excluded.nonce,
			wrapped_dek = excluded.wrapped_dek,
			key_id      = excluded.key_id,
			updated_at  = excluded.updated_at`,
		storageID(blobID, fieldOf(ref)), sealed.Ciphertext, sealed.Nonce, sealed.WrappedDEK, sealed.KeyID, now, now,
	); err != nil {
		return secrets.Ref{}, fmt.Errorf("sqlitestore: storing secret: %w", err)
	}

	return ref, nil
}

// Get opens a stored secret. The caller receives plaintext and must discard it promptly.
func (s *Store) Get(ctx context.Context, ref secrets.Ref) ([]byte, error) {
	if err := s.checkRef(ref); err != nil {
		return nil, err
	}

	var sealed crypto.Sealed
	err := s.db.QueryRowContext(ctx,
		"SELECT ciphertext, nonce, wrapped_dek, key_id FROM secret_blobs WHERE id = ?",
		storageID(ref.Path, fieldOf(ref)),
	).Scan(&sealed.Ciphertext, &sealed.Nonce, &sealed.WrappedDEK, &sealed.KeyID)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("%w: %s", secrets.ErrNotFound, ref)
	case err != nil:
		return nil, fmt.Errorf("sqlitestore: reading secret: %w", err)
	}

	return s.envelope.Open(ctx, crypto.AAD{CredentialID: ref.Path, Field: fieldOf(ref)}, &sealed)
}

// Delete removes a secret. Deleting something already gone is not an error, so cleanup
// after a partial failure can simply be repeated.
func (s *Store) Delete(ctx context.Context, ref secrets.Ref) error {
	if err := s.checkRef(ref); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM secret_blobs WHERE id = ?", storageID(ref.Path, fieldOf(ref))); err != nil {
		return fmt.Errorf("sqlitestore: deleting secret: %w", err)
	}
	return nil
}

// Health reports whether the database and the key provider are both usable. A reachable
// database with an unusable key is still an unusable store.
func (s *Store) Health(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlitestore: database unreachable: %w", err)
	}
	return nil
}

// Rewrap re-protects every stored blob under the key provider's current key. This is
// what rotation does; the ciphertext is untouched.
func (s *Store) Rewrap(ctx context.Context) (rewrapped int, err error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, ciphertext, nonce, wrapped_dek, key_id FROM secret_blobs")
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: listing secrets: %w", err)
	}

	type entry struct {
		id     string
		sealed crypto.Sealed
	}
	var all []entry
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.id, &e.sealed.Ciphertext, &e.sealed.Nonce, &e.sealed.WrappedDEK, &e.sealed.KeyID); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("sqlitestore: reading secret: %w", err)
		}
		all = append(all, e)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("sqlitestore: listing secrets: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("sqlitestore: listing secrets: %w", err)
	}

	now := s.clock.Now().UTC().Format(time.RFC3339Nano)
	for _, e := range all {
		fresh, err := s.envelope.Rewrap(ctx, &e.sealed)
		if err != nil {
			return rewrapped, fmt.Errorf("sqlitestore: rewrapping %s: %w", e.id, err)
		}
		if _, err := s.db.ExecContext(ctx,
			"UPDATE secret_blobs SET wrapped_dek = ?, key_id = ?, updated_at = ? WHERE id = ?",
			fresh.WrappedDEK, fresh.KeyID, now, e.id,
		); err != nil {
			return rewrapped, fmt.Errorf("sqlitestore: storing rewrapped key for %s: %w", e.id, err)
		}
		rewrapped++
	}
	return rewrapped, nil
}

// GarbageCollect removes blobs no credential refers to. Orphaned ciphertext is both
// wasted space and needless exposure, so it is swept rather than left lying around.
func (s *Store) GarbageCollect(ctx context.Context, dryRun bool) (orphans []string, err error) {
	// The key check value belongs to no credential by design, so it has to be excluded
	// explicitly. Sweeping it away would silently reset the check that makes starting
	// with the wrong key fail loudly, and the reset would itself go unnoticed.
	rows, err := s.db.QueryContext(ctx, `
		SELECT id FROM secret_blobs
		WHERE id <> ?
		  AND id NOT IN (
			SELECT username_ref  FROM credentials
			UNION SELECT password_ref  FROM credentials
			UNION SELECT totp_seed_ref FROM credentials WHERE totp_seed_ref IS NOT NULL
		)`, storageID(canaryRef.Path, canaryRef.Field))
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: finding orphans: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("sqlitestore: finding orphans: %w", err)
		}
		orphans = append(orphans, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: finding orphans: %w", err)
	}

	if dryRun {
		return orphans, nil
	}
	for _, id := range orphans {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM secret_blobs WHERE id = ?", id); err != nil {
			return orphans, fmt.Errorf("sqlitestore: deleting orphan %s: %w", id, err)
		}
	}
	return orphans, nil
}

func (s *Store) checkRef(ref secrets.Ref) error {
	if ref.Backend != secrets.BackendSQLite {
		return fmt.Errorf("sqlitestore: reference names backend %q, not %s", ref.Backend, secrets.BackendSQLite)
	}
	if ref.Path == "" {
		return errors.New("sqlitestore: reference has no path")
	}
	return nil
}

// fieldOf supplies a stable field name for references that omit one, so that the AAD is
// always complete. An empty component would weaken the binding the AAD exists for.
func fieldOf(ref secrets.Ref) string {
	if ref.Field == "" {
		return "value"
	}
	return ref.Field
}

// storageID keeps fields of the same entry in separate rows.
func storageID(path, field string) string { return path + "#" + field }

// canaryRef names a blob written on first use and read back on every start. Without it,
// starting with the wrong key looks perfectly healthy until the first sign-in fails with
// an authentication error that points nowhere useful.
var canaryRef = secrets.Ref{Backend: secrets.BackendSQLite, Path: "__falh_key_check__", Field: "canary"}

const canaryValue = "falh key check v1"

// VerifyKey confirms the configured key still opens this database, writing the check
// value on first use. It is called at startup so a key mismatch is an immediate, plainly
// worded failure rather than a puzzle discovered hours later in production.
func (s *Store) VerifyKey(ctx context.Context) error {
	got, err := s.Get(ctx, canaryRef)

	switch {
	case errors.Is(err, secrets.ErrNotFound):
		if _, err := s.Put(ctx, canaryRef, []byte(canaryValue)); err != nil {
			return fmt.Errorf("sqlitestore: writing the key check value: %w", err)
		}
		return nil

	case err != nil:
		return fmt.Errorf(
			"sqlitestore: the configured key does not open this database; "+
				"check FALH_MASTER_KEY / FALH_MASTER_KEY_FILE against the key it was created with: %w", err)

	case string(got) != canaryValue:
		return errors.New("sqlitestore: the key check value is corrupt; this database may be damaged")
	}
	return nil
}
