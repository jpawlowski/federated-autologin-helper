package secrets

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
)

// referenceColumns are the only columns a migration may write.
var referenceColumns = map[string]bool{
	"username_ref":  true,
	"password_ref":  true,
	"totp_seed_ref": true,
}

// MigrationResult reports what a migration did.
type MigrationResult struct {
	Examined int
	Moved    int
	Skipped  int
	Failed   int
}

// Migrate moves every secret a credential refers to from one backend to another.
//
// Without a working migration, "you can change backend later" is a claim with nothing
// behind it. This is why it exists as a first-class command rather than a runbook.
//
// It works one field at a time and updates the reference transactionally, so an
// interruption leaves a database that is half migrated but entirely readable — the
// self-describing references are what make that safe.
func Migrate(ctx context.Context, db *sql.DB, from, to SecretStore, target string, dryRun bool, log io.Writer) (*MigrationResult, error) {
	result := &MigrationResult{}

	rows, err := db.QueryContext(ctx, `
		SELECT id, username_ref, password_ref, COALESCE(totp_seed_ref, '')
		FROM credentials ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("secrets: listing credentials: %w", err)
	}

	type entry struct {
		id   string
		refs map[string]string
	}
	var all []entry

	for rows.Next() {
		var id, username, password, totp string
		if err := rows.Scan(&id, &username, &password, &totp); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("secrets: reading a credential: %w", err)
		}
		refs := map[string]string{"username_ref": username, "password_ref": password}
		if totp != "" {
			refs["totp_seed_ref"] = totp
		}
		all = append(all, entry{id: id, refs: refs})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("secrets: listing credentials: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("secrets: listing credentials: %w", err)
	}

	for _, credential := range all {
		for column, raw := range credential.refs {
			result.Examined++

			ref, err := ParseRef(raw)
			if err != nil {
				result.Failed++
				fmt.Fprintf(log, "  %s %s: unreadable reference %q: %v\n", credential.id, column, raw, err)
				continue
			}
			if ref.Backend == target {
				result.Skipped++
				continue
			}

			if dryRun {
				result.Moved++
				fmt.Fprintf(log, "  %s %s: would move %s -> %s\n", credential.id, column, ref.Backend, target)
				continue
			}

			if err := move(ctx, db, from, to, credential.id, column, ref, target); err != nil {
				result.Failed++
				fmt.Fprintf(log, "  %s %s: %v\n", credential.id, column, err)
				continue
			}
			result.Moved++
		}
	}

	if result.Failed > 0 {
		return result, fmt.Errorf("secrets: %d secret(s) could not be moved", result.Failed)
	}
	return result, nil
}

// move copies one secret and repoints the reference.
//
// Order matters: write to the destination, confirm it reads back, update the reference,
// and only then remove the source. An interruption at any point leaves a readable
// database, and at worst a copy in the old backend that the sweep will collect.
func move(ctx context.Context, db *sql.DB, from, to SecretStore, credentialID, column string, ref Ref, target string) error {
	plaintext, err := from.Get(ctx, ref)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("the source holds nothing at %s", ref)
		}
		return fmt.Errorf("reading from the source: %w", err)
	}
	defer zero(plaintext)

	destination := Ref{Backend: target, Path: ref.Path, Field: ref.Field}
	written, err := to.Put(ctx, destination, plaintext)
	if err != nil {
		return fmt.Errorf("writing to the destination: %w", err)
	}

	// Confirmed before the reference moves, so a destination that silently accepted and
	// dropped the value cannot cost us the secret.
	check, err := to.Get(ctx, written)
	if err != nil {
		return fmt.Errorf("the destination did not return what was written: %w", err)
	}
	if string(check) != string(plaintext) {
		zero(check)
		return errors.New("the destination returned a different value than was written")
	}
	zero(check)

	// The column comes from a fixed set inside this package, but interpolating any name
	// into SQL deserves an explicit gate rather than an assumption about the caller.
	if !referenceColumns[column] {
		return fmt.Errorf("refusing to update the unexpected column %q", column)
	}
	// The column is gated by referenceColumns above; the value is still a parameter.
	query := "UPDATE credentials SET " + column + " = ? WHERE id = ?" //nolint:gosec // column gated above
	if _, err := db.ExecContext(ctx, query, written.String(), credentialID); err != nil {
		return fmt.Errorf("updating the reference: %w", err)
	}

	// Only now. A failure here leaves a stale copy behind, which the garbage collector
	// removes; failing earlier would have left a reference pointing at nothing.
	if err := from.Delete(ctx, ref); err != nil {
		return fmt.Errorf("the secret moved but the old copy could not be removed: %w", err)
	}
	return nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
