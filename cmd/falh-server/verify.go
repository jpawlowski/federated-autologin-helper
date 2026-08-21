package main

import (
	"context"
	"fmt"
	"os"

	"github.com/jpawlowski/federated-autologin-helper/internal/app"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

// verifySecrets resolves every reference recorded against a credential. It is the check
// that turns "switchable later" and "we have a backup" from claims into facts.
//
// It deliberately reads each secret rather than probing for existence: a reference that
// exists but cannot be decrypted — a rotated key, a partial migration — is exactly the
// failure this is meant to surface.
func verifySecrets(ctx context.Context, a *app.App) (checked, failed int, err error) {
	rows, err := a.DB.QueryContext(ctx, `
		SELECT id, username_ref, password_ref, totp_seed_ref FROM credentials ORDER BY id`)
	if err != nil {
		return 0, 0, fmt.Errorf("listing credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var id, username, password string
		var totp *string
		if err := rows.Scan(&id, &username, &password, &totp); err != nil {
			return checked, failed, fmt.Errorf("reading credential: %w", err)
		}

		refs := []string{username, password}
		if totp != nil && *totp != "" {
			refs = append(refs, *totp)
		}

		for _, raw := range refs {
			checked++
			if err := resolve(ctx, a, raw); err != nil {
				failed++
				fmt.Fprintf(os.Stderr, "  credential %s: %v\n", id, err)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return checked, failed, fmt.Errorf("listing credentials: %w", err)
	}
	return checked, failed, nil
}

func resolve(ctx context.Context, a *app.App, raw string) error {
	ref, err := secrets.ParseRef(raw)
	if err != nil {
		return err
	}
	value, err := a.Secrets.Get(ctx, ref)
	if err != nil {
		return fmt.Errorf("%s: %w", ref, err)
	}
	// The value is proof the reference resolves and is of no further interest. It is
	// overwritten rather than left for the garbage collector.
	for i := range value {
		value[i] = 0
	}
	return nil
}
