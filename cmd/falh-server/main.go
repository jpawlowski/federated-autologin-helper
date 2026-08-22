// Command falh-server is the FALH backend: OIDC-authenticated credential broker,
// administration interface and API for the browser extension.
//
// See docs/en/development/architecture.md for the overall design.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jpawlowski/federated-autologin-helper/internal/app"
	"github.com/jpawlowski/federated-autologin-helper/internal/config"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

// version is set at build time via -ldflags.
var version = "dev"

func init() { app.Version = version }

func main() {
	// os.Exit skips deferred calls, so the signal handler is released explicitly on both
	// paths rather than deferred.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)

	err := run(ctx, os.Args[1:], os.Stdout)
	stop()

	if err != nil {
		fmt.Fprintf(os.Stderr, "falh-server: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out *os.File) error {
	command := "serve"
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}

	switch command {
	case "version", "--version", "-v":
		fmt.Fprintln(out, version)
		return nil

	case "help", "--help", "-h":
		usage(out)
		return nil

	case "serve":
		return withApp(ctx, func(a *app.App) error { return a.Serve(ctx) })

	case "migrate":
		return withApp(ctx, func(a *app.App) error {
			fmt.Fprintf(out, "database at %s is up to date\n", a.Config.DatabasePath)
			return nil
		})

	case "backup":
		return backup(ctx, args, out)

	case "maintain":
		dryRun := false
		for _, arg := range args {
			if arg == "--dry-run" {
				dryRun = true
			}
		}
		return withApp(ctx, func(a *app.App) error { return a.Maintain(ctx, dryRun, out) })

	case "breakglass":
		return breakGlassCommand(ctx, args, out)

	case "user":
		return userCommand(ctx, args, out)

	case "secrets":
		return secretsCommand(ctx, args, out)

	case "key":
		return keyCommand(ctx, args, out)

	default:
		usage(os.Stderr)
		return fmt.Errorf("unknown command %q", command)
	}
}

func usage(out *os.File) {
	fmt.Fprint(out, `falh-server — password-based SSO for legacy web applications

Usage:
  falh-server [command]

Commands:
  serve                    Run the server (default)
  migrate                  Apply pending database migrations and exit
  backup --to <path>       Write a consistent copy of the database
  breakglass enrol --name "..." [--email ...]
                           Create the first owner and print a passkey registration link
  maintain [--dry-run]     Run retention, sweeps and the incremental vacuum now
  user export --sub <id>   Write everything held about one person as JSON
  user erase --sub <id>    Remove personal records; pseudonymise the audit trail
  user purge --sub <id> --reason "..."
                           Also remove the audit rows. Owner-only and recorded.
  secrets verify           Resolve every stored reference and report failures
  secrets migrate --to <backend> [--dry-run]
                           Move every stored secret to another backend
  secrets gc [--dry-run]   Remove secret blobs no credential refers to
  key rotate               Rewrap every data key under the current key
  version                  Print the version

Configuration is read from the environment; see docs/en/reference/configuration.md.
`)
}

func withApp(ctx context.Context, fn func(*app.App) error) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	a, err := app.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = a.Close() }()
	return fn(a)
}

func backup(ctx context.Context, args []string, out *os.File) error {
	var path string
	for i := 0; i < len(args); i++ {
		if args[i] == "--to" && i+1 < len(args) {
			path = args[i+1]
		}
	}
	if path == "" {
		return errors.New("backup requires --to <path>")
	}

	return withApp(ctx, func(a *app.App) error {
		if err := a.DB.BackupTo(ctx, path); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s\n", path)
		fmt.Fprintln(out, "the key encryption key is NOT part of this backup; store it separately or the copy is unusable")
		return nil
	})
}

func secretsCommand(ctx context.Context, args []string, out *os.File) error {
	if len(args) == 0 {
		return errors.New("secrets requires a subcommand: verify or gc")
	}

	switch args[0] {
	case "verify":
		return withApp(ctx, func(a *app.App) error {
			checked, failed, err := verifySecrets(ctx, a)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "checked %d reference(s), %d unreadable\n", checked, failed)
			if failed > 0 {
				return fmt.Errorf("%d reference(s) could not be resolved", failed)
			}
			return nil
		})

	case "migrate":
		target := flagValue(args, "--to")
		if target == "" {
			return errors.New("secrets migrate requires --to <backend>")
		}
		dryRun := hasFlag(args, "--dry-run")

		return withApp(ctx, func(a *app.App) error {
			destination, err := a.SecretStoreFor(target)
			if err != nil {
				return err
			}
			if err := destination.Health(ctx); err != nil {
				return fmt.Errorf("the destination backend is not usable: %w", err)
			}

			result, err := secrets.Migrate(ctx, a.DB.DB, a.Secrets, destination, target, dryRun, out)
			if result != nil {
				verb := "moved"
				if dryRun {
					verb = "would move"
				}
				fmt.Fprintf(out, "examined %d reference(s): %s %d, already there %d, failed %d\n",
					result.Examined, verb, result.Moved, result.Skipped, result.Failed)
			}
			if err != nil {
				return err
			}
			if !dryRun && result.Moved > 0 {
				fmt.Fprintf(out, "\nSet FALH_SECRET_STORE=%s and restart, then run `secrets verify`.\n", target)
			}
			return nil
		})

	case "gc":
		dryRun := len(args) > 1 && args[1] == "--dry-run"
		return withApp(ctx, func(a *app.App) error {
			if a.SQLiteStore == nil {
				return errors.New("secrets gc applies to the sqlite backend only")
			}
			orphans, err := a.SQLiteStore.GarbageCollect(ctx, dryRun)
			if err != nil {
				return err
			}
			verb := "removed"
			if dryRun {
				verb = "would remove"
			}
			fmt.Fprintf(out, "%s %d orphaned blob(s)\n", verb, len(orphans))
			for _, id := range orphans {
				fmt.Fprintf(out, "  %s\n", id)
			}
			return nil
		})

	default:
		return fmt.Errorf("unknown secrets subcommand %q", args[0])
	}
}

func keyCommand(ctx context.Context, args []string, out *os.File) error {
	if len(args) == 0 || args[0] != "rotate" {
		return errors.New("key requires the subcommand: rotate")
	}

	return withApp(ctx, func(a *app.App) error {
		if a.SQLiteStore == nil {
			return errors.New("key rotate applies to the sqlite backend only")
		}
		count, err := a.SQLiteStore.Rewrap(ctx)
		if err != nil {
			return err
		}
		// Rewrapping touches data keys only. Re-encrypting every secret would turn a
		// routine key change into a migration.
		fmt.Fprintf(out, "rewrapped %d data key(s); ciphertext untouched\n", count)
		return nil
	})
}
