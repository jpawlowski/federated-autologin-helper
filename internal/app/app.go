// Package app wires the pieces together: configuration into storage, storage and a key
// provider into a secret store, and so on. Keeping the wiring in one place means the
// dependency order is visible rather than implied.
package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/config"
	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/logging"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/sqlitestore"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

// App holds the assembled runtime.
type App struct {
	Config *config.Config
	Logger *slog.Logger
	DB     *store.DB
	Source clock.Source

	// Secrets is the configured backend. SQLiteStore is set only when that backend is
	// in use; rotation and garbage collection are specific to it.
	Secrets     secrets.SecretStore
	SQLiteStore *sqlitestore.Store
}

// Open assembles everything from configuration and runs migrations.
func Open(ctx context.Context, cfg *config.Config) (*App, error) {
	logger, err := logging.New(os.Stderr, cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return nil, err
	}

	db, err := store.Open(ctx, store.Options{Path: cfg.DatabasePath, BusyTimeoutMS: cfg.BusyTimeoutMS})
	if err != nil {
		return nil, err
	}

	applied, err := db.Migrate(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if applied > 0 {
		logger.Info("applied database migrations", "count", applied)
	}

	src := clock.System()
	app := &App{Config: cfg, Logger: logger, DB: db, Source: src}

	if err := app.openSecretStore(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}

	// Confirming the backend works at startup turns a misconfigured key into an
	// immediate, explicit failure instead of an unexplained error during a sign-in
	// hours later.
	if err := app.Secrets.Health(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("secret backend is not usable: %w", err)
	}
	if app.SQLiteStore != nil {
		if err := app.SQLiteStore.VerifyKey(ctx); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	return app, nil
}

func (a *App) openSecretStore(ctx context.Context) error {
	switch a.Config.SecretStore {
	case "sqlite":
		provider, err := a.openKeyProvider()
		if err != nil {
			return err
		}
		s := sqlitestore.New(a.DB.DB, crypto.NewEnvelope(provider, a.Source.Rand), a.Source)
		a.SQLiteStore, a.Secrets = s, s
		return nil

	default:
		// The drivers arrive in later phases. Failing clearly beats starting with a
		// backend that silently stores nothing.
		return fmt.Errorf("secret backend %q is not implemented yet", a.Config.SecretStore)
	}
}

func (a *App) openKeyProvider() (crypto.KeyProvider, error) {
	switch a.Config.KeyProvider {
	case "local":
		return local.New(local.Config{
			MasterKeyBase64: a.Config.MasterKey,
			MasterKeyFile:   a.Config.MasterKeyFile,
			Passphrase:      a.Config.MasterPassphrase,
			PassphraseSalt:  a.Config.MasterPassphraseSalt,
		})
	default:
		return nil, fmt.Errorf("key provider %q is not implemented yet", a.Config.KeyProvider)
	}
}

// Close releases resources.
func (a *App) Close() error {
	if a.DB == nil {
		return nil
	}
	return a.DB.Close()
}
