// Package app wires the pieces together: configuration into storage, storage and a key
// provider into a secret store, and so on. Keeping the wiring in one place means the
// dependency order is visible rather than implied.
package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/breakglass"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/config"
	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/dpop"
	"github.com/jpawlowski/federated-autologin-helper/internal/enrol"
	"github.com/jpawlowski/federated-autologin-helper/internal/extsession"
	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
	"github.com/jpawlowski/federated-autologin-helper/internal/i18n"
	"github.com/jpawlowski/federated-autologin-helper/internal/logging"
	"github.com/jpawlowski/federated-autologin-helper/internal/metrics"
	"github.com/jpawlowski/federated-autologin-helper/internal/oidc"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/proxy"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/bitwardenstore"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/discovery"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/transit"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/onepasswordstore"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/sqlitestore"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/vaultstore"
	"github.com/jpawlowski/federated-autologin-helper/internal/session"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// Version is set from the build and reported in metrics and on the overview.
var Version = "dev"

// EnrolmentWindow is how long a break-glass registration link stays usable, surfaced
// here so the command line can say so without importing the package.
const EnrolmentWindow = 15 * time.Minute

// App holds the assembled runtime.
type App struct {
	Config *config.Config
	Logger *slog.Logger
	DB     *store.DB
	Source clock.Source

	Catalogue  *i18n.Catalogue
	Sessions   *session.Manager
	Principals *principal.Store
	BreakGlass *breakglass.Service
	Recorder   *audit.Recorder
	Provider   *oidc.Provider
	Resolver   *httpx.ClientIPResolver

	proxies     []*proxy.Proxy
	Metrics     *metrics.Exporter
	Counters    *metrics.Counters
	ExtSessions *extsession.Manager
	DPoP        *dpop.Verifier
	Vault       *vault.Resolver
	RateLimiter *httpx.RateLimiter

	// Secrets is the configured backend. SQLiteStore is set only when that backend is
	// in use; rotation and garbage collection are specific to it.
	Secrets     secrets.SecretStore
	SQLiteStore *sqlitestore.Store

	// Discoverable is set only for the password manager backends, which are the ones
	// that can enumerate what they hold.
	Discoverable secrets.DiscoverableStore
	Discovery    *discovery.Service
	Enrol        *enrol.Service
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

	if err := app.openSecretStore(); err != nil {
		_ = db.Close()
		return nil, err
	}

	if err := app.openIdentity(ctx); err != nil {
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

	if app.Discoverable != nil {
		app.Discovery = discovery.NewService(app.DB.DB, src.Clock, cfg.SecretStore)
	}

	if err := app.openAPI(); err != nil {
		_ = db.Close()
		return nil, err
	}

	return app, nil
}

// openIdentity wires everything to do with who someone is: roles, sessions, the identity
// provider and the local sign-in path.
func (a *App) openIdentity(ctx context.Context) error {
	catalogue, err := i18n.Load()
	if err != nil {
		return err
	}
	a.Catalogue = catalogue

	resolver, err := httpx.NewClientIPResolver(a.Config.TrustedProxies)
	if err != nil {
		return err
	}
	a.Resolver = resolver

	mapping := principal.RoleMapping{
		Owner:             a.Config.RoleOwnerGroups,
		Admin:             a.Config.RoleAdminGroups,
		CredentialManager: a.Config.RoleCredMgrGroups,
		Auditor:           a.Config.RoleAuditorGroups,
	}
	if err := mapping.Validate(); err != nil {
		return err
	}

	linking, err := config.ParseLinking(a.Config.IdentityLinking)
	if err != nil {
		return err
	}

	a.Principals = principal.NewStore(a.DB.DB, a.Source, mapping, principal.LinkingMode(linking))
	a.Sessions = session.NewManager(a.DB.DB, a.Source, session.Options{
		Secure: strings.HasPrefix(a.Config.PublicURL, "https://"),
	})
	a.Recorder = audit.NewRecorder(a.DB.DB, a.Source.Clock, audit.IPMode(a.Config.AuditStoreIP))

	relyingParty := ""
	if a.Config.PublicURL != "" {
		if u, err := url.Parse(a.Config.PublicURL); err == nil {
			relyingParty = u.Hostname()
		}
	}
	bg, err := breakglass.New(a.DB.DB, a.Source, a.Principals, breakglass.Options{
		Enabled:            a.Config.BreakGlassEnabled,
		RelyingPartyID:     relyingParty,
		Origins:            []string{a.Config.PublicURL},
		AllowedAAGUIDs:     a.Config.BreakGlassAllowedAAGUIDs,
		AllowedSourceCIDRs: a.Config.BreakGlassAllowedCIDRs,
		RoleSnapshotMaxAge: a.Config.BreakGlassRoleMaxAge,
		FourEyes:           a.Config.BreakGlassFourEyes,
	})
	if err != nil {
		return err
	}
	a.BreakGlass = bg

	// The identity provider is optional at startup so that the database commands work
	// on a deployment whose provider is currently unreachable — which is precisely the
	// situation break-glass exists for.
	if a.Config.OIDCIssuer == "" {
		a.Logger.Warn("no identity provider configured; only break-glass sign-in will work")
		return nil
	}

	settings, err := a.oidcSettings()
	if err != nil {
		return err
	}
	provider, err := oidc.Discover(ctx, settings)
	if err != nil {
		a.Logger.Error("could not reach the identity provider", "issuer", a.Config.OIDCIssuer, "error", err)
		return err
	}
	a.Provider = provider
	a.Logger.Info("identity provider ready",
		"issuer", provider.Metadata().Issuer,
		"groups_claim", settings.GroupsClaim,
		"groups_shape", settings.GroupsShape,
		"backchannel_logout", provider.Metadata().BackchannelLogoutSupported,
		"pushed_authorization", provider.Metadata().PushedAuthorizationRequestEndpoint != "")
	return nil
}

func (a *App) oidcSettings() (oidc.Settings, error) {
	preset, err := oidc.LookupPreset(a.Config.IdPPreset)
	if err != nil {
		return oidc.Settings{}, err
	}

	claim := a.Config.OIDCGroupsClaim
	rawShape := a.Config.OIDCGroupsShape
	if preset.Name != "" {
		// The preset fills what the operator did not set, and never overrides what
		// they did.
		if claim == "groups" {
			claim = preset.GroupsClaim
		}
		if rawShape == "string_array" {
			rawShape = string(preset.GroupsShape)
		}
		for _, note := range preset.Notes {
			a.Logger.Info("identity provider note", "provider", preset.Name, "note", note)
		}
	}

	shape, err := oidc.ParseShape(rawShape)
	if err != nil {
		return oidc.Settings{}, err
	}

	return oidc.Settings{
		IssuerURL:         a.Config.OIDCIssuer,
		AdminClientID:     a.Config.OIDCAdminClientID,
		AdminClientSecret: a.Config.OIDCAdminClientSecret,
		ExtensionClientID: a.Config.OIDCExtClientID,
		ExtensionAudience: a.Config.OIDCExtAudience,
		AcceptedIssuers:   a.Config.OIDCAcceptIssuers,
		GroupsClaim:       claim,
		GroupsShape:       shape,
		AdminStrength: oidc.StrengthRequirement{
			AcceptedACR: a.Config.AdminRequireACR,
			RequiredAMR: a.Config.AdminRequireAMR,
		},
		AdminMaxAge: a.Config.AdminMaxAge,
		RedirectURL: strings.TrimRight(a.Config.PublicURL, "/") + "/admin/callback",
	}, nil
}

// openAPI wires the pieces the extension talks to. It runs after the secret store,
// because credential release needs it.
func (a *App) openAPI() error {
	sessions, err := extsession.NewManager(a.DB.DB, a.Source, extsession.Options{})
	if err != nil {
		return err
	}
	a.ExtSessions = sessions
	a.DPoP = dpop.NewVerifier(a.Source.Clock, time.Minute)
	a.Vault = vault.NewResolver(a.DB.DB, a.Secrets, a.Source.Clock)

	// Generous for ordinary use, tight enough that scripted extraction is slow and
	// noisy. Crossing the alert threshold repeatedly is itself recorded.
	a.RateLimiter = httpx.NewRateLimiter(a.Source.Clock, 60, time.Second, 20)

	a.Enrol = enrol.NewService(a.DB.DB, a.Source, a.Vault)

	a.Counters = &metrics.Counters{}
	a.Metrics = metrics.NewExporter(a.DB.DB, a.Counters, a.Config.DatabasePath, Version, a.Config.SecretStore)
	return nil
}

func (a *App) openSecretStore() error {
	switch a.Config.SecretStore {
	case "sqlite":
		provider, err := a.openKeyProvider()
		if err != nil {
			return err
		}
		s := sqlitestore.New(a.DB.DB, crypto.NewEnvelope(provider, a.Source.Rand), a.Source)
		a.SQLiteStore, a.Secrets = s, s
		return nil

	case "vault", "openbao":
		store, err := vaultstore.New(vaultstore.Config{
			Address:   a.Config.VaultAddress,
			Mount:     a.Config.VaultMount,
			Prefix:    a.Config.VaultPrefix,
			Token:     a.Config.VaultToken,
			Namespace: a.Config.VaultNamespace,
		})
		if err != nil {
			return err
		}
		a.Secrets = store
		return nil

	case "bitwarden":
		store, err := bitwardenstore.New(bitwardenstore.Config{
			Address:      a.Config.BitwardenAddress,
			Organisation: a.Config.BitwardenOrganisation,
			Collection:   a.Config.BitwardenCollection,
		})
		if err != nil {
			return err
		}
		a.Secrets, a.Discoverable = store, store
		return nil

	case "onepassword":
		store, err := onepasswordstore.New(onepasswordstore.Config{
			Address: a.Config.OnePasswordAddress,
			Token:   a.Config.OnePasswordToken,
			VaultID: a.Config.OnePasswordVault,
		})
		if err != nil {
			return err
		}
		a.Secrets, a.Discoverable = store, store
		return nil

	default:
		// Azure Key Vault and AWS Secrets Manager are the remaining drivers. Failing
		// clearly beats starting with a backend that silently stores nothing.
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
	case "vault-transit", "openbao-transit":
		return transit.New(transit.Config{
			Address:   a.Config.VaultAddress,
			Mount:     a.Config.TransitMount,
			KeyName:   a.Config.TransitKeyName,
			Token:     a.Config.VaultToken,
			Namespace: a.Config.VaultNamespace,
		})

	default:
		return nil, fmt.Errorf("key provider %q is not implemented yet", a.Config.KeyProvider)
	}
}

// SecretStoreFor builds a store for a named backend, used by the migration command to
// open the destination alongside the one in use.
func (a *App) SecretStoreFor(name string) (secrets.SecretStore, error) {
	switch name {
	case "sqlite":
		provider, err := a.openKeyProvider()
		if err != nil {
			return nil, err
		}
		return sqlitestore.New(a.DB.DB, crypto.NewEnvelope(provider, a.Source.Rand), a.Source), nil

	case "vault", "openbao":
		return vaultstore.New(vaultstore.Config{
			Address:   a.Config.VaultAddress,
			Mount:     a.Config.VaultMount,
			Prefix:    a.Config.VaultPrefix,
			Token:     a.Config.VaultToken,
			Namespace: a.Config.VaultNamespace,
		})

	default:
		return nil, fmt.Errorf("secret backend %q is not implemented yet", name)
	}
}

// Close releases resources.
func (a *App) Close() error {
	if a.DB == nil {
		return nil
	}
	return a.DB.Close()
}
