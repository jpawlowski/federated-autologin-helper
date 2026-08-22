package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/admin"
	"github.com/jpawlowski/federated-autologin-helper/internal/api"
	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
)

// Serve runs the HTTP server until the context is cancelled.
func (a *App) Serve(ctx context.Context) error {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	// Readiness reflects the secret backend as well as the database. A reachable
	// database with an unusable backend is not a deployment that can serve anything.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := a.Secrets.Health(r.Context()); err != nil {
			a.Metrics.SetBackendHealthy(false)
			a.Counters.BackendErrors.Add(1)
			http.Error(w, "secret backend unavailable", http.StatusServiceUnavailable)
			return
		}
		a.Metrics.SetBackendHealthy(true)
		if err := a.DB.PingContext(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})

	// The metrics carry no personal reference: labels name configuration, never a
	// person, so scraping this cannot become a way to watch somebody.
	mux.Handle("GET /metrics", a.Metrics.Handler())

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusSeeOther)
	})

	templates, err := admin.ParseTemplates(a.Catalogue)
	if err != nil {
		return err
	}

	adminServer, err := admin.New(admin.Deps{
		DB:                a.DB.DB,
		Logger:            a.Logger,
		Source:            a.Source,
		Catalogue:         a.Catalogue,
		Templates:         templates,
		Sessions:          a.Sessions,
		Principals:        a.Principals,
		BreakGlass:        a.BreakGlass,
		Recorder:          a.Recorder,
		Provider:          a.Provider,
		Secrets:           a.Secrets,
		Resolver:          a.Resolver,
		AllowReveal:       a.Config.AdminAllowReveal,
		Enrol:             a.Enrol,
		PublicURL:         a.Config.PublicURL,
		OrganisationLabel: a.Config.OrganisationLabel,
		ChromeExtensionID: a.Config.ExtensionIDChrome,
		CookieSecure:      strings.HasPrefix(a.Config.PublicURL, "https://"),
		SecretStoreName:   a.Config.SecretStore,
		KeyProviderName:   a.Config.KeyProvider,
		DatabasePath:      a.Config.DatabasePath,
	})
	if err != nil {
		return err
	}
	if err := adminServer.Routes(mux); err != nil {
		return err
	}

	apiServer := api.New(api.Deps{
		DB:             a.DB.DB,
		Logger:         a.Logger,
		Source:         a.Source,
		Sessions:       a.ExtSessions,
		Principals:     a.Principals,
		Resolver:       a.Vault,
		Recorder:       a.Recorder,
		DPoP:           a.DPoP,
		Provider:       a.Provider,
		ClientIP:       a.Resolver,
		RateLimiter:    a.RateLimiter,
		AllowedOrigins: a.Config.ExtensionOrigins,
		PublicURL:      a.Config.PublicURL,
	})
	apiServer.Routes(mux)

	if err := a.MountProxies(ctx, mux); err != nil {
		return err
	}

	handler := httpx.Chain(mux,
		httpx.Recover(a.Logger),
		httpx.SecurityHeaders,
		httpx.LogRequests(a.Logger, a.Resolver),
	)

	server := &http.Server{
		Addr:    a.Config.Addr,
		Handler: handler,
		// Generous but finite: a request that has not finished in a minute is not
		// going to.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if below, count, err := a.BreakGlass.BelowFloor(ctx); err == nil && a.BreakGlass.Enabled() && below {
		a.Logger.Warn("fewer than two owners can sign in locally; a single lost security key would lock this deployment out",
			"owners_with_passkey", count)
	}

	// Retention and the vacuum run nightly, jittered so a fleet does not all start at
	// the same instant.
	a.StartMaintenance(ctx)
	a.StartDiscovery(ctx)

	errs := make(chan error, 1)
	go func() {
		a.Logger.Info("listening", "addr", a.Config.Addr, "public_url", a.Config.PublicURL)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs <- err
		}
		close(errs)
	}()

	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		a.Logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutting down: %w", err)
		}
		return nil
	}
}
