// Package metrics exposes operational counters in the Prometheus text format.
//
// Hand-written rather than pulled from a client library: the set is small, the format is
// stable, and the dependency would be larger than the code. What matters is which
// counters exist, not how they are rendered.
//
// Nothing here is derived from an individual. Credential and host labels name
// configuration, never a person, so scraping this cannot become a way to watch somebody.
package metrics

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"sync/atomic"

	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
)

// Counters are the in-process tallies.
type Counters struct {
	CredentialsReleased atomic.Int64
	CredentialsDenied   atomic.Int64
	SignInsSucceeded    atomic.Int64
	SignInsFailed       atomic.Int64
	SignInsUndetermined atomic.Int64
	BreakGlassSignIns   atomic.Int64
	RateLimited         atomic.Int64
	BackendErrors       atomic.Int64
	SecretCacheHits     atomic.Int64
	SecretCacheMisses   atomic.Int64
}

// Exporter renders the metrics.
type Exporter struct {
	db           *sql.DB
	counters     *Counters
	databasePath string
	version      string
	backendName  string

	// healthy reports the last observed state of the secret backend. An unreachable
	// backend is the failure most worth alerting on: sign-ins stop, and nothing else
	// looks wrong.
	backendHealthy atomic.Bool
}

// NewExporter builds one.
func NewExporter(db *sql.DB, counters *Counters, databasePath, version, backendName string) *Exporter {
	e := &Exporter{db: db, counters: counters, databasePath: databasePath, version: version, backendName: backendName}
	e.backendHealthy.Store(true)
	return e
}

// SetBackendHealthy records the latest backend state.
func (e *Exporter) SetBackendHealthy(ok bool) { e.backendHealthy.Store(ok) }

// Handler serves the metrics endpoint.
func (e *Exporter) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		e.write(r.Context(), w)
	})
}

func (e *Exporter) write(ctx context.Context, w http.ResponseWriter) {
	metric(w, "falh_build_info", "gauge", "Build information.",
		fmt.Sprintf(`falh_build_info{version=%q,secret_backend=%q} 1`, e.version, e.backendName))

	counter(w, "falh_credentials_released_total",
		"Credentials handed to an extension. This is the count of actual usage.",
		e.counters.CredentialsReleased.Load())
	counter(w, "falh_credentials_denied_total",
		"Credential requests refused, for any reason.",
		e.counters.CredentialsDenied.Load())

	counter(w, "falh_signins_succeeded_total",
		"Sign-ins the extension reported as successful.",
		e.counters.SignInsSucceeded.Load())
	counter(w, "falh_signins_failed_total",
		"Sign-ins the extension reported as failed.",
		e.counters.SignInsFailed.Load())
	counter(w, "falh_signins_undetermined_total",
		"Sign-ins where no outcome ever arrived. A secret was released and what followed is unknown.",
		e.counters.SignInsUndetermined.Load())

	counter(w, "falh_break_glass_signins_total",
		"Local sign-ins bypassing the identity provider. Any non-zero rate deserves attention.",
		e.counters.BreakGlassSignIns.Load())
	counter(w, "falh_rate_limited_total",
		"Requests refused by rate limiting.",
		e.counters.RateLimited.Load())
	counter(w, "falh_secret_backend_errors_total",
		"Failures reaching the secret backend.",
		e.counters.BackendErrors.Load())

	healthy := 0
	if e.backendHealthy.Load() {
		healthy = 1
	}
	metric(w, "falh_secret_backend_up", "gauge",
		"Whether the secret backend is reachable. Zero means sign-ins are failing.",
		fmt.Sprintf("falh_secret_backend_up %d", healthy))

	e.writeDatabaseMetrics(ctx, w)
	e.writeCredentialHealth(ctx, w)
}

func (e *Exporter) writeDatabaseMetrics(ctx context.Context, w http.ResponseWriter) {
	if info, err := os.Stat(e.databasePath); err == nil {
		metric(w, "falh_database_size_bytes", "gauge",
			"Size of the database file. Watch this against FALH_DB_MAX_SIZE_MB.",
			fmt.Sprintf("falh_database_size_bytes %d", info.Size()))
	}

	for table, help := range map[string]string{
		"audit_log":      "Rows in the raw audit stream.",
		"login_attempts": "Rows in the correlated usage view.",
		"credentials":    "Configured credentials.",
		"principals":     "People known to this deployment.",
		"ext_sessions":   "Extension sessions, including revoked ones not yet swept.",
	} {
		var n int64
		if err := e.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
			continue
		}
		metric(w, "falh_table_rows", "gauge", help,
			fmt.Sprintf("falh_table_rows{table=%q} %d", table, n))
	}
}

// writeCredentialHealth exposes the operational state of the vault.
//
// A paused credential means a stored secret has gone stale and somebody has to replace
// it. Left unnoticed it looks to users like the application is broken.
func (e *Exporter) writeCredentialHealth(ctx context.Context, w http.ResponseWriter) {
	var paused, disabled int64
	_ = e.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM credentials WHERE paused_reason IS NOT NULL").Scan(&paused)
	_ = e.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM credentials WHERE enabled = 0").Scan(&disabled)

	metric(w, "falh_credentials_paused", "gauge",
		"Credentials paused after repeated sign-in failures. Each one needs a new secret.",
		fmt.Sprintf("falh_credentials_paused %d", paused))
	metric(w, "falh_credentials_disabled", "gauge",
		"Credentials switched off by an administrator.",
		fmt.Sprintf("falh_credentials_disabled %d", disabled))

	// Below the floor a single lost security key locks the deployment out permanently,
	// which is worth an alert rather than a dashboard.
	var owners int64
	_ = e.db.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT p.id) FROM principals p
		JOIN principal_bindings b ON b.principal_id = p.id
		WHERE b.kind = 'passkey' AND b.disabled_at IS NULL`).Scan(&owners)

	metric(w, "falh_owners_with_passkey", "gauge",
		"Owners able to sign in locally. Below two, one lost key locks this deployment out.",
		fmt.Sprintf("falh_owners_with_passkey %d", owners))
}

func counter(w http.ResponseWriter, name, help string, value int64) {
	metric(w, name, "counter", help, fmt.Sprintf("%s %d", name, value))
}

func metric(w http.ResponseWriter, name, kind, help, line string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s\n", name, help, name, kind, line)
}
