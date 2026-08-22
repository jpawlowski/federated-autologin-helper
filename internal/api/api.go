// Package api serves the versioned HTTP interface used by the browser extension.
//
// Two properties shape everything here. The extension may be older or newer than the
// server, permanently, because it updates through a browser store while servers are
// updated by whoever runs them — hence a version prefix and an explicit capability list
// rather than implicit assumptions. And the extension reports only what follows from an
// interaction the server already knows about: there is no endpoint for "I saw this page",
// because that would make FALH a record of where people browse.
package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/dpop"
	"github.com/jpawlowski/federated-autologin-helper/internal/extsession"
	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
	"github.com/jpawlowski/federated-autologin-helper/internal/oidc"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// Version is the API version this build serves.
const Version = "v1"

// Capabilities the server advertises. The extension checks these rather than assuming,
// and degrades visibly when one it wanted is absent.
var capabilities = []string{
	"policy.v1",
	"credentials.v1",
	"telemetry.v1",
	"preferences.v1",
	"stepup.rfc9470",
	"dpop.rfc9449",
}

// Deps is what the API needs.
type Deps struct {
	DB          *sql.DB
	Logger      *slog.Logger
	Source      clock.Source
	Sessions    *extsession.Manager
	Principals  *principal.Store
	Resolver    *vault.Resolver
	Recorder    *audit.Recorder
	DPoP        *dpop.Verifier
	Provider    *oidc.Provider
	ClientIP    *httpx.ClientIPResolver
	RateLimiter *httpx.RateLimiter

	// AllowedOrigins lists the extension origins permitted to call the API. Only the
	// deployment's own extension builds belong here.
	AllowedOrigins []string

	// PublicURL is needed to reconstruct the absolute URL a DPoP proof is bound to;
	// behind a reverse proxy the request URL alone is not it.
	PublicURL string

	// FailureThreshold and FailureWindow decide when a credential is paused because
	// its stored secret is evidently stale.
	FailureThreshold int
	FailureWindow    time.Duration
}

// Server serves the API.
type Server struct {
	deps    Deps
	origins map[string]bool
}

// New builds the API server.
func New(deps Deps) *Server {
	origins := make(map[string]bool, len(deps.AllowedOrigins))
	for _, o := range deps.AllowedOrigins {
		origins[strings.TrimSpace(o)] = true
	}
	if deps.FailureThreshold == 0 {
		deps.FailureThreshold = 3
	}
	if deps.FailureWindow == 0 {
		deps.FailureWindow = time.Hour
	}
	return &Server{deps: deps, origins: origins}
}

// Routes registers the API endpoints.
func (s *Server) Routes(mux *http.ServeMux) {
	p := "/api/" + Version

	mux.Handle("POST "+p+"/session", s.cors(http.HandlerFunc(s.handleSessionCreate)))
	mux.Handle("POST "+p+"/session/refresh", s.cors(http.HandlerFunc(s.handleSessionRefresh)))
	mux.Handle("DELETE "+p+"/session", s.cors(s.authenticated(s.handleSessionDelete)))
	mux.Handle("GET "+p+"/policy", s.cors(s.authenticated(s.handlePolicy)))
	mux.Handle("POST "+p+"/credentials", s.cors(s.authenticated(s.handleCredentials)))
	mux.Handle("POST "+p+"/telemetry", s.cors(s.authenticated(s.handleTelemetry)))
	mux.Handle("PUT "+p+"/preferences", s.cors(s.authenticated(s.handlePreferences)))

	// Preflight for every path above.
	mux.Handle("OPTIONS "+p+"/", s.cors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
}

// cors restricts the API to the configured extension origins.
//
// Credentials are never sent as cookies, so Access-Control-Allow-Credentials stays off:
// the bearer token plus its proof is the whole authentication, and ambient authority is
// exactly what that design avoids.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.origins[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP, If-None-Match, X-FALH-Extension-Version")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		next.ServeHTTP(w, r)
	})
}

type sessionContext struct {
	claims *extsession.Claims
	proof  *dpop.Proof
}

type ctxKey string

const sessionKey ctxKey = "falh.api.session"

// authenticated verifies the bearer token and its proof of possession.
func (s *Server) authenticated(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			s.unauthorized(w, "missing_token", "no bearer token")
			return
		}

		proof, err := s.verifyProof(r, token)
		if err != nil {
			s.unauthorized(w, "invalid_dpop_proof", err.Error())
			return
		}

		claims, err := s.deps.Sessions.Validate(r.Context(), token, proof.Thumbprint)
		if err != nil {
			switch {
			case errors.Is(err, extsession.ErrRevoked):
				// The reason travels back so the extension can explain itself rather
				// than failing silently, and so it knows to discard its key.
				s.unauthorized(w, "session_revoked", "this session has been ended")
			case errors.Is(err, extsession.ErrKeyMismatch):
				s.unauthorized(w, "invalid_dpop_proof", "the token is bound to a different key")
			default:
				s.unauthorized(w, "invalid_token", "the token is not valid")
			}
			return
		}

		if allowed, alert := s.deps.RateLimiter.Allow(claims.PrincipalID); !allowed {
			if alert {
				// Being refused once is routine; being refused repeatedly is worth
				// recording as a security event.
				s.record(r, audit.Event{
					Action:      audit.ActionRateLimited,
					PrincipalID: claims.PrincipalID,
					ClientIP:    s.deps.ClientIP.ClientIP(r),
					Result:      "denied",
				})
			}
			w.Header().Set("Retry-After", "30")
			s.fail(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}

		h(w, r.WithContext(withSession(r, &sessionContext{claims: claims, proof: proof})))
	})
}

func (s *Server) verifyProof(r *http.Request, token string) (*dpop.Proof, error) {
	header := r.Header.Get("DPoP")
	if header == "" {
		return nil, errors.New("no DPoP proof")
	}
	return s.deps.DPoP.Verify(header, r.Method, s.absoluteURL(r), token)
}

// absoluteURL rebuilds the URL the client signed. Behind a reverse proxy the request's
// own URL is missing the scheme and host, so the configured public URL supplies them.
func (s *Server) absoluteURL(r *http.Request) string {
	base := strings.TrimRight(s.deps.PublicURL, "/")
	if base == "" {
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
		}
		base = scheme + "://" + r.Host
	}
	return base + r.URL.Path
}

func bearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	// RFC 9449 uses the DPoP scheme rather than Bearer, but accepting both costs
	// nothing and avoids a class of integration confusion.
	for _, prefix := range []string{"DPoP ", "Bearer "} {
		if value, found := strings.CutPrefix(header, prefix); found {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

func (s *Server) unauthorized(w http.ResponseWriter, code, description string) {
	w.Header().Set("WWW-Authenticate", `DPoP error="`+code+`", error_description="`+description+`"`)
	s.fail(w, http.StatusUnauthorized, code, description)
}

func (s *Server) fail(w http.ResponseWriter, status int, code, description string) {
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": description})
}

// writeJSON writes a successful response. Failures go through fail, which sets the
// status and the error shape together.
func (s *Server) writeJSON(w http.ResponseWriter, body any) {
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		s.deps.Logger.Error("writing a response", "error", err)
	}
}

func (s *Server) record(r *http.Request, e audit.Event) {
	if err := s.deps.Recorder.Record(r.Context(), e); err != nil {
		s.deps.Logger.Error("could not record an audit event", "action", e.Action, "error", err)
	}
}
