// Package httpx provides the HTTP middleware shared by the API and the administration
// interface.
package httpx

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// SecurityHeaders sets the headers that apply to every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
		// htmx and Alpine ship as files rather than inline, so no unsafe-inline is
		// needed anywhere. 'self' for scripts and styles is therefore achievable
		// rather than aspirational.
		h.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
				"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

// NoStore marks a response as never cacheable. Every response carrying a secret uses it.
func NoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	w.Header().Set("Pragma", "no-cache")
}

// ClientIPResolver works out the caller's address.
//
// X-Forwarded-For is only believed from addresses explicitly configured as trusted.
// Trusting it unconditionally would let anyone forge the address recorded in the audit
// trail and sidestep per-address rate limiting, simply by sending a header.
type ClientIPResolver struct {
	trusted []*net.IPNet
}

// NewClientIPResolver parses the configured trusted proxy list. Entries may be single
// addresses or networks.
func NewClientIPResolver(trustedProxies []string) (*ClientIPResolver, error) {
	r := &ClientIPResolver{}
	for _, raw := range trustedProxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(raw); err == nil {
			r.trusted = append(r.trusted, network)
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, fmt.Errorf("httpx: %q in FALH_TRUSTED_PROXIES is neither an address nor a network", raw)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		r.trusted = append(r.trusted, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return r, nil
}

// ClientIP reports the caller's address.
func (r *ClientIPResolver) ClientIP(req *http.Request) string {
	peer := hostOf(req.RemoteAddr)
	if len(r.trusted) == 0 || !r.isTrusted(peer) {
		return peer
	}

	// Walk right to left and take the first address the trusted chain did not add.
	// Everything to the left of that is client-supplied and worthless.
	forwarded := req.Header.Get("X-Forwarded-For")
	if forwarded == "" {
		return peer
	}
	parts := strings.Split(forwarded, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		if candidate == "" {
			continue
		}
		if !r.isTrusted(candidate) {
			return candidate
		}
	}
	return peer
}

func (r *ClientIPResolver) isTrusted(address string) bool {
	ip := net.ParseIP(address)
	if ip == nil {
		return false
	}
	for _, network := range r.trusted {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func hostOf(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// Recover turns a panic into a 500 rather than a dropped connection, and logs it.
func Recover(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if v := recover(); v != nil {
					logger.Error("recovered from a panic",
						"path", r.URL.Path, "method", r.Method, "panic", v)
					http.Error(w, "internal error", http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// LogRequests records one line per request. It never logs a query string or a body,
// because either may carry something that must not be written down.
func LogRequests(logger *slog.Logger, resolver *ClientIPResolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

			next.ServeHTTP(rec, r)

			logger.Info("request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", rec.status,
				"duration_ms", time.Since(started).Milliseconds(),
				"client_ip", resolver.ClientIP(r))
		})
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// Chain applies middleware in the order given, so the first listed runs outermost.
func Chain(h http.Handler, middleware ...func(http.Handler) http.Handler) http.Handler {
	for i := len(middleware) - 1; i >= 0; i-- {
		h = middleware[i](h)
	}
	return h
}
