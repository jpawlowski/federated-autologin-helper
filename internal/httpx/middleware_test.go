package httpx_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
)

// Believing the header unconditionally would let anyone forge the address in the audit
// trail and sidestep per-address rate limiting, by sending one header.
func TestClientIP_MustNot_BelieveAnUntrustedForwardedHeader(t *testing.T) {
	t.Parallel()

	resolver, err := httpx.NewClientIPResolver(nil)
	if err != nil {
		t.Fatalf("NewClientIPResolver: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("X-Forwarded-For", "10.9.9.9")

	if got := resolver.ClientIP(req); got != "203.0.113.9" {
		t.Errorf("ClientIP = %q; a forged header was believed", got)
	}
}

func TestClientIP_BelievesAConfiguredProxy(t *testing.T) {
	t.Parallel()

	resolver, err := httpx.NewClientIPResolver([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewClientIPResolver: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.1.1:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")

	if got := resolver.ClientIP(req); got != "203.0.113.9" {
		t.Errorf("ClientIP = %q, want the forwarded client address", got)
	}
}

// With several proxies in front, only the part of the chain they added can be believed.
// Anything to the left of the first untrusted hop was supplied by the caller.
func TestClientIP_TakesTheFirstUntrustedHopFromTheRight(t *testing.T) {
	t.Parallel()

	resolver, err := httpx.NewClientIPResolver([]string{"10.0.0.0/8", "192.168.0.0/16"})
	if err != nil {
		t.Fatalf("NewClientIPResolver: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.1.1:5555"
	// The first entry is attacker-controlled; the real client is 203.0.113.9.
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9, 192.168.5.5")

	if got := resolver.ClientIP(req); got != "203.0.113.9" {
		t.Errorf("ClientIP = %q, want 203.0.113.9", got)
	}
}

func TestNewClientIPResolver_RejectsRubbish(t *testing.T) {
	t.Parallel()

	if _, err := httpx.NewClientIPResolver([]string{"not-an-address"}); err == nil {
		t.Error("NewClientIPResolver accepted a value that is neither an address nor a network")
	}
}

func TestSecurityHeaders_AllowNoInlineScript(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	httpx.SecurityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("no content security policy was set")
	}
	// htmx and Alpine are served as files, so there is no reason to weaken this.
	if contains(csp, "unsafe-inline") || contains(csp, "unsafe-eval") {
		t.Errorf("the policy weakens script execution: %q", csp)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("framing is not denied")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
