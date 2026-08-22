package proxy_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/proxy"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// The property that justifies this mode existing at all.
func TestProxy_MustNot_SendTheCredentialToTheBrowser(t *testing.T) {
	t.Parallel()

	upstream, _ := newUpstream(t)
	p, handler := newProxy(t, upstream, "hunter2")

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request("/dashboard"))

	if res.Code != http.StatusOK {
		t.Fatalf("status %d: %s", res.Code, res.Body.String())
	}
	if strings.Contains(res.Body.String(), "hunter2") {
		t.Fatal("the password reached the browser")
	}
	for _, cookie := range res.Result().Cookies() {
		if strings.Contains(cookie.Value, "hunter2") {
			t.Fatal("the password reached the browser in a cookie")
		}
	}
	_ = p
}

// The per-session token in a hidden field is what most applications reject a POST for
// lacking, however correct the credential is.
func TestProxy_CarriesTheHiddenFormTokenIntoTheSignIn(t *testing.T) {
	t.Parallel()

	upstream, state := newUpstream(t)
	_, handler := newProxy(t, upstream, "hunter2")

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request("/dashboard"))

	if res.Code != http.StatusOK {
		t.Fatalf("status %d: %s", res.Code, res.Body.String())
	}
	if state.tokenSeen.Load() != 1 {
		t.Error("the sign-in did not carry the form token")
	}
}

// Treating any 200 as success is how a wrong password becomes an unexplained loop.
func TestProxy_MustNot_TreatARefusedSignInAsSuccess(t *testing.T) {
	t.Parallel()

	upstream, _ := newUpstream(t)
	_, handler := newProxy(t, upstream, "the-wrong-password")

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request("/dashboard"))

	if res.Code == http.StatusOK {
		t.Fatal("a refused sign-in was proxied as success")
	}
	if res.Code != http.StatusBadGateway {
		t.Errorf("status %d, want 502", res.Code)
	}
}

// Signing in on every request would be slow and would look like a brute-force attempt to
// the application.
func TestProxy_ReusesAnUpstreamSession(t *testing.T) {
	t.Parallel()

	upstream, state := newUpstream(t)
	_, handler := newProxy(t, upstream, "hunter2")

	for range 5 {
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, request("/dashboard"))
		if res.Code != http.StatusOK {
			t.Fatalf("status %d", res.Code)
		}
	}
	if signIns := state.signIns.Load(); signIns != 1 {
		t.Errorf("signed in %d times for five requests, want 1", signIns)
	}
}

func TestProxy_SignsInAgainAfterTheSessionExpires(t *testing.T) {
	t.Parallel()

	upstream, state := newUpstream(t)
	p, handler := newProxy(t, upstream, "hunter2")

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request("/dashboard"))

	p.Forget("p1")

	res = httptest.NewRecorder()
	handler.ServeHTTP(res, request("/dashboard"))

	if signIns := state.signIns.Load(); signIns != 2 {
		t.Errorf("signed in %d times, want 2 after the session was dropped", signIns)
	}
}

// The application's headers assume it is reached at its own host; left in place they point
// the browser somewhere it cannot go.
func TestProxy_RewritesSelfReferentialRedirects(t *testing.T) {
	t.Parallel()

	upstream, _ := newUpstream(t)
	_, handler := newProxy(t, upstream, "hunter2")

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request("/redirect-home"))

	location := res.Header().Get("Location")
	if strings.HasPrefix(location, "http") {
		t.Errorf("Location = %q; a redirect to the upstream's own host takes the browser out of the proxy", location)
	}
	if location != "/dashboard" {
		t.Errorf("Location = %q, want /dashboard", location)
	}
}

func TestProxy_StripsUpstreamSecurityHeaders(t *testing.T) {
	t.Parallel()

	upstream, _ := newUpstream(t)
	_, handler := newProxy(t, upstream, "hunter2")

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request("/dashboard"))

	for _, header := range []string{"Content-Security-Policy", "Strict-Transport-Security"} {
		if res.Header().Get(header) != "" {
			t.Errorf("%s was passed through; it names a host the browser is not on", header)
		}
	}
}

func TestNew_RefusesAnApplicationWithNoSuccessPath(t *testing.T) {
	t.Parallel()

	upstream, _ := url.Parse("https://app.intern")
	_, err := proxy.New(proxy.App{
		Name: "app", Upstream: upstream, LoginPath: "/login",
	}, nil, slog.New(slog.DiscardHandler), clock.System().Clock, nil)

	if err == nil {
		t.Fatal("an application with no success path was accepted")
	}
	if !strings.Contains(err.Error(), "failed sign-in cannot be detected") {
		t.Errorf("the error does not explain why: %v", err)
	}
}

func TestProxy_RefusesAnUnidentifiedCaller(t *testing.T) {
	t.Parallel()

	upstream, _ := newUpstream(t)
	p := newProxyOnly(t, upstream, "hunter2")

	handler := p.Handler(func(*http.Request) (vault.Requester, bool) {
		return vault.Requester{}, false
	})

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request("/dashboard"))

	if res.Code != http.StatusUnauthorized {
		t.Errorf("status %d, want 401 for an unidentified caller", res.Code)
	}
}

// --- a small legacy application --------------------------------------------

type upstreamState struct {
	signIns   atomic.Int32
	tokenSeen atomic.Int32
}

func newUpstream(t *testing.T) (*httptest.Server, *upstreamState) {
	t.Helper()
	state := &upstreamState{}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form method="post" action="/login">
			<input type="hidden" name="csrf" value="token-123">
			<input name="username" autocomplete="username">
			<input name="password" type="password">
			<button type="submit">Sign in</button>
		</form></body></html>`)
	})

	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		state.signIns.Add(1)
		_ = r.ParseForm()

		if r.PostFormValue("csrf") == "token-123" {
			state.tokenSeen.Add(1)
		} else {
			http.Error(w, "missing token", http.StatusForbidden)
			return
		}
		if r.PostFormValue("username") != "service-account" || r.PostFormValue("password") != "hunter2" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>Those details were not accepted.</body></html>`)
			return
		}

		http.SetCookie(w, &http.Cookie{Name: "app_session", Value: "upstream-session-1", Path: "/"})
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
	})

	mux.HandleFunc("GET /dashboard", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("app_session"); err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		fmt.Fprint(w, "welcome")
	})

	mux.HandleFunc("GET /redirect-home", func(w http.ResponseWriter, r *http.Request) {
		// An absolute redirect to its own host, which is what real applications emit.
		http.Redirect(w, r, "http://"+r.Host+"/dashboard", http.StatusFound)
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, state
}

type stubResolver struct{ password string }

func (s stubResolver) Find(context.Context, vault.Requester, string) (*vault.Candidate, error) {
	return &vault.Candidate{ID: "c1", Enabled: true}, nil
}

func (s stubResolver) Release(context.Context, *vault.Candidate) (*vault.Resolved, error) {
	return &vault.Resolved{Username: "service-account", Password: s.password}, nil
}

func newProxyOnly(t *testing.T, upstream *httptest.Server, password string) *proxy.Proxy {
	t.Helper()

	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parsing the upstream: %v", err)
	}

	p, err := proxy.NewWithResolver(proxy.App{
		Name:        "demo",
		Upstream:    target,
		LoginPath:   "/login",
		SuccessPath: "/dashboard",
		HostPattern: "app.intern",
		SessionTTL:  time.Hour,
	}, stubResolver{password: password}, slog.New(slog.DiscardHandler), clock.System().Clock, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

func newProxy(t *testing.T, upstream *httptest.Server, password string) (*proxy.Proxy, http.Handler) {
	t.Helper()
	p := newProxyOnly(t, upstream, password)

	handler := p.Handler(func(*http.Request) (vault.Requester, bool) {
		return vault.Requester{PrincipalID: "p1", Groups: []string{"it-admins"}}, true
	})
	return p, handler
}

func request(path string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://falh.example.com"+path, nil)
	return req
}
