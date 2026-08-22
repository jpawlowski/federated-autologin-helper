// Package proxy signs users in to a legacy application server-side and proxies their
// traffic to it.
//
// This is the only arrangement in FALH where the password never reaches the browser. It
// is therefore the only one that closes the residual risk stated in ADR 0001 — and it
// costs a great deal to get there, which is why it is optional and why the extension
// remains the primary path.
//
// What it cannot do, stated plainly rather than discovered later:
//
//   - Applications that sign in through JavaScript rather than a form POST. There is no
//     browser here to run it.
//   - Applications that emit absolute URLs pointing at their own host. Rewriting HTML
//     bodies reliably is not something to promise.
//   - WebSocket upgrades and streaming responses are passed through untouched, but any
//     absolute URL inside them has the same problem.
//   - Anything with a CAPTCHA or device binding on the sign-in.
//
// For those, the extension is the answer. Use this for the handful of applications where
// the password genuinely must not leave the server.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// App describes one proxied application.
type App struct {
	// Name identifies it in configuration and logs.
	Name string

	// Upstream is the application's own base URL.
	Upstream *url.URL

	// LoginPath is where its sign-in form lives, relative to the upstream.
	LoginPath string

	// SuccessPath is where a successful sign-in lands. Reaching it is how the proxy
	// knows the sign-in worked; without it a failure looks like success and the user
	// gets an unhelpful loop.
	SuccessPath string

	// Field names on the sign-in form. Left empty, the form is parsed and the fields
	// inferred — which works often enough to be the default but not always.
	UsernameField string
	PasswordField string
	TOTPField     string

	// HostPattern matches this application against a stored credential.
	HostPattern string

	// SessionTTL is how long an upstream session is reused before signing in again.
	SessionTTL time.Duration
}

func (a App) sessionTTL() time.Duration {
	if a.SessionTTL == 0 {
		return 30 * time.Minute
	}
	return a.SessionTTL
}

// upstreamSession is one signed-in session with an application, held on behalf of one
// person.
type upstreamSession struct {
	jar       http.CookieJar
	client    *http.Client
	expiresAt time.Time
}

// Proxy signs users in and forwards their traffic.
type Proxy struct {
	app      App
	resolver Resolver
	logger   *slog.Logger
	clock    clock.Clock
	recorder *audit.Recorder

	mu       sync.Mutex
	sessions map[string]*upstreamSession
}

// Resolver supplies a credential for a person. Deliberately an interface: the proxy needs
// exactly this and nothing else from the vault.
type Resolver interface {
	Find(ctx context.Context, who vault.Requester, host string) (*vault.Candidate, error)
	Release(ctx context.Context, c *vault.Candidate) (*vault.Resolved, error)
}

// New builds a proxy for one application.
func New(app App, resolver *vault.Resolver, logger *slog.Logger, c clock.Clock, recorder *audit.Recorder) (*Proxy, error) {
	return NewWithResolver(app, resolver, logger, c, recorder)
}

// NewWithResolver is New against the interface rather than the concrete resolver, so a
// test can supply its own without a database.
func NewWithResolver(app App, resolver Resolver, logger *slog.Logger, c clock.Clock, recorder *audit.Recorder) (*Proxy, error) {
	if app.Upstream == nil {
		return nil, fmt.Errorf("proxy: %s has no upstream", app.Name)
	}
	if app.LoginPath == "" {
		return nil, fmt.Errorf("proxy: %s has no login path", app.Name)
	}
	if app.SuccessPath == "" {
		// Without it a failed sign-in is indistinguishable from a successful one and
		// the user is left in a loop with nothing explaining it.
		return nil, fmt.Errorf("proxy: %s has no success path; without one a failed sign-in cannot be detected", app.Name)
	}

	return &Proxy{
		app:      app,
		resolver: resolver,
		logger:   logger,
		clock:    c,
		recorder: recorder,
		sessions: make(map[string]*upstreamSession),
	}, nil
}

// Handler returns the HTTP handler for this application.
func (p *Proxy) Handler(identify func(*http.Request) (vault.Requester, bool)) http.Handler {
	reverse := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(p.app.Upstream)
			r.Out.Host = p.app.Upstream.Host
			// The upstream must not learn who this is through headers it might log or
			// echo: it has no notion of FALH identities and no business with them.
			r.Out.Header.Del("X-Falh-Principal")
		},
		ModifyResponse: p.stripSecurityHeaders,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			p.logger.Error("upstream failed", "app", p.app.Name, "error", err)
			http.Error(w, "the application did not respond", http.StatusBadGateway)
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, ok := identify(r)
		if !ok {
			http.Error(w, "not signed in", http.StatusUnauthorized)
			return
		}

		session, err := p.sessionFor(r.Context(), who)
		if err != nil {
			p.logger.Warn("could not sign in to the application",
				"app", p.app.Name, "principal", who.PrincipalID, "error", err)
			http.Error(w, "could not sign you in to this application", http.StatusBadGateway)
			return
		}

		// The browser receives the application's own session cookies and nothing else.
		// The password never reaches it, which is the entire reason this mode exists.
		for _, cookie := range session.jar.Cookies(p.app.Upstream) {
			r.AddCookie(cookie)
		}

		reverse.ServeHTTP(w, r)
	})
}

// stripSecurityHeaders removes upstream headers that would break proxying.
//
// The application's own headers assume it is reached at its own host. Left in place they
// refer to somewhere the browser cannot go.
func (p *Proxy) stripSecurityHeaders(resp *http.Response) error {
	for _, header := range []string{
		"Content-Security-Policy",
		"Content-Security-Policy-Report-Only",
		"Strict-Transport-Security",
	} {
		resp.Header.Del(header)
	}

	// A redirect to the upstream's own host would take the browser out of the proxy.
	if location := resp.Header.Get("Location"); location != "" {
		if rewritten := p.rewriteLocation(location); rewritten != location {
			resp.Header.Set("Location", rewritten)
		}
	}
	return nil
}

func (p *Proxy) rewriteLocation(location string) string {
	parsed, err := url.Parse(location)
	if err != nil || !parsed.IsAbs() {
		return location
	}
	if parsed.Host != p.app.Upstream.Host {
		return location
	}
	// Same host, so it is the application pointing at itself: keep the path and let the
	// browser stay on the proxy.
	parsed.Scheme, parsed.Host = "", ""
	return parsed.String()
}

// sessionFor returns a signed-in upstream session, establishing one if needed.
func (p *Proxy) sessionFor(ctx context.Context, who vault.Requester) (*upstreamSession, error) {
	p.mu.Lock()
	existing, ok := p.sessions[who.PrincipalID]
	p.mu.Unlock()

	if ok && p.clock.Now().Before(existing.expiresAt) {
		return existing, nil
	}

	session, err := p.signIn(ctx, who)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	p.sessions[who.PrincipalID] = session
	p.mu.Unlock()

	return session, nil
}

// signIn performs the application's sign-in server-side.
//
// The credential is read, used and dropped inside this function. It exists in memory only
// for the duration of the exchange, and never crosses to the browser.
func (p *Proxy) signIn(ctx context.Context, who vault.Requester) (*upstreamSession, error) {
	candidate, err := p.resolver.Find(ctx, who, p.app.HostPattern)
	if err != nil {
		return nil, err
	}
	released, err := p.resolver.Release(ctx, candidate)
	if err != nil {
		return nil, err
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("proxy: preparing the cookie jar: %w", err)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		// Redirects are followed so the jar collects cookies set along the way, which
		// is how most applications finish a sign-in.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}

	loginURL := p.app.Upstream.JoinPath(p.app.LoginPath)

	// The form is fetched first, because most applications carry a per-session token in
	// a hidden field and reject a POST without it.
	form, err := p.fetchForm(ctx, client, loginURL.String())
	if err != nil {
		return nil, err
	}

	values := form.hidden
	values.Set(p.fieldName(p.app.UsernameField, form.usernameField, "username"), released.Username)
	values.Set(p.fieldName(p.app.PasswordField, form.passwordField, "password"), released.Password)
	if released.OTP != nil && (p.app.TOTPField != "" || form.totpField != "") {
		values.Set(p.fieldName(p.app.TOTPField, form.totpField, "otp"), released.OTP.Value)
	}

	action := loginURL.String()
	if form.action != "" {
		if resolved, err := loginURL.Parse(form.action); err == nil {
			action = resolved.String()
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, action, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, fmt.Errorf("proxy: building the sign-in request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", loginURL.String())

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("proxy: signing in to %s: %w", p.app.Name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	// Landing somewhere other than the success path means the sign-in failed. Treating
	// any 200 as success is how a wrong password becomes an unexplained loop.
	if !strings.Contains(resp.Request.URL.Path, p.app.SuccessPath) {
		return nil, fmt.Errorf("proxy: %s did not accept the credential; the stored password may be out of date", p.app.Name)
	}

	if len(jar.Cookies(p.app.Upstream)) == 0 {
		return nil, fmt.Errorf("proxy: %s accepted the sign-in but set no session cookie", p.app.Name)
	}

	return &upstreamSession{
		jar:       jar,
		client:    client,
		expiresAt: p.clock.Now().Add(p.app.sessionTTL()),
	}, nil
}

// loginForm is what was found on the sign-in page.
type loginForm struct {
	action        string
	hidden        url.Values
	usernameField string
	passwordField string
	totpField     string
}

// fetchForm loads the sign-in page and reads its form.
//
// The hidden fields matter more than the visible ones: most applications carry a
// per-session token in one, and a POST without it is rejected however correct the
// credential is.
func (p *Proxy) fetchForm(ctx context.Context, client *http.Client, loginURL string) (*loginForm, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loginURL, nil)
	if err != nil {
		return nil, fmt.Errorf("proxy: building the form request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("proxy: fetching the sign-in form: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	doc, err := html.Parse(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("proxy: reading the sign-in page: %w", err)
	}

	form := &loginForm{hidden: url.Values{}}
	parseForm(doc, form)

	if form.passwordField == "" && p.app.PasswordField == "" {
		return nil, fmt.Errorf("proxy: no password field was found on %s; name the fields explicitly in the configuration", loginURL)
	}
	return form, nil
}

func parseForm(node *html.Node, form *loginForm) {
	if node.Type == html.ElementNode {
		switch node.Data {
		case "form":
			if form.action == "" {
				form.action = attr(node, "action")
			}
		case "input":
			name := attr(node, "name")
			if name == "" {
				break
			}
			switch strings.ToLower(attr(node, "type")) {
			case "hidden":
				form.hidden.Set(name, attr(node, "value"))
			case "password":
				if form.passwordField == "" {
					form.passwordField = name
				}
			default:
				autocomplete := strings.ToLower(attr(node, "autocomplete"))
				switch {
				case strings.Contains(autocomplete, "one-time-code"):
					form.totpField = name
				case form.usernameField == "" && strings.Contains(autocomplete, "username"):
					form.usernameField = name
				case form.usernameField == "" && looksLikeUsername(name):
					form.usernameField = name
				}
			}
		}
	}

	for child := node.FirstChild; child != nil; child = child.NextSibling {
		parseForm(child, form)
	}
}

func looksLikeUsername(name string) bool {
	lowered := strings.ToLower(name)
	for _, word := range []string{"user", "login", "email", "account", "benutzer", "anmeld", "kennung"} {
		if strings.Contains(lowered, word) {
			return true
		}
	}
	return false
}

func attr(node *html.Node, name string) string {
	for _, a := range node.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val
		}
	}
	return ""
}

// fieldName prefers explicit configuration, then what was parsed, then a plausible
// default.
func (p *Proxy) fieldName(configured, parsed, fallback string) string {
	switch {
	case configured != "":
		return configured
	case parsed != "":
		return parsed
	default:
		return fallback
	}
}

// Forget drops a person's upstream session, so the next request signs in again.
func (p *Proxy) Forget(principalID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.sessions, principalID)
}

// Sweep discards expired upstream sessions.
func (p *Proxy) Sweep() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.clock.Now()
	removed := 0
	for id, session := range p.sessions {
		if now.After(session.expiresAt) {
			delete(p.sessions, id)
			removed++
		}
	}
	return removed
}
