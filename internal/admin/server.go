// Package admin serves the server-rendered administration interface.
//
// Every capability check happens here, on the server, per route. Hiding a control in the
// interface is not enforcement — the templates use the same checks only to avoid showing
// people buttons that would refuse them.
package admin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/breakglass"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/enrol"
	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
	"github.com/jpawlowski/federated-autologin-helper/internal/i18n"
	"github.com/jpawlowski/federated-autologin-helper/internal/oidc"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/session"
	"github.com/jpawlowski/federated-autologin-helper/web"
)

// Deps is everything the interface needs.
type Deps struct {
	DB         *sql.DB
	Logger     *slog.Logger
	Source     clock.Source
	Catalogue  *i18n.Catalogue
	Templates  map[string]*template.Template
	Sessions   *session.Manager
	Principals *principal.Store
	BreakGlass *breakglass.Service
	Recorder   *audit.Recorder
	Provider   *oidc.Provider
	Secrets    secrets.SecretStore
	Resolver   *httpx.ClientIPResolver

	// AllowReveal enables displaying a stored secret. Off by default; when on, every
	// use raises its own security event.
	AllowReveal bool

	// SecretStoreName and KeyProviderName are shown on the overview so an operator can
	// confirm at a glance which backend is actually in use.
	SecretStoreName string
	KeyProviderName string
	DatabasePath    string

	// Enrol handles arriving from an application portal.
	Enrol *enrol.Service

	// PublicURL and OrganisationLabel appear in the public configuration document, so
	// that somebody being asked to add a server can see whose it is. PublicURL arrives
	// without a trailing slash.
	PublicURL         string
	OrganisationLabel string

	// ChromeExtensionID lets the enrollment page link into the extension's own setup
	// page. There is no Firefox counterpart and cannot be: its moz-extension:// UUID is
	// random per profile, so no page can construct one.
	ChromeExtensionID string

	// CookieSecure marks cookies as https-only. Decided once, where the public address
	// is known, rather than re-derived by each thing that sets a cookie.
	CookieSecure bool
}

// Server serves the administration interface.
type Server struct {
	deps    Deps
	csrfKey []byte

	// discovery is the public configuration document, rendered once. Nil when no identity
	// provider is configured, which is the state the endpoint reports.
	discovery []byte
}

// New builds the server and parses the templates.
func New(deps Deps) (*Server, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(deps.Source.Rand, key); err != nil {
		return nil, fmt.Errorf("admin: generating the form protection key: %w", err)
	}
	return &Server{deps: deps, csrfKey: key, discovery: discoveryDocument(deps)}, nil
}

// ParseTemplates loads the templates with the translation function bound in.
//
// Each page is parsed together with the layout as its own template set. Parsing them all
// at once would leave a single "content" block, and every page would render the last one
// parsed.
func ParseTemplates(catalogue *i18n.Catalogue) (map[string]*template.Template, error) {
	funcs := template.FuncMap{"T": catalogue.T}

	pages := []string{
		"dashboard", "credentials", "credential_edit",
		"profiles", "usage", "users", "security",
	}

	// Pages rendered without the administration layout: somebody arriving from a portal
	// tile is not necessarily an administrator and should not be shown that furniture.
	standalonePages := []string{"login", "enrol"}

	out := make(map[string]*template.Template, len(pages)+len(standalonePages))
	for _, name := range pages {
		t, err := template.New(name).Funcs(funcs).ParseFS(web.Templates,
			"templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("admin: parsing the %s template: %w", name, err)
		}
		out[name] = t
	}

	for _, name := range standalonePages {
		t, err := template.New(name).Funcs(funcs).ParseFS(web.Templates, "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("admin: parsing the %s template: %w", name, err)
		}
		out[name] = t
	}

	return out, nil
}

// Routes registers every path the interface serves.
func (s *Server) Routes(mux *http.ServeMux) error {
	static, err := fs.Sub(web.Static, "static")
	if err != nil {
		return fmt.Errorf("admin: opening the embedded assets: %w", err)
	}
	mux.Handle("GET /admin/static/", http.StripPrefix("/admin/static/", http.FileServer(http.FS(static))))

	// Public: the configuration document, which must be readable before any sign-in.
	mux.HandleFunc("GET /.well-known/falh-configuration", s.handleDiscovery)

	// Where an application portal tile lands.
	mux.HandleFunc("GET /enrol", s.handleEnrol)
	mux.HandleFunc("GET /enrol/target/{token}", s.handleEnrolTarget)

	// Unauthenticated.
	mux.HandleFunc("GET /admin/signin", s.handleSignInPage)
	mux.HandleFunc("GET /admin/login", s.handleLoginStart)
	mux.HandleFunc("GET /admin/callback", s.handleLoginCallback)
	mux.HandleFunc("POST /admin/logout", s.handleLogout)

	// Break-glass, if enabled.
	mux.HandleFunc("GET /admin/breakglass", s.handleBreakGlassPage)
	mux.HandleFunc("POST /admin/breakglass/begin", s.handleBreakGlassBegin)
	mux.HandleFunc("POST /admin/breakglass/finish", s.handleBreakGlassFinish)

	// Authenticated.
	mux.Handle("GET /admin/{$}", s.authenticated(principal.CapProfileRead, s.handleDashboard))
	mux.Handle("GET /admin/credentials", s.authenticated(principal.CapCredentialRead, s.handleCredentials))
	mux.Handle("POST /admin/credentials", s.authenticated(principal.CapCredentialWrite, s.handleCredentialCreate))
	mux.Handle("GET /admin/credentials/{id}", s.authenticated(principal.CapCredentialRead, s.handleCredentialEdit))
	mux.Handle("POST /admin/credentials/{id}", s.authenticated(principal.CapCredentialWrite, s.handleCredentialUpdate))
	mux.Handle("POST /admin/credentials/{id}/delete", s.authenticated(principal.CapCredentialDelete, s.handleCredentialDelete))
	mux.Handle("GET /admin/profiles", s.authenticated(principal.CapProfileRead, s.handleProfiles))
	mux.Handle("GET /admin/usage", s.authenticated(principal.CapUsageViewPersonal, s.handleUsage))
	mux.Handle("GET /admin/users", s.authenticated(principal.CapUserListView, s.handleUsers))
	mux.Handle("POST /admin/users/{id}/revoke", s.authenticated(principal.CapSessionRevoke, s.handleRevokeSessions))
	mux.Handle("GET /admin/security", s.authenticated(principal.CapSecurityEventsView, s.handleSecurityEvents))

	return nil
}

type contextKey string

const sessionKey contextKey = "falh.session"

// authenticated wraps a handler with session loading and a capability check.
//
// The capability is checked here rather than inside the handler so that adding a route
// without a check is a visible omission rather than an easy oversight.
func (s *Server) authenticated(required principal.Capability, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(session.CookieName)
		if err != nil {
			http.Redirect(w, r, "/admin/signin", http.StatusSeeOther)
			return
		}

		sess, err := s.deps.Sessions.Load(r.Context(), cookie.Value)
		if err != nil {
			http.SetCookie(w, s.deps.Sessions.ClearCookie())
			http.Redirect(w, r, "/admin/signin", http.StatusSeeOther)
			return
		}

		if !sess.Roles.Can(required) {
			s.forbidden(w, r, sess)
			return
		}

		if r.Method == http.MethodPost && !s.checkCSRF(r, sess.ID) {
			s.fail(w, r, http.StatusForbidden, "error.csrf")
			return
		}

		h(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	})
}

func sessionOf(r *http.Request) *session.Session {
	sess, _ := r.Context().Value(sessionKey).(*session.Session)
	return sess
}

// csrfToken derives a token bound to the session, so a token from one session cannot be
// replayed in another.
func (s *Server) csrfToken(sessionID string) string {
	mac := hmac.New(sha256.New, s.csrfKey)
	mac.Write([]byte(sessionID))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) checkCSRF(r *http.Request, sessionID string) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	want := s.csrfToken(sessionID)
	return hmac.Equal([]byte(r.PostFormValue("csrf")), []byte(want))
}

// page is the data every template receives.
type page struct {
	Lang       string
	Title      string
	Nav        string
	Actor      string
	RoleLabel  string
	CSRF       string
	Flash      string
	BreakGlass bool

	// OwnerFloorWarning is shown continuously rather than once: a deployment below the
	// floor is one lost security key away from being locked out permanently.
	OwnerFloorWarning bool

	Can capabilities

	Stats       stats
	Claims      []claimRow
	Credentials []credentialRow
	Credential  *credentialRow
	Profiles    []profileRow
	Attempts    []attemptRow
	Users       []userRow
	Events      []eventRow
	Query       string
}

// capabilities mirrors the server-side checks so the interface does not offer people
// buttons that would refuse them. It is never the enforcement.
type capabilities struct {
	Credentials      bool
	CredentialWrite  bool
	CredentialDelete bool
	Profiles         bool
	ProfileWrite     bool
	Usage            bool
	Users            bool
	Security         bool
	SessionRevoke    bool
}

func capabilitiesOf(roles principal.RoleSet) capabilities {
	return capabilities{
		Credentials:      roles.Can(principal.CapCredentialRead),
		CredentialWrite:  roles.Can(principal.CapCredentialWrite),
		CredentialDelete: roles.Can(principal.CapCredentialDelete),
		Profiles:         roles.Can(principal.CapProfileRead),
		ProfileWrite:     roles.Can(principal.CapProfileWrite),
		Usage:            roles.Can(principal.CapUsageViewPersonal),
		Users:            roles.Can(principal.CapUserListView),
		Security:         roles.Can(principal.CapSecurityEventsView),
		SessionRevoke:    roles.Can(principal.CapSessionRevoke),
	}
}

func (s *Server) newPage(r *http.Request, sess *session.Session, title, nav string) page {
	lang := s.deps.Catalogue.Negotiate(r.Header.Get("Accept-Language"))

	p := page{
		Lang:       lang,
		Title:      s.deps.Catalogue.T(lang, title),
		Nav:        nav,
		CSRF:       s.csrfToken(sess.ID),
		BreakGlass: sess.IsBreakGlass(),
		Can:        capabilitiesOf(sess.Roles),
		RoleLabel:  strings.Join(sess.Roles.Strings(), ", "),
	}

	if p2, roles, err := s.deps.Principals.ByID(r.Context(), sess.PrincipalID); err == nil {
		p.Actor = firstNonEmpty(p2.DisplayName, p2.Email, p2.ID)
		_ = roles
	}

	if s.deps.BreakGlass != nil {
		if below, _, err := s.deps.BreakGlass.BelowFloor(r.Context()); err == nil {
			p.OwnerFloorWarning = below && s.deps.BreakGlass.Enabled()
		}
	}
	return p
}

func (s *Server) render(w http.ResponseWriter, name string, data page) {
	// The interface shows credential metadata and usage records; none of it belongs in
	// a shared cache.
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	set, ok := s.deps.Templates[name]
	if !ok {
		s.deps.Logger.Error("no such template", "template", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Standalone pages carry their own document and are rendered by the handler that owns
	// them, never through here.
	if err := set.ExecuteTemplate(w, "layout", data); err != nil {
		s.deps.Logger.Error("rendering failed", "template", name, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func (s *Server) forbidden(w http.ResponseWriter, r *http.Request, sess *session.Session) {
	lang := s.deps.Catalogue.Negotiate(r.Header.Get("Accept-Language"))
	s.deps.Logger.Warn("capability refused",
		"path", r.URL.Path, "principal", sess.PrincipalID, "roles", sess.Roles.Strings())
	http.Error(w, s.deps.Catalogue.T(lang, "error.forbidden"), http.StatusForbidden)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, key string) {
	lang := s.deps.Catalogue.Negotiate(r.Header.Get("Accept-Language"))
	http.Error(w, s.deps.Catalogue.T(lang, key), status)
}

func (s *Server) record(ctx context.Context, e audit.Event) {
	if err := s.deps.Recorder.Record(ctx, e); err != nil {
		// A failure to record is itself worth knowing about, but it must not take the
		// request down with it.
		s.deps.Logger.Error("could not record an audit event", "action", e.Action, "error", err)
	}
}

func newID(reader io.Reader) (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(reader, buf); err != nil {
		return "", fmt.Errorf("admin: generating an identifier: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04")
}
