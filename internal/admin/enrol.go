package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/jpawlowski/federated-autologin-helper/internal/enrol"
	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
	"github.com/jpawlowski/federated-autologin-helper/internal/session"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// enrolCookie carries the target across the sign-in redirect, for somebody who arrives
// from a portal tile without a session yet.
const enrolCookie = "falh_enrol_target"

// handleDiscovery serves the public configuration document.
//
// It is what lets the extension be set up from an origin alone: everything else it needs is
// here, so somebody who can read the address bar has supplied enough. Without it, an
// unmanaged installation would mean typing an issuer, a client identifier and an audience.
//
// It carries no secrets and must be readable before any sign-in. It does reveal that this
// organisation runs FALH and which identity provider it uses; that is the price, and it is
// stated in the documentation rather than glossed over.
func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	if s.deps.Provider == nil {
		http.Error(w, "no identity provider is configured", http.StatusServiceUnavailable)
		return
	}

	settings := s.deps.Provider.Settings()
	body := enrol.Discovery{
		Server:       strings.TrimRight(s.deps.PublicURL, "/"),
		Label:        s.deps.OrganisationLabel,
		Issuer:       settings.IssuerURL,
		ClientID:     settings.ExtensionClientID,
		Audience:     settings.ExtensionAudience,
		APIVersion:   "v1",
		ExtensionIDs: s.deps.ExtensionIDs,
	}

	// Readable by the extension's own pages, which are not this origin. Nothing here is
	// secret, so a wildcard is honest rather than lazy.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

// handleEnrol is where a portal tile lands.
//
// It needs to know who somebody is before it can check what they are entitled to, so an
// unauthenticated arrival goes through the identity provider first — carrying the target
// across so they are not dropped at a dashboard having lost what they clicked.
func (s *Server) handleEnrol(w http.ResponseWriter, r *http.Request) {
	lang := s.deps.Catalogue.Negotiate(r.Header.Get("Accept-Language"))

	who, ok := s.requesterFrom(r)
	if !ok {
		// Remember the application in a short-lived cookie rather than in the return
		// URL: a parameter that survives a round trip through an identity provider is a
		// parameter somebody else can set.
		if app := r.URL.Query().Get("app"); app != "" {
			http.SetCookie(w, &http.Cookie{
				Name:     enrolCookie,
				Value:    app,
				Path:     "/enrol",
				MaxAge:   600,
				HttpOnly: true,
				Secure:   strings.HasPrefix(s.deps.PublicURL, "https://"),
				SameSite: http.SameSiteLaxMode,
			})
		}
		http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
		return
	}

	app := r.URL.Query().Get("app")
	if app == "" {
		if cookie, err := r.Cookie(enrolCookie); err == nil {
			app = cookie.Value
		}
	}
	http.SetCookie(w, &http.Cookie{Name: enrolCookie, Path: "/enrol", MaxAge: -1})

	page := enrolPage{
		Lang:         lang,
		Server:       strings.TrimRight(s.deps.PublicURL, "/"),
		Organisation: s.deps.OrganisationLabel,
		ExtensionIDs: s.deps.ExtensionIDs,
	}

	if app != "" {
		token, target, err := s.deps.Enrol.Remember(r.Context(), who, app)
		switch {
		case errors.Is(err, enrol.ErrNotEntitled):
			// Said now rather than after an installation. Walking somebody through the
			// whole setup and refusing at the end would be the worse failure.
			page.Error = s.deps.Catalogue.T(lang, "enrol.notEntitled")
		case err != nil:
			s.deps.Logger.Warn("could not prepare an enrollment target", "app", app, "error", err)
			page.Error = s.deps.Catalogue.T(lang, "enrol.targetUnavailable")
		default:
			page.Token = token
			page.TargetLabel = target.Label
			page.TargetHost = target.Host
		}
	}

	httpx.NoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.deps.Templates["enrol"].ExecuteTemplate(w, "enrol", page); err != nil {
		s.deps.Logger.Error("rendering the enrollment page", "error", err)
	}
}

// handleEnrolTarget resolves a remembered target and sends the browser to it.
//
// The response is a redirect the server chose from a credential identifier, never a URL the
// caller supplied. That is what keeps this from being an open redirect at exactly the moment
// somebody is being asked to trust the thing.
func (s *Server) handleEnrolTarget(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requesterFrom(r)
	if !ok {
		http.Error(w, "not signed in", http.StatusUnauthorized)
		return
	}

	target, err := s.deps.Enrol.Redeem(r.Context(), who, r.PathValue("token"))
	if err != nil {
		lang := s.deps.Catalogue.Negotiate(r.Header.Get("Accept-Language"))
		switch {
		case errors.Is(err, enrol.ErrNotEntitled):
			s.fail(w, r, http.StatusForbidden, "enrol.notEntitled")
		default:
			http.Error(w, s.deps.Catalogue.T(lang, "enrol.linkExpired"), http.StatusGone)
		}
		return
	}

	httpx.NoStore(w)
	http.Redirect(w, r, target.LaunchURL, http.StatusSeeOther)
}

// requesterFrom resolves the browser's session to a requester, for the entitlement check.
func (s *Server) requesterFrom(r *http.Request) (vault.Requester, bool) {
	cookie, err := r.Cookie(session.CookieName)
	if err != nil {
		return vault.Requester{}, false
	}
	sess, err := s.deps.Sessions.Load(r.Context(), cookie.Value)
	if err != nil {
		return vault.Requester{}, false
	}

	var groupsJSON string
	if err := s.deps.DB.QueryRowContext(r.Context(),
		"SELECT last_groups_json FROM principals WHERE id = ?", sess.PrincipalID).Scan(&groupsJSON); err != nil {
		return vault.Requester{}, false
	}
	var groups []string
	_ = json.Unmarshal([]byte(groupsJSON), &groups)

	var subject string
	_ = s.deps.DB.QueryRowContext(r.Context(),
		"SELECT subject FROM principal_bindings WHERE principal_id = ? AND kind = 'oidc' LIMIT 1",
		sess.PrincipalID).Scan(&subject)

	return vault.Requester{PrincipalID: sess.PrincipalID, Subject: subject, Groups: groups}, true
}

// enrolPage is what the enrollment template receives.
type enrolPage struct {
	Lang         string
	Server       string
	Organisation string
	ExtensionIDs map[string]string

	// Token names the remembered target. Empty when somebody arrived without one, which
	// is a perfectly good way to set the extension up on its own.
	Token       string
	TargetLabel string
	TargetHost  string

	Error string
}

// ChromeExtensionID is the identifier used to construct a link into the extension's own
// setup page. Chrome and Edge only: Firefox assigns a random per-profile UUID that a page
// cannot construct, which is why that browser needs the extra step.
func (p enrolPage) ChromeExtensionID() string { return p.ExtensionIDs["chrome"] }

// SetupURL renders the deep link, with the origin in the fragment so it never reaches a
// server log.
func (p enrolPage) SetupURL() string {
	id := p.ChromeExtensionID()
	if id == "" {
		return ""
	}
	fragment := url.Values{}
	fragment.Set("server", p.Server)
	if p.Token != "" {
		fragment.Set("target", p.Token)
	}
	return "chrome-extension://" + id + "/enrol.html#" + fragment.Encode()
}
