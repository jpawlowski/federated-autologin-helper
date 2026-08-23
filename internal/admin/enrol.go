package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/jpawlowski/federated-autologin-helper/internal/api"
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
	if s.discovery == nil {
		http.Error(w, "no identity provider is configured", http.StatusServiceUnavailable)
		return
	}

	// Readable by the extension's own pages, which are not this origin. Nothing here is
	// secret, so a wildcard is honest rather than lazy.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(s.discovery)
}

// discoveryDocument renders the document once, at startup.
//
// Every field is fixed for the lifetime of the process, and this is the one route an
// unauthenticated caller can ask for repeatedly.
func discoveryDocument(deps Deps) []byte {
	if deps.Provider == nil {
		return nil
	}

	settings := deps.Provider.Settings()
	body, err := json.Marshal(enrol.Discovery{
		Server:     deps.PublicURL,
		Label:      deps.OrganisationLabel,
		Issuer:     settings.IssuerURL,
		ClientID:   settings.ExtensionClientID,
		Audience:   settings.ExtensionAudience,
		APIVersion: api.Version,
	})
	if err != nil {
		return nil
	}
	return body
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
				Secure:   s.deps.CookieSecure,
				SameSite: http.SameSiteLaxMode,
			})
		}
		http.Redirect(w, r, "/admin/login?purpose="+purposeEnrol, http.StatusSeeOther)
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
		Lang:              lang,
		Server:            s.deps.PublicURL,
		ChromeExtensionID: s.deps.ChromeExtensionID,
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
		if errors.Is(err, enrol.ErrNotEntitled) {
			s.fail(w, r, http.StatusForbidden, "enrol.notEntitled")
		} else {
			s.fail(w, r, http.StatusGone, "enrol.linkExpired")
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

	groups, subject, err := s.deps.Principals.GroupsAndSubject(r.Context(), sess.PrincipalID)
	if err != nil {
		return vault.Requester{}, false
	}

	return vault.Requester{PrincipalID: sess.PrincipalID, Subject: subject, Groups: groups}, true
}

// enrolPage is what the enrollment template receives.
type enrolPage struct {
	Lang   string
	Server string

	// ChromeExtensionID lets the page link into the extension's own setup page. Chrome and
	// Edge only: Firefox assigns a random per-profile UUID that no page can construct,
	// which is exactly why that browser needs the extra step.
	ChromeExtensionID string

	// Token names the remembered target. Empty when somebody arrived without one, which
	// is a perfectly good way to set the extension up on its own.
	Token       string
	TargetLabel string

	Error string
}

// SetupURL renders the deep link, with the origin in the fragment so it never reaches a
// server log.
func (p enrolPage) SetupURL() string {
	if p.ChromeExtensionID == "" {
		return ""
	}
	fragment := url.Values{}
	fragment.Set("server", p.Server)
	if p.Token != "" {
		fragment.Set("target", p.Token)
	}
	return "chrome-extension://" + p.ChromeExtensionID + "/enrol.html#" + fragment.Encode()
}
