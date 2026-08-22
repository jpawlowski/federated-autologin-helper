package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/breakglass"
	"github.com/jpawlowski/federated-autologin-helper/internal/session"
)

// ceremonyCookie carries WebAuthn challenge state between the two halves of a ceremony.
// It is short-lived and single-purpose.
const ceremonyCookie = "falh_webauthn_ceremony"

func (s *Server) handleBreakGlassPage(w http.ResponseWriter, r *http.Request) {
	if s.deps.BreakGlass == nil || !s.deps.BreakGlass.Enabled() {
		http.Error(w, "break-glass access is not enabled on this deployment", http.StatusNotFound)
		return
	}
	if err := s.deps.BreakGlass.CheckSource(r.RemoteAddr); err != nil {
		s.deps.Logger.Warn("break-glass attempt from a source that is not permitted",
			"remote", s.deps.Resolver.ClientIP(r))
		http.Error(w, "break-glass access is not permitted from this network", http.StatusForbidden)
		return
	}

	// The page is a plain form driven by the vendored script; the ceremony itself runs
	// against the two endpoints below.
	httpNoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(breakGlassPageHTML))
}

func (s *Server) handleBreakGlassBegin(w http.ResponseWriter, r *http.Request) {
	if s.deps.BreakGlass == nil || !s.deps.BreakGlass.Enabled() {
		http.Error(w, "not enabled", http.StatusNotFound)
		return
	}
	if err := s.deps.BreakGlass.CheckSource(r.RemoteAddr); err != nil {
		http.Error(w, "not permitted from this network", http.StatusForbidden)
		return
	}

	// Discoverable credentials mean no user name is submitted, which also removes any
	// opportunity to probe for which accounts exist.
	options, sessionData, err := s.deps.BreakGlass.BeginLogin()
	if err != nil {
		s.deps.Logger.Error("beginning break-glass sign-in", "error", err)
		http.Error(w, "could not start", http.StatusInternalServerError)
		return
	}

	encoded, err := breakglass.MarshalSession(sessionData)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ceremonyCookie,
		Value:    encoded,
		Path:     "/admin/breakglass",
		MaxAge:   int((5 * time.Minute).Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

	httpNoStore(w)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(options)
}

func (s *Server) handleBreakGlassFinish(w http.ResponseWriter, r *http.Request) {
	if s.deps.BreakGlass == nil || !s.deps.BreakGlass.Enabled() {
		http.Error(w, "not enabled", http.StatusNotFound)
		return
	}
	if err := s.deps.BreakGlass.CheckSource(r.RemoteAddr); err != nil {
		http.Error(w, "not permitted from this network", http.StatusForbidden)
		return
	}

	cookie, err := r.Cookie(ceremonyCookie)
	if err != nil {
		http.Error(w, "the sign-in took too long, please start again", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Path: "/admin/breakglass", MaxAge: -1})

	sessionData, err := breakglass.UnmarshalSession(cookie.Value)
	if err != nil {
		http.Error(w, "the sign-in could not be matched to this browser", http.StatusBadRequest)
		return
	}

	response, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		http.Error(w, "the authenticator response could not be read", http.StatusBadRequest)
		return
	}

	p, roles, err := s.deps.BreakGlass.FinishLogin(r.Context(), sessionData, response)
	if err != nil {
		s.recordBreakGlassRefusal(r, err)
		switch {
		case errors.Is(err, breakglass.ErrNotOwner):
			http.Error(w, "only owners may sign in locally", http.StatusForbidden)
		case errors.Is(err, breakglass.ErrSnapshotStale):
			// Deliberately specific: the alternative is an owner staring at a
			// generic failure with no idea that the cause is a stale snapshot.
			http.Error(w, "this passkey has not been confirmed against the identity provider recently enough to be used", http.StatusForbidden)
		default:
			http.Error(w, "sign-in failed", http.StatusUnauthorized)
		}
		return
	}

	value, err := s.deps.Sessions.Create(r.Context(), session.Session{
		PrincipalID: p.ID,
		Roles:       roles,
		AuthMethod:  "passkey",
		IP:          s.deps.Resolver.ClientIP(r),
		UserAgent:   r.UserAgent(),
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// This path bypasses federation entirely and should be loud. The event is
	// classified as security, so it outlives ordinary access records and cannot be
	// removed to save space.
	s.record(r.Context(), audit.Event{
		Action:      audit.ActionBreakGlassSignIn,
		PrincipalID: p.ID,
		ActorLabel:  firstNonEmpty(p.DisplayName, p.Email),
		AuthMethod:  "passkey",
		ClientIP:    s.deps.Resolver.ClientIP(r),
		Result:      "ok",
		Detail:      "local sign-in bypassing the identity provider",
	})
	s.deps.Logger.Warn("break-glass sign-in",
		"principal", p.ID, "client_ip", s.deps.Resolver.ClientIP(r))

	http.SetCookie(w, s.deps.Sessions.Cookie(value, "passkey"))
	httpNoStore(w)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"redirect": "/admin/"})
}

func (s *Server) recordBreakGlassRefusal(r *http.Request, cause error) {
	action := audit.ActionBreakGlassSignIn
	if errors.Is(cause, breakglass.ErrSnapshotStale) {
		action = audit.ActionRoleSnapshotStale
	}
	s.record(r.Context(), audit.Event{
		Action:     action,
		AuthMethod: "passkey",
		ClientIP:   s.deps.Resolver.ClientIP(r),
		Result:     "denied",
		Detail:     cause.Error(),
	})
}

func httpNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	w.Header().Set("Pragma", "no-cache")
}

// breakGlassPageHTML is served directly rather than through the template set: this page
// must work when as little as possible is working, so it depends on nothing beyond the
// stylesheet and one script file.
const breakGlassPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Break-glass access — FALH</title>
<link rel="stylesheet" href="/admin/static/falh.css">
<script src="/admin/static/breakglass.js" defer></script>
</head>
<body>
<main style="max-width:32rem;margin-top:4rem">
  <h1>Break-glass access</h1>
  <div class="banner banner-warning">
    <strong>This bypasses your identity provider.</strong>
    Use it only when the provider is unavailable. The sign-in is recorded as a security
    event, the session is short, and only owners may sign in this way.
  </div>
  <p><button id="signin" type="button">Sign in with a passkey</button></p>
  <p id="status" class="hint"></p>
</main>
</body>
</html>`
