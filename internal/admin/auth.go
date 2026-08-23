package admin

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/session"
)

// loginStateCookie carries the state, nonce and PKCE verifier across the redirect to the
// identity provider. It is short-lived and removed as soon as the callback returns.
const loginStateCookie = "falh_admin_login"

// purposeEnrol marks a sign-in begun from a portal tile rather than from the
// administration interface. Fixed word, never anything the request supplied.
const purposeEnrol = "enrol"

type loginPage struct {
	Lang              string
	Error             string
	BreakGlassEnabled bool
}

func (s *Server) handleSignInPage(w http.ResponseWriter, r *http.Request) {
	lang := s.deps.Catalogue.Negotiate(r.Header.Get("Accept-Language"))

	set := s.deps.Templates["login"]
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = set.ExecuteTemplate(w, "login", loginPage{
		Lang:              lang,
		Error:             r.URL.Query().Get("error"),
		BreakGlassEnabled: s.deps.BreakGlass != nil && s.deps.BreakGlass.Enabled(),
	})
}

func (s *Server) handleLoginStart(w http.ResponseWriter, r *http.Request) {
	if s.deps.Provider == nil {
		http.Redirect(w, r, "/admin/signin?error=no+identity+provider+configured", http.StatusSeeOther)
		return
	}

	state, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// PKCE for the confidential client too. It costs nothing and removes a class of
	// code interception entirely.
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	// The purpose travels with the state, server-issued and opaque, rather than in the
	// enrollment cookie: that one is scoped to /enrol on purpose and so never reaches the
	// callback. It is one of two fixed words, never anything the request carried.
	purpose := ""
	if r.URL.Query().Get("purpose") == purposeEnrol {
		purpose = purposeEnrol
	}

	http.SetCookie(w, &http.Cookie{
		Name:     loginStateCookie,
		Value:    state + "." + nonce + "." + verifier + "." + purpose,
		Path:     "/admin",
		MaxAge:   int((10 * time.Minute).Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, s.deps.Provider.AuthCodeURL(state, nonce, challenge), http.StatusSeeOther)
}

func (s *Server) handleLoginCallback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(loginStateCookie)
	if err != nil {
		http.Redirect(w, r, "/admin/signin?error=the+sign-in+took+too+long", http.StatusSeeOther)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginStateCookie, Path: "/admin", MaxAge: -1})

	state, nonce, verifier, purpose, ok := splitLoginState(cookie.Value)
	if !ok || r.URL.Query().Get("state") != state {
		http.Redirect(w, r, "/admin/signin?error=the+sign-in+could+not+be+matched+to+this+browser", http.StatusSeeOther)
		return
	}

	// RFC 9207: when the provider echoes the issuer, checking it closes the mix-up
	// attack where a response from one provider is replayed against another.
	if got := r.URL.Query().Get("iss"); got != "" && got != s.deps.Provider.Metadata().Issuer {
		http.Redirect(w, r, "/admin/signin?error=the+response+came+from+an+unexpected+issuer", http.StatusSeeOther)
		return
	}

	identity, err := s.deps.Provider.Exchange(r.Context(), r.URL.Query().Get("code"), verifier, nonce)
	if err != nil {
		s.deps.Logger.Warn("sign-in failed", "error", err)
		http.Redirect(w, r, "/admin/signin?error=sign-in+failed", http.StatusSeeOther)
		return
	}

	// The strength is verified here, not merely requested in the authorization URL.
	// A provider can decline to honour acr_values, and asking without checking would
	// leave the requirement decorative.
	requirement := s.deps.Provider.Settings().AdminStrength
	if err := requirement.Satisfies(identity.Strength); err != nil {
		s.record(r.Context(), audit.Event{
			Action:     audit.ActionStrengthRefused,
			ActorLabel: identity.Email,
			AuthMethod: "oidc",
			ClientIP:   s.deps.Resolver.ClientIP(r),
			Result:     "denied",
			Detail:     err.Error(),
		})
		s.deps.Logger.Warn("administration sign-in refused for insufficient strength",
			"subject", identity.Subject, "acr", identity.Strength.ACR, "amr", identity.Strength.AMR)
		http.Redirect(w, r, "/admin/signin?error=insufficient+authentication+strength", http.StatusSeeOther)
		return
	}

	p, roles, err := s.deps.Principals.UpsertFromOIDC(r.Context(), principal.Identity{
		Issuer:      identity.Issuer,
		Subject:     identity.Subject,
		Email:       identity.Email,
		DisplayName: identity.DisplayName,
		Groups:      identity.Groups,
		ACR:         identity.Strength.ACR,
		AMR:         joinAMR(identity.Strength.AMR),
		SessionID:   identity.SessionID,
	}, identity.EmailVerified)
	if err != nil {
		s.deps.Logger.Error("could not record the sign-in", "error", err)
		http.Redirect(w, r, "/admin/signin?error=sign-in+failed", http.StatusSeeOther)
		return
	}

	// Somebody who came from a portal tile is the one case where an ordinary user is meant
	// to be here: the enrollment flow cannot check what they are entitled to without first
	// knowing who they are.
	//
	// The session they get holds no roles, and every administrative route is gated on a
	// capability — so it reaches the enrollment page and nothing else.
	enrolling := purpose == purposeEnrol

	if !roles.CanAdminister() && !enrolling {
		// Not an error: an ordinary user has no business in the administration interface,
		// and the extension works for them regardless.
		http.Redirect(w, r, "/admin/signin?error=your+account+has+no+administrative+role", http.StatusSeeOther)
		return
	}

	value, err := s.deps.Sessions.Create(r.Context(), session.Session{
		PrincipalID:  p.ID,
		Roles:        roles,
		AuthMethod:   "oidc",
		IdPSessionID: identity.SessionID,
		IP:           s.deps.Resolver.ClientIP(r),
		UserAgent:    r.UserAgent(),
	})
	if err != nil {
		s.deps.Logger.Error("could not start a session", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Only an administrative sign-in is recorded as one. Somebody arriving from a portal
	// tile has signed in to nothing they can administer, and writing it down as though
	// they had would put ordinary traffic into the view kept for security events.
	if roles.CanAdminister() {
		s.record(r.Context(), audit.Event{
			Action:      audit.ActionAdminSignIn,
			PrincipalID: p.ID,
			ActorLabel:  firstNonEmpty(p.DisplayName, p.Email),
			AuthMethod:  "oidc",
			ClientIP:    s.deps.Resolver.ClientIP(r),
			Result:      "ok",
		})
	}

	http.SetCookie(w, s.deps.Sessions.Cookie(value, "oidc"))

	// Back to where they were going. The destination is one of two fixed paths, never
	// anything the request carried, so this cannot become a way to send somebody
	// somewhere else.
	if enrolling {
		http.Redirect(w, r, "/enrol", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(session.CookieName)
	if err == nil {
		if sess, err := s.deps.Sessions.Load(r.Context(), cookie.Value); err == nil {
			s.record(r.Context(), audit.Event{
				Action:      audit.ActionAdminSignOut,
				PrincipalID: sess.PrincipalID,
				AuthMethod:  sess.AuthMethod,
				ClientIP:    s.deps.Resolver.ClientIP(r),
				Result:      "ok",
			})
		}
		_ = s.deps.Sessions.Destroy(r.Context(), cookie.Value)
	}

	http.SetCookie(w, s.deps.Sessions.ClearCookie())

	// Forgetting the local session without telling the provider would leave the person
	// still signed in there, which is not what anyone means by signing out.
	if s.deps.Provider != nil {
		if url := s.deps.Provider.EndSessionURL("", ""); url != "" {
			http.Redirect(w, r, url, http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/admin/signin", http.StatusSeeOther)
}

func splitLoginState(raw string) (state, nonce, verifier, purpose string, ok bool) {
	parts := splitN(raw, '.', 4)
	if len(parts) != 4 {
		return "", "", "", "", false
	}
	// All three must be present. An empty state would compare equal to a callback that
	// carries no state parameter at all, which is the one comparison standing between a
	// response and the browser it was meant for. The purpose may be empty: that is what
	// an ordinary administrative sign-in looks like.
	if parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", "", false
	}
	return parts[0], parts[1], parts[2], parts[3], true
}

func splitN(s string, sep byte, n int) []string {
	out := make([]string, 0, n)
	start := 0
	for i := 0; i < len(s) && len(out) < n-1; i++ {
		if s[i] == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func joinAMR(values []string) string {
	out := ""
	for i, v := range values {
		if i > 0 {
			out += " "
		}
		out += v
	}
	return out
}
