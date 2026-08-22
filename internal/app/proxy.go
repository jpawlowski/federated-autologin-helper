package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/proxy"
	"github.com/jpawlowski/federated-autologin-helper/internal/session"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// proxyConfigFile is the shape of the file describing proxied applications.
//
// A file rather than environment variables: this is a list of structured entries, and
// cramming it into an environment string would be worse for everybody.
type proxyConfigFile struct {
	Apps []struct {
		Name          string `json:"name"`
		Upstream      string `json:"upstream"`
		Mount         string `json:"mount"`
		LoginPath     string `json:"login_path"`
		SuccessPath   string `json:"success_path"`
		HostPattern   string `json:"host_pattern"`
		UsernameField string `json:"username_field"`
		PasswordField string `json:"password_field"`
		TOTPField     string `json:"totp_field"`
		SessionTTL    string `json:"session_ttl"`
	} `json:"apps"`
}

// MountProxies registers the reverse-proxied applications, if any are configured.
//
// This is the one mode where the password never reaches the browser, and therefore the
// only one that closes the residual risk in ADR 0001. It costs a per-application sign-in
// flow and cannot handle applications that sign in through JavaScript, which is why it is
// optional and the extension remains the primary path.
func (a *App) MountProxies(ctx context.Context, mux *http.ServeMux) error {
	if a.Config.ProxyConfigPath == "" {
		return nil
	}

	raw, err := os.ReadFile(a.Config.ProxyConfigPath)
	if err != nil {
		return fmt.Errorf("reading the proxy configuration: %w", err)
	}

	var file proxyConfigFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return fmt.Errorf("reading the proxy configuration: %w", err)
	}

	for _, entry := range file.Apps {
		upstream, err := url.Parse(entry.Upstream)
		if err != nil {
			return fmt.Errorf("proxy %q: %q is not a URL: %w", entry.Name, entry.Upstream, err)
		}

		ttl := time.Duration(0)
		if entry.SessionTTL != "" {
			if ttl, err = time.ParseDuration(entry.SessionTTL); err != nil {
				return fmt.Errorf("proxy %q: session_ttl %q is not a duration: %w", entry.Name, entry.SessionTTL, err)
			}
		}

		p, err := proxy.New(proxy.App{
			Name:          entry.Name,
			Upstream:      upstream,
			LoginPath:     entry.LoginPath,
			SuccessPath:   entry.SuccessPath,
			HostPattern:   entry.HostPattern,
			UsernameField: entry.UsernameField,
			PasswordField: entry.PasswordField,
			TOTPField:     entry.TOTPField,
			SessionTTL:    ttl,
		}, a.Vault, a.Logger, a.Source.Clock, a.Recorder)
		if err != nil {
			return err
		}

		mount := entry.Mount
		if mount == "" {
			mount = "/proxy/" + entry.Name
		}
		mux.Handle(mount+"/", http.StripPrefix(mount, p.Handler(a.identifyForProxy)))

		a.Logger.Info("proxying an application",
			"name", entry.Name, "mount", mount, "upstream", upstream.Host)
		a.proxies = append(a.proxies, p)
	}

	return nil
}

// identifyForProxy resolves the browser's FALH session to a requester.
//
// The proxy path uses the ordinary administration session cookie, because the browser is
// talking to FALH directly here rather than through the extension.
func (a *App) identifyForProxy(r *http.Request) (vault.Requester, bool) {
	cookie, err := r.Cookie(session.CookieName)
	if err != nil {
		return vault.Requester{}, false
	}

	sess, err := a.Sessions.Load(r.Context(), cookie.Value)
	if err != nil {
		return vault.Requester{}, false
	}

	var groupsJSON string
	if err := a.DB.QueryRowContext(r.Context(),
		"SELECT last_groups_json FROM principals WHERE id = ?", sess.PrincipalID).Scan(&groupsJSON); err != nil {
		return vault.Requester{}, false
	}
	var groups []string
	_ = json.Unmarshal([]byte(groupsJSON), &groups)

	var subject string
	_ = a.DB.QueryRowContext(r.Context(),
		"SELECT subject FROM principal_bindings WHERE principal_id = ? AND kind = 'oidc' LIMIT 1",
		sess.PrincipalID).Scan(&subject)

	return vault.Requester{
		PrincipalID: sess.PrincipalID,
		Subject:     subject,
		Groups:      groups,
	}, true
}

// SweepProxySessions discards expired upstream sessions.
func (a *App) SweepProxySessions() int {
	total := 0
	for _, p := range a.proxies {
		total += p.Sweep()
	}
	return total
}
