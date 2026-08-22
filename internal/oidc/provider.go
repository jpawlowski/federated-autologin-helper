package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Settings configures the connection to one identity provider.
//
// Every endpoint is taken from the discovery document; nothing is hard-coded. That is
// what allows five different providers to work without special cases, and it is why a
// capability the provider does not advertise is skipped rather than assumed.
type Settings struct {
	IssuerURL string

	// AdminClientID and AdminClientSecret authenticate the confidential client used by
	// the administration interface.
	AdminClientID     string
	AdminClientSecret string

	// ExtensionClientID is the public client the browser extension uses with PKCE.
	ExtensionClientID string

	// ExtensionAudience is what the API expects in a token: an api:// identifier on
	// Entra, a client or project identifier elsewhere. Every provider needs an
	// explicit step to emit it, or the audience is something useless like "account".
	ExtensionAudience string

	// AcceptedIssuers covers providers that issue tokens under more than one issuer.
	// Entra emits v1 tokens under sts.windows.net until accessTokenAcceptedVersion is
	// set to 2, and the resulting failure is otherwise inexplicable.
	AcceptedIssuers []string

	GroupsClaim string
	GroupsShape ClaimShape

	// AdminStrength is the authentication strength required to reach the
	// administration interface.
	AdminStrength StrengthRequirement

	// AdminMaxAge forces a fresh sign-in when set.
	AdminMaxAge time.Duration

	RedirectURL string
	Scopes      []string
}

// Provider is a configured identity provider.
type Provider struct {
	settings Settings
	provider *gooidc.Provider
	verifier *gooidc.IDTokenVerifier
	oauth    oauth2.Config
	metadata Metadata
}

// Metadata is the part of the discovery document FALH acts on.
type Metadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	EndSessionEndpoint                         string   `json:"end_session_endpoint"`
	RevocationEndpoint                         string   `json:"revocation_endpoint"`
	IntrospectionEndpoint                      string   `json:"introspection_endpoint"`
	PushedAuthorizationRequestEndpoint         string   `json:"pushed_authorization_request_endpoint"`
	BackchannelLogoutSupported                 bool     `json:"backchannel_logout_supported"`
	BackchannelLogoutSessionSupported          bool     `json:"backchannel_logout_session_supported"`
	FrontchannelLogoutSupported                bool     `json:"frontchannel_logout_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

// Discover contacts the identity provider and prepares everything derived from its
// metadata.
func Discover(ctx context.Context, s Settings) (*Provider, error) {
	if s.IssuerURL == "" {
		return nil, errors.New("oidc: no issuer configured")
	}

	provider, err := gooidc.NewProvider(ctx, s.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery against %s: %w", s.IssuerURL, err)
	}

	var meta Metadata
	if err := provider.Claims(&meta); err != nil {
		return nil, fmt.Errorf("oidc: reading discovery metadata: %w", err)
	}

	// PKCE is not optional here. A public client without it is vulnerable to code
	// interception, and every supported provider offers it.
	if len(meta.CodeChallengeMethodsSupported) > 0 && !containsFold(meta.CodeChallengeMethodsSupported, "S256") {
		return nil, fmt.Errorf("oidc: %s does not advertise PKCE with S256, which FALH requires", s.IssuerURL)
	}

	scopes := s.Scopes
	if len(scopes) == 0 {
		scopes = []string{gooidc.ScopeOpenID, "profile", "email"}
	}

	return &Provider{
		settings: s,
		provider: provider,
		verifier: provider.Verifier(&gooidc.Config{ClientID: s.AdminClientID}),
		metadata: meta,
		oauth: oauth2.Config{
			ClientID:     s.AdminClientID,
			ClientSecret: s.AdminClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  s.RedirectURL,
			Scopes:       scopes,
		},
	}, nil
}

// Metadata reports what the provider advertises.
func (p *Provider) Metadata() Metadata { return p.metadata }

// Settings reports the configuration in use.
func (p *Provider) Settings() Settings { return p.settings }

// AuthCodeURL builds the authorization request for the administration sign-in.
//
// It asks for the configured authentication strength up front, using acr_values and,
// where an Entra-style authentication context is configured, the claims parameter.
// Asking is not enough on its own — the result is verified in the token — but a provider
// that is told what is wanted can prompt for it rather than fail afterwards.
func (p *Provider) AuthCodeURL(state, nonce, codeChallenge string) string {
	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	}

	if acr := p.settings.AdminStrength.AcceptedACR; len(acr) > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", strings.Join(acr, " ")))
		if claims := entraAuthContextClaims(acr); claims != "" {
			opts = append(opts, oauth2.SetAuthURLParam("claims", claims))
		}
	}
	if p.settings.AdminMaxAge > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", fmt.Sprintf("%d", int(p.settings.AdminMaxAge.Seconds()))))
	}

	return p.oauth.AuthCodeURL(state, opts...)
}

// entraAuthContextClaims renders the claims parameter Entra needs for an authentication
// context. Other providers ignore it, so it costs nothing to send.
func entraAuthContextClaims(acrValues []string) string {
	type essential struct {
		Essential bool     `json:"essential"`
		Values    []string `json:"values"`
	}
	body := map[string]map[string]essential{
		"id_token": {"acrs": {Essential: true, Values: acrValues}},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return ""
	}
	return string(raw)
}

// Exchange trades an authorization code for tokens and verifies the identity token.
func (p *Provider) Exchange(ctx context.Context, code, codeVerifier, nonce string) (*Identity, error) {
	token, err := p.oauth.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
	if err != nil {
		return nil, fmt.Errorf("oidc: exchanging the authorization code: %w", err)
	}

	rawID, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("oidc: the token response carried no id_token")
	}

	idToken, err := p.verifier.Verify(ctx, rawID)
	if err != nil {
		return nil, fmt.Errorf("oidc: verifying the identity token: %w", err)
	}
	// The nonce ties this token to the request we started. Verifying it is what makes
	// the value worth sending in the first place.
	if idToken.Nonce != nonce {
		return nil, errors.New("oidc: the identity token nonce does not match the request")
	}

	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("oidc: reading token claims: %w", err)
	}

	return p.identityFrom(idToken.Subject, claims)
}

// VerifyIDToken checks a token the extension obtained itself through PKCE.
//
// The extension runs its own flow against the identity provider, so what arrives here is
// already signed by the provider; this confirms that, and confirms it was issued to our
// public client rather than to some other application the user also uses.
func (p *Provider) VerifyIDToken(ctx context.Context, raw string) (*Identity, error) {
	audience := p.settings.ExtensionClientID
	if audience == "" {
		return nil, errors.New("oidc: no extension client is configured")
	}

	verifier := p.provider.Verifier(&gooidc.Config{ClientID: audience})
	token, err := verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("oidc: verifying the extension token: %w", err)
	}

	var claims map[string]any
	if err := token.Claims(&claims); err != nil {
		return nil, fmt.Errorf("oidc: reading token claims: %w", err)
	}

	// With more than one audience the token was minted for several parties, and only
	// the authorised party tells us which one asked for it.
	if azp, ok := claims["azp"].(string); ok && azp != "" && azp != audience {
		return nil, fmt.Errorf("oidc: the token was issued to %q, not to the configured extension client", azp)
	}

	return p.identityFrom(token.Subject, claims)
}

// Identity is a verified sign-in.
type Identity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	DisplayName   string
	Groups        []string
	SessionID     string
	Strength      Strength
	Claims        map[string]any
}

func (p *Provider) identityFrom(subject string, claims map[string]any) (*Identity, error) {
	groups, err := ExtractGroups(claims, p.settings.GroupsClaim, p.settings.GroupsShape)
	if err != nil {
		return nil, err
	}

	id := &Identity{
		Issuer:      p.metadata.Issuer,
		Subject:     subject,
		Groups:      groups,
		Strength:    StrengthFromClaims(claims),
		Claims:      claims,
		Email:       stringClaim(claims, "email"),
		DisplayName: firstNonEmpty(stringClaim(claims, "name"), stringClaim(claims, "preferred_username")),
		// The session identifier is what lets a back-channel logout token be matched
		// to one session rather than all of a person's sessions.
		SessionID: stringClaim(claims, "sid"),
	}
	if v, ok := claims["email_verified"].(bool); ok {
		id.EmailVerified = v
	}
	return id, nil
}

// EndSessionURL builds the RP-initiated logout redirect, or "" when the provider does
// not offer one. Forgetting the local session without telling the provider would leave
// the person still signed in there.
func (p *Provider) EndSessionURL(idTokenHint, postLogoutRedirect string) string {
	if p.metadata.EndSessionEndpoint == "" {
		return ""
	}
	sep := "?"
	if strings.Contains(p.metadata.EndSessionEndpoint, "?") {
		sep = "&"
	}
	url := p.metadata.EndSessionEndpoint + sep + "id_token_hint=" + idTokenHint
	if postLogoutRedirect != "" {
		url += "&post_logout_redirect_uri=" + postLogoutRedirect
	}
	return url
}

// RevokeToken calls the revocation endpoint if the provider offers one, so a signed-out
// session cannot be quietly refreshed there.
func (p *Provider) RevokeToken(ctx context.Context, client *http.Client, token, hint string) error {
	if p.metadata.RevocationEndpoint == "" {
		return nil
	}
	form := strings.NewReader("token=" + token + "&token_type_hint=" + hint)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.metadata.RevocationEndpoint, form)
	if err != nil {
		return fmt.Errorf("oidc: building the revocation request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(p.settings.AdminClientID, p.settings.AdminClientSecret)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("oidc: revoking the token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return nil
}

func stringClaim(claims map[string]any, key string) string {
	v, _ := claims[key].(string)
	return v
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func containsFold(haystack []string, needle string) bool {
	for _, v := range haystack {
		if strings.EqualFold(v, needle) {
			return true
		}
	}
	return false
}
