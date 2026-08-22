package oidc

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
)

// backchannelLogoutEvent is the event identifier a logout token must carry.
const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

var (
	// ErrNotALogoutToken reports a token that is not a back-channel logout token.
	ErrNotALogoutToken = errors.New("oidc: not a back-channel logout token")

	// ErrLogoutTokenReplayed reports a token already acted on.
	ErrLogoutTokenReplayed = errors.New("oidc: this logout token has already been processed")
)

// LogoutNotice is what a verified logout token asks for.
type LogoutNotice struct {
	// SessionID names one session. When present, only that session ends.
	SessionID string

	// Subject names a person. Without a session identifier, every session they hold
	// ends.
	Subject string
}

// LogoutVerifier validates back-channel logout tokens.
//
// This is the primary logout channel: server to server, unaffected by cookie policy.
// Front-channel logout works only while third-party cookies do, which is increasingly
// not the case, so it is a fallback rather than the foundation. And even where a provider
// sends nothing at all, the periodic revalidation of extension sessions bounds how long a
// signed-out session can survive.
type LogoutVerifier struct {
	db       *sql.DB
	clock    clock.Clock
	verifier *gooidc.IDTokenVerifier
	issuer   string
}

// NewLogoutVerifier builds a verifier for one provider.
func NewLogoutVerifier(db *sql.DB, c clock.Clock, provider *Provider, audience string) *LogoutVerifier {
	return &LogoutVerifier{
		db:     db,
		clock:  c,
		issuer: provider.metadata.Issuer,
		verifier: provider.provider.Verifier(&gooidc.Config{
			ClientID: audience,
			// A logout token is not an identity token: it has no subject requirement
			// of its own and carries no nonce, so those checks are skipped here and
			// replaced by the ones below.
			SkipIssuerCheck: false,
		}),
	}
}

// Verify checks a logout token and reports what it asks for.
func (v *LogoutVerifier) Verify(ctx context.Context, raw string) (*LogoutNotice, error) {
	token, err := v.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("oidc: verifying the logout token: %w", err)
	}

	var claims struct {
		Events map[string]json.RawMessage `json:"events"`
		SID    string                     `json:"sid"`
		Nonce  string                     `json:"nonce"`
		JTI    string                     `json:"jti"`
		Sub    string                     `json:"sub"`
	}
	if err := token.Claims(&claims); err != nil {
		return nil, fmt.Errorf("oidc: reading the logout token: %w", err)
	}

	if _, ok := claims.Events[backchannelLogoutEvent]; !ok {
		return nil, fmt.Errorf("%w: the events claim does not name a back-channel logout", ErrNotALogoutToken)
	}
	// The specification forbids a nonce here. Its presence means an identity token is
	// being passed off as a logout token, which would let anyone holding one end
	// somebody else's sessions.
	if claims.Nonce != "" {
		return nil, fmt.Errorf("%w: a logout token must not carry a nonce", ErrNotALogoutToken)
	}
	if claims.SID == "" && claims.Sub == "" {
		return nil, fmt.Errorf("%w: neither a session identifier nor a subject", ErrNotALogoutToken)
	}

	if err := v.rememberToken(ctx, claims.JTI); err != nil {
		return nil, err
	}

	return &LogoutNotice{SessionID: claims.SID, Subject: claims.Sub}, nil
}

// rememberToken records the identifier so the same notice cannot be replayed.
func (v *LogoutVerifier) rememberToken(ctx context.Context, jti string) error {
	if jti == "" {
		// Without an identifier there is nothing to deduplicate on. Ending sessions is
		// idempotent, so this is accepted rather than refused, but it is worth knowing
		// that the provider omits it.
		return nil
	}

	res, err := v.db.ExecContext(ctx,
		"INSERT OR IGNORE INTO logout_tokens_seen (jti, iss, received_at) VALUES (?, ?, ?)",
		jti, v.issuer, v.clock.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("oidc: recording the logout token: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLogoutTokenReplayed
	}
	return nil
}

// SweepSeenTokens discards logout token identifiers older than the window in which a
// replay could still matter.
func (v *LogoutVerifier) SweepSeenTokens(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := v.clock.Now().UTC().Add(-olderThan).Format(time.RFC3339Nano)
	res, err := v.db.ExecContext(ctx, "DELETE FROM logout_tokens_seen WHERE received_at < ?", cutoff)
	if err != nil {
		return 0, fmt.Errorf("oidc: sweeping logout tokens: %w", err)
	}
	return res.RowsAffected()
}
