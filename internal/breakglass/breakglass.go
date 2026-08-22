// Package breakglass implements passkey-only local sign-in for owners.
//
// This is the path that keeps FALH administrable when the identity provider is down or
// misconfigured. It bypasses federation, which makes it the highest-privilege capability
// in the system, so everything here is deliberately narrow: WebAuthn only, owners only,
// short sessions, and every use raises a security event. See ADR 0006.
//
// There is no password, no recovery code and no fallback. Adding one would put the
// weakest link in a system built to remove passwords.
package breakglass

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
)

var (
	// ErrDisabled reports that break-glass is not switched on. It is off by default.
	ErrDisabled = errors.New("breakglass: not enabled")

	// ErrNotOwner reports that the principal may not sign in locally.
	ErrNotOwner = errors.New("breakglass: only owners may sign in locally")

	// ErrSnapshotStale reports that the cached role snapshot is too old to rely on.
	// Without this bound, someone who left the organisation months ago would keep a
	// working key indefinitely, since the identity provider is by definition not
	// available to contradict it.
	ErrSnapshotStale = errors.New("breakglass: the cached role snapshot is too old to be trusted")

	// ErrSourceNotAllowed reports that the request did not come from a permitted
	// network.
	ErrSourceNotAllowed = errors.New("breakglass: this source address is not permitted")
)

// Options configures the local sign-in path.
type Options struct {
	// Enabled must be set explicitly. The default is off.
	Enabled bool

	// RelyingPartyID is the host passkeys are bound to. Changing it invalidates every
	// registered key, so it is settled before owners enrol.
	RelyingPartyID   string
	RelyingPartyName string
	Origins          []string

	// AllowedAAGUIDs restricts which authenticator models may be enrolled. Empty
	// allows any.
	AllowedAAGUIDs []string

	// AllowedSourceCIDRs restricts where a local sign-in may come from. Empty allows
	// any.
	AllowedSourceCIDRs []string

	// RoleSnapshotMaxAge bounds how long a cached owner role stays usable.
	RoleSnapshotMaxAge time.Duration

	// FourEyes requires two distinct passkeys within a short window.
	FourEyes bool
}

func (o Options) withDefaults() Options {
	if o.RoleSnapshotMaxAge == 0 {
		o.RoleSnapshotMaxAge = 30 * 24 * time.Hour
	}
	if o.RelyingPartyName == "" {
		o.RelyingPartyName = "Federated AutoLogin Helper"
	}
	return o
}

// Service handles enrolment and local sign-in.
type Service struct {
	db         *sql.DB
	clock      clock.Clock
	rand       io.Reader
	opts       Options
	webauthn   *webauthn.WebAuthn
	principals *principal.Store
}

// New builds a Service.
func New(db *sql.DB, src clock.Source, principals *principal.Store, opts Options) (*Service, error) {
	opts = opts.withDefaults()

	if opts.Enabled && opts.RelyingPartyID == "" {
		return nil, errors.New("breakglass: enabled but no relying party identifier configured; set FALH_PUBLIC_URL")
	}

	var w *webauthn.WebAuthn
	if opts.Enabled {
		var err error
		w, err = webauthn.New(&webauthn.Config{
			RPID:          opts.RelyingPartyID,
			RPDisplayName: opts.RelyingPartyName,
			RPOrigins:     opts.Origins,
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				// Discoverable credentials plus required user verification is what
				// makes this genuinely passwordless, and WebAuthn's origin binding
				// makes it phishing-resistant by construction.
				ResidentKey:      protocol.ResidentKeyRequirementRequired,
				UserVerification: protocol.VerificationRequired,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("breakglass: configuring WebAuthn: %w", err)
		}
	}

	return &Service{db: db, clock: src.Clock, rand: src.Rand, opts: opts, webauthn: w, principals: principals}, nil
}

// Enabled reports whether local sign-in is available.
func (s *Service) Enabled() bool { return s.opts.Enabled }

// CheckSource enforces the network restriction, if one is configured.
func (s *Service) CheckSource(remoteAddr string) error {
	if len(s.opts.AllowedSourceCIDRs) == 0 {
		return nil
	}

	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%w: %q is not an address", ErrSourceNotAllowed, remoteAddr)
	}

	for _, raw := range s.opts.AllowedSourceCIDRs {
		_, network, err := net.ParseCIDR(raw)
		if err != nil {
			return fmt.Errorf("breakglass: %q in the allowed sources is not a network: %w", raw, err)
		}
		if network.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrSourceNotAllowed, host)
}

// user adapts a principal to the WebAuthn library's expectations.
type user struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return u.id }
func (u *user) WebAuthnName() string                       { return u.name }
func (u *user) WebAuthnDisplayName() string                { return u.displayName }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// BeginRegistration starts enrolling a passkey for an owner.
func (s *Service) BeginRegistration(ctx context.Context, principalID string) (*protocol.CredentialCreation, webauthn.SessionData, error) {
	if !s.opts.Enabled {
		return nil, webauthn.SessionData{}, ErrDisabled
	}

	u, err := s.loadUser(ctx, principalID)
	if err != nil {
		return nil, webauthn.SessionData{}, err
	}

	options, sessionData, err := s.webauthn.BeginRegistration(u,
		webauthn.WithExclusions(credentialDescriptors(u.credentials)))
	if err != nil {
		return nil, webauthn.SessionData{}, fmt.Errorf("breakglass: beginning registration: %w", err)
	}
	return options, *sessionData, nil
}

// FinishRegistration stores a newly enrolled passkey.
func (s *Service) FinishRegistration(ctx context.Context, principalID string, sessionData webauthn.SessionData, response *protocol.ParsedCredentialCreationData) error {
	if !s.opts.Enabled {
		return ErrDisabled
	}

	u, err := s.loadUser(ctx, principalID)
	if err != nil {
		return err
	}

	credential, err := s.webauthn.CreateCredential(u, sessionData, response)
	if err != nil {
		return fmt.Errorf("breakglass: completing registration: %w", err)
	}

	if err := s.checkAAGUID(credential.Authenticator.AAGUID); err != nil {
		return err
	}

	id, err := s.newID()
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO principal_bindings
			(id, principal_id, kind, webauthn_credential_id, public_key, aaguid, sign_count, created_at)
		VALUES (?, ?, 'passkey', ?, ?, ?, ?, ?)`,
		id, principalID, credential.ID, credential.PublicKey,
		base64.RawURLEncoding.EncodeToString(credential.Authenticator.AAGUID),
		credential.Authenticator.SignCount, ts(s.clock.Now()),
	); err != nil {
		return fmt.Errorf("breakglass: storing the passkey: %w", err)
	}
	return nil
}

func (s *Service) checkAAGUID(aaguid []byte) error {
	if len(s.opts.AllowedAAGUIDs) == 0 {
		return nil
	}
	encoded := base64.RawURLEncoding.EncodeToString(aaguid)
	for _, allowed := range s.opts.AllowedAAGUIDs {
		if allowed == encoded {
			return nil
		}
	}
	return fmt.Errorf("breakglass: this authenticator model (%s) is not among the permitted ones", encoded)
}

// BeginLogin starts a local sign-in. Discoverable credentials mean no user name is
// supplied, which also removes any opportunity to enumerate accounts.
func (s *Service) BeginLogin() (*protocol.CredentialAssertion, webauthn.SessionData, error) {
	if !s.opts.Enabled {
		return nil, webauthn.SessionData{}, ErrDisabled
	}
	options, sessionData, err := s.webauthn.BeginDiscoverableLogin()
	if err != nil {
		return nil, webauthn.SessionData{}, fmt.Errorf("breakglass: beginning sign-in: %w", err)
	}
	return options, *sessionData, nil
}

// FinishLogin completes a local sign-in and reports the principal and the roles recorded
// at their last federated sign-in.
func (s *Service) FinishLogin(ctx context.Context, sessionData webauthn.SessionData, response *protocol.ParsedCredentialAssertionData) (*principal.Principal, principal.RoleSet, error) {
	if !s.opts.Enabled {
		return nil, nil, ErrDisabled
	}

	var found *user
	credential, err := s.webauthn.ValidateDiscoverableLogin(
		func(rawID, userHandle []byte) (webauthn.User, error) {
			u, err := s.loadUserByHandle(ctx, userHandle)
			if err != nil {
				return nil, err
			}
			found = u
			return u, nil
		}, sessionData, response)
	if err != nil {
		return nil, nil, fmt.Errorf("breakglass: sign-in failed: %w", err)
	}

	principalID := string(found.id)
	p, roles, err := s.principals.ByID(ctx, principalID)
	if err != nil {
		return nil, nil, err
	}

	// The role comes from the snapshot taken at the last federated sign-in, because
	// the identity provider is by definition unavailable here. Bounding its age is what
	// stops a departed owner from keeping a working key.
	if !roles.Has(principal.RoleOwner) {
		return nil, nil, ErrNotOwner
	}
	if p.RolesChecked.IsZero() || s.clock.Now().UTC().Sub(p.RolesChecked) > s.opts.RoleSnapshotMaxAge {
		return nil, nil, fmt.Errorf("%w: last verified %s", ErrSnapshotStale, p.RolesChecked.Format(time.RFC3339))
	}

	if _, err := s.db.ExecContext(ctx,
		"UPDATE principal_bindings SET last_used_at = ?, sign_count = ? WHERE webauthn_credential_id = ?",
		ts(s.clock.Now()), credential.Authenticator.SignCount, credential.ID); err != nil {
		return nil, nil, fmt.Errorf("breakglass: recording the sign-in: %w", err)
	}

	return p, roles, nil
}

// OwnerCount reports how many owners currently hold a usable passkey.
func (s *Service) OwnerCount(ctx context.Context) (int, error) {
	return s.principals.CountOwnersWithPasskey(ctx)
}

// BelowFloor reports whether too few owners can sign in locally. A deployment in this
// state is one lost security key away from being locked out permanently, so the
// interface warns continuously rather than once.
func (s *Service) BelowFloor(ctx context.Context) (bool, int, error) {
	n, err := s.OwnerCount(ctx)
	if err != nil {
		return false, 0, err
	}
	return n < principal.MinimumOwnersWithPasskey, n, nil
}

func (s *Service) loadUser(ctx context.Context, principalID string) (*user, error) {
	var name, display string
	err := s.db.QueryRowContext(ctx,
		"SELECT COALESCE(email, ''), COALESCE(display_name, '') FROM principals WHERE id = ?",
		principalID).Scan(&name, &display)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, principal.ErrNotFound
	case err != nil:
		return nil, fmt.Errorf("breakglass: loading the principal: %w", err)
	}

	credentials, err := s.credentialsOf(ctx, principalID)
	if err != nil {
		return nil, err
	}
	return &user{id: []byte(principalID), name: name, displayName: display, credentials: credentials}, nil
}

func (s *Service) loadUserByHandle(ctx context.Context, handle []byte) (*user, error) {
	return s.loadUser(ctx, string(handle))
}

func (s *Service) credentialsOf(ctx context.Context, principalID string) ([]webauthn.Credential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT webauthn_credential_id, public_key, sign_count
		FROM principal_bindings
		WHERE principal_id = ? AND kind = 'passkey' AND disabled_at IS NULL`, principalID)
	if err != nil {
		return nil, fmt.Errorf("breakglass: loading passkeys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []webauthn.Credential
	for rows.Next() {
		var c webauthn.Credential
		var signCount uint32
		if err := rows.Scan(&c.ID, &c.PublicKey, &signCount); err != nil {
			return nil, fmt.Errorf("breakglass: loading passkeys: %w", err)
		}
		c.Authenticator.SignCount = signCount
		out = append(out, c)
	}
	return out, rows.Err()
}

func credentialDescriptors(credentials []webauthn.Credential) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(credentials))
	for _, c := range credentials {
		out = append(out, c.Descriptor())
	}
	return out
}

func (s *Service) newID() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(s.rand, buf); err != nil {
		return "", fmt.Errorf("breakglass: generating an identifier: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// MarshalSession stores WebAuthn challenge state between the two halves of a ceremony.
func MarshalSession(d webauthn.SessionData) (string, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return "", fmt.Errorf("breakglass: storing ceremony state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// UnmarshalSession restores it.
func UnmarshalSession(encoded string) (webauthn.SessionData, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return webauthn.SessionData{}, fmt.Errorf("breakglass: reading ceremony state: %w", err)
	}
	var d webauthn.SessionData
	if err := json.Unmarshal(raw, &d); err != nil {
		return webauthn.SessionData{}, fmt.Errorf("breakglass: reading ceremony state: %w", err)
	}
	return d, nil
}

// enrolmentWindow is how long a registration link stays usable.
const enrolmentWindow = 15 * time.Minute

// IssueEnrolmentToken creates a single-use link for registering a passkey.
//
// Short-lived and single-use because it is, for its lifetime, equivalent to owner access.
// It is printed to the console rather than emailed: there is no mail configuration at
// bootstrap, and a link like this has no business in an inbox.
func (s *Service) IssueEnrolmentToken(ctx context.Context, principalID string) (string, error) {
	if !s.opts.Enabled {
		return "", ErrDisabled
	}

	token, err := s.newID()
	if err != nil {
		return "", err
	}
	now := s.clock.Now().UTC()

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO learning_sessions (id, admin_sub, host, state, draft_flow_json, created_at, expires_at)
		VALUES (?, ?, 'breakglass-enrolment', 'recording', NULL, ?, ?)`,
		token, principalID, ts(now), ts(now.Add(enrolmentWindow)),
	); err != nil {
		return "", fmt.Errorf("breakglass: issuing the enrolment token: %w", err)
	}
	return token, nil
}

// RedeemEnrolmentToken exchanges a token for the principal it belongs to, consuming it.
func (s *Service) RedeemEnrolmentToken(ctx context.Context, token string) (string, error) {
	var principalID, expiresAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT admin_sub, expires_at FROM learning_sessions
		WHERE id = ? AND host = 'breakglass-enrolment' AND state = 'recording'`, token,
	).Scan(&principalID, &expiresAt)

	if err != nil {
		return "", errors.New("breakglass: that enrolment link is not valid")
	}

	expiry, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil || s.clock.Now().UTC().After(expiry) {
		_, _ = s.db.ExecContext(ctx, "UPDATE learning_sessions SET state = 'discarded' WHERE id = ?", token)
		return "", errors.New("breakglass: that enrolment link has expired; issue a new one")
	}

	// Single use: consumed on redemption, whatever happens next.
	if _, err := s.db.ExecContext(ctx,
		"UPDATE learning_sessions SET state = 'submitted' WHERE id = ?", token); err != nil {
		return "", fmt.Errorf("breakglass: consuming the enrolment token: %w", err)
	}
	return principalID, nil
}
