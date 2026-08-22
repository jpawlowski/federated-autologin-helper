// Package enrol handles arriving from an identity provider's application portal:
// recognising whether the extension is ready, guiding an installation when it is not, and
// sending somebody on to the application they actually clicked.
//
// Two constraints shape everything here.
//
// A web page cannot detect a browser extension in any way that works across browsers.
// Chrome can be probed through web_accessible_resources because the server knows the
// extension identifier; Firefox assigns a random per-profile UUID that a page cannot
// construct, and has no externally_connectable. So detection is a handshake with a
// deadline rather than a probe, and a silent extension is treated the same as an absent
// one — both need the same guidance anyway.
//
// The target is remembered as a credential identifier, never a URL. A parameter that could
// carry a URL would be an open redirect, at precisely the moment somebody is being asked to
// trust this.
package enrol

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

var (
	// ErrNoTarget reports an unknown, expired or already-used enrollment token.
	ErrNoTarget = errors.New("enrol: that setup link is not valid any more")

	// ErrNotEntitled reports that the person is not entitled to the credential they were
	// heading for.
	ErrNotEntitled = errors.New("enrol: you are not entitled to that application")
)

// TargetLifetime is how long a remembered target stays usable. Long enough to install an
// extension, short enough that a link left in a browser history is worthless.
const TargetLifetime = 20 * time.Minute

// Discovery is the public configuration document served at
// /.well-known/falh-configuration.
//
// Its existence is what lets the extension be configured from an origin alone: everything
// else it needs is here, so somebody who can read the address bar has supplied enough.
//
// It carries no secrets and must be readable before any sign-in. It does reveal that an
// organisation runs FALH and which identity provider it uses, which is the price and is
// stated in the documentation rather than glossed over.
type Discovery struct {
	Server     string `json:"server"`
	Label      string `json:"label,omitempty"`
	Issuer     string `json:"issuer"`
	ClientID   string `json:"client_id"`
	Audience   string `json:"audience,omitempty"`
	APIVersion string `json:"api_version"`

	// ExtensionIDs lets the enrollment page construct a link into the extension's own
	// setup page on browsers where that is possible.
	ExtensionIDs map[string]string `json:"extension_ids,omitempty"`
}

// Target is where somebody was heading.
type Target struct {
	CredentialID string
	Label        string
	Host         string
	LaunchURL    string
}

// Service issues and redeems enrollment targets.
type Service struct {
	db       *sql.DB
	clock    clock.Clock
	rand     io.Reader
	resolver *vault.Resolver
}

// NewService builds one.
func NewService(db *sql.DB, src clock.Source, resolver *vault.Resolver) *Service {
	return &Service{db: db, clock: src.Clock, rand: src.Rand, resolver: resolver}
}

// Remember records where somebody was heading, returning a single-use token.
//
// Entitlement is checked here rather than on redemption. Handing out a token for something
// the person may not have, and refusing only at the end, would walk them through an entire
// installation before telling them it was pointless.
func (s *Service) Remember(ctx context.Context, who vault.Requester, credentialID string) (string, *Target, error) {
	target, err := s.resolveTarget(ctx, who, credentialID)
	if err != nil {
		return "", nil, err
	}

	token, err := s.newToken()
	if err != nil {
		return "", nil, err
	}

	now := s.clock.Now().UTC()
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO enrolment_targets (id, principal_id, credential_id, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?)`,
		token, who.PrincipalID, credentialID, ts(now), ts(now.Add(TargetLifetime)),
	); err != nil {
		return "", nil, fmt.Errorf("enrol: remembering the target: %w", err)
	}

	return token, target, nil
}

// Redeem consumes a token and reports where to send the person.
//
// Entitlement is checked again, because a group can change between the two, and the second
// check is the one that matters.
func (s *Service) Redeem(ctx context.Context, who vault.Requester, token string) (*Target, error) {
	var credentialID, principalID, expiresAt string
	var consumedAt sql.NullString

	err := s.db.QueryRowContext(ctx, `
		SELECT credential_id, principal_id, expires_at, consumed_at
		FROM enrolment_targets WHERE id = ?`, token,
	).Scan(&credentialID, &principalID, &expiresAt, &consumedAt)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNoTarget
	case err != nil:
		return nil, fmt.Errorf("enrol: reading the target: %w", err)
	case consumedAt.Valid:
		return nil, ErrNoTarget
	}

	if expiry, err := time.Parse(time.RFC3339Nano, expiresAt); err != nil || s.clock.Now().UTC().After(expiry) {
		return nil, ErrNoTarget
	}

	// A token issued to one person must not work for another, however it was obtained.
	if principalID != "" && principalID != who.PrincipalID {
		return nil, ErrNoTarget
	}

	target, err := s.resolveTarget(ctx, who, credentialID)
	if err != nil {
		return nil, err
	}

	if _, err := s.db.ExecContext(ctx,
		"UPDATE enrolment_targets SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
		ts(s.clock.Now().UTC()), token); err != nil {
		return nil, fmt.Errorf("enrol: consuming the target: %w", err)
	}

	return target, nil
}

// resolveTarget turns a credential identifier into somewhere to send a browser, checking
// entitlement on the way.
func (s *Service) resolveTarget(ctx context.Context, who vault.Requester, credentialID string) (*Target, error) {
	var label, hostPattern string
	var launchURL sql.NullString

	err := s.db.QueryRowContext(ctx, `
		SELECT label, host_pattern, launch_url FROM credentials WHERE id = ? AND enabled = 1`,
		credentialID).Scan(&label, &hostPattern, &launchURL)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNoTarget
	case err != nil:
		return nil, fmt.Errorf("enrol: reading the credential: %w", err)
	}

	// The destination is worked out first. A credential with no usable address is a
	// configuration problem, and reporting it as "you are not entitled" would send an
	// administrator looking in entirely the wrong place.
	destination, err := destinationFor(hostPattern, launchURL.String)
	if err != nil {
		return nil, err
	}

	parsed, err := url.Parse(destination)
	if err != nil {
		return nil, fmt.Errorf("enrol: the destination is not a URL: %w", err)
	}

	// Entitlement is checked against the host somebody would actually be sent to, not
	// against the pattern. Those can differ, and the destination is the one that matters.
	candidate, err := s.resolver.Find(ctx, who, parsed.Hostname())
	if err != nil || candidate.ID != credentialID {
		return nil, ErrNotEntitled
	}

	return &Target{
		CredentialID: credentialID,
		Label:        label,
		Host:         parsed.Hostname(),
		LaunchURL:    destination,
	}, nil
}

// destinationFor works out where to send the browser.
//
// A stored launch address is used when there is one, and is validated rather than trusted:
// it comes from an administrator, but a mistyped one would otherwise become a redirect to
// wherever it happens to point.
//
// Without one, an exact host pattern is enough. A wildcard is not — it names a set, and
// guessing a member of it is how somebody ends up on the wrong system.
func destinationFor(hostPattern, launchURL string) (string, error) {
	if launchURL != "" {
		parsed, err := url.Parse(launchURL)
		if err != nil {
			return "", fmt.Errorf("enrol: the configured address for this application is not a URL: %w", err)
		}
		if parsed.Scheme != "https" && parsed.Scheme != "http" {
			return "", errors.New("enrol: the configured address for this application is not a web address")
		}
		if parsed.Host == "" {
			return "", errors.New("enrol: the configured address for this application names no host")
		}
		if !vault.MatchHost(hostPattern, parsed.Hostname()) {
			// Catches an address that has drifted from the credential it belongs to,
			// which would otherwise send somebody somewhere the credential does not cover.
			return "", fmt.Errorf("enrol: the configured address %q is outside the credential's host pattern %q",
				parsed.Host, hostPattern)
		}
		return parsed.String(), nil
	}

	if strings.Contains(hostPattern, "*") {
		return "", fmt.Errorf(
			"enrol: %q matches several hosts, so there is no single place to send anybody; give this credential a launch address",
			hostPattern)
	}
	return "https://" + hostPattern + "/", nil
}

// Sweep removes expired and consumed targets.
func (s *Service) Sweep(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		"DELETE FROM enrolment_targets WHERE expires_at < ? OR consumed_at IS NOT NULL",
		ts(s.clock.Now().UTC()))
	if err != nil {
		return 0, fmt.Errorf("enrol: sweeping targets: %w", err)
	}
	return res.RowsAffected()
}

func (s *Service) newToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := io.ReadFull(s.rand, buf); err != nil {
		return "", fmt.Errorf("enrol: generating a token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
