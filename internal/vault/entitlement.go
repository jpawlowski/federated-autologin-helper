package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

// Denial explains why a request was refused. It travels back to the caller so the audit
// entry and the message the user sees agree with each other.
type Denial struct {
	Reason audit.DenialReason
	Detail string
}

func (d *Denial) Error() string { return fmt.Sprintf("vault: %s: %s", d.Reason, d.Detail) }

// Requester is who is asking.
type Requester struct {
	PrincipalID string
	Subject     string
	Groups      []string
	ACR         string
}

// Candidate is a credential the requester might be entitled to.
type Candidate struct {
	ID           string
	Label        string
	HostPattern  string
	LaunchURL    string
	ProfileID    string
	UsernameRef  string
	PasswordRef  string
	TOTPSeedRef  string
	AllowedGroup string
	AllowedUser  string
	RequireACR   string
	Enabled      bool
	PausedReason string
	Personal     bool
}

// Resolved is a credential ready to be released.
type Resolved struct {
	Candidate
	Username string
	Password string
	OTP      *Code
}

// Resolver answers "may this person have the credential for this host, and which one".
type Resolver struct {
	db      *sql.DB
	secrets secrets.SecretStore
	clock   clock.Clock
}

// NewResolver builds a Resolver.
func NewResolver(db *sql.DB, store secrets.SecretStore, c clock.Clock) *Resolver {
	return &Resolver{db: db, secrets: store, clock: c}
}

// Find selects the credential a requester is entitled to for a host, without reading any
// secret material.
//
// Ordering: a personal credential beats a group one, because a personal account is a
// deliberate exception to the shared default. Within each kind the most specific host
// pattern wins, so a narrow entry is not shadowed by a broad wildcard.
func (r *Resolver) Find(ctx context.Context, who Requester, host string) (*Candidate, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+credentialColumns+`
		FROM credentials`)
	if err != nil {
		return nil, fmt.Errorf("vault: listing credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()

	held := make(map[string]bool, len(who.Groups))
	for _, g := range who.Groups {
		held[g] = true
	}

	var matches []Candidate
	sawHost := false

	for rows.Next() {
		var c Candidate
		if err := scanCandidate(rows, &c); err != nil {
			return nil, fmt.Errorf("vault: reading a credential: %w", err)
		}
		if !MatchHost(c.HostPattern, host) {
			continue
		}
		sawHost = true

		switch {
		case c.AllowedUser != "" && c.AllowedUser == who.Subject:
			c.Personal = true
			matches = append(matches, c)
		case c.AllowedGroup != "" && held[c.AllowedGroup]:
			matches = append(matches, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vault: listing credentials: %w", err)
	}

	if len(matches) == 0 {
		// The two cases are told apart deliberately: "there is nothing configured for
		// this host" and "there is, but not for you" are different problems, and an
		// administrator reading the audit trail needs to know which.
		if sawHost {
			return nil, &Denial{Reason: audit.DenyNoEntitlement, Detail: "no credential for this host is available to you"}
		}
		return nil, &Denial{Reason: audit.DenyNoCredential, Detail: "no credential is configured for this host"}
	}

	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].Personal != matches[j].Personal {
			return matches[i].Personal
		}
		return Specificity(matches[i].HostPattern) > Specificity(matches[j].HostPattern)
	})

	best := matches[0]
	switch {
	case !best.Enabled:
		return nil, &Denial{Reason: audit.DenyCredentialDisabled, Detail: "this credential is disabled"}
	case best.PausedReason != "":
		return nil, &Denial{Reason: audit.DenyCredentialPaused, Detail: best.PausedReason}
	}

	return &best, nil
}

// credentialColumns is the one column list both lookups read, so a column added for one
// cannot be forgotten by the other.
const credentialColumns = `id, label, host_pattern, COALESCE(launch_url, ''),
		       COALESCE(login_profile_id, ''),
		       username_ref, password_ref, COALESCE(totp_seed_ref, ''),
		       COALESCE(allowed_group, ''), COALESCE(allowed_user_sub, ''),
		       COALESCE(require_acr, ''), enabled, COALESCE(paused_reason, '')`

func scanCandidate(row interface{ Scan(...any) error }, c *Candidate) error {
	return row.Scan(&c.ID, &c.Label, &c.HostPattern, &c.LaunchURL, &c.ProfileID,
		&c.UsernameRef, &c.PasswordRef, &c.TOTPSeedRef,
		&c.AllowedGroup, &c.AllowedUser, &c.RequireACR, &c.Enabled, &c.PausedReason)
}

// FindByID answers whether this requester may use one particular credential.
//
// That is a different question from the one Find answers, and asking Find instead gets it
// wrong: somebody entitled to a group credential may also hold a personal one for the same
// host, and Find would rightly prefer the personal one — which says nothing about whether
// the group credential was theirs to use. Comparing Find's answer to an identifier would
// refuse them their own application.
func (r *Resolver) FindByID(ctx context.Context, who Requester, id string) (*Candidate, error) {
	var c Candidate
	err := scanCandidate(r.db.QueryRowContext(ctx,
		`SELECT `+credentialColumns+` FROM credentials WHERE id = ?`, id), &c)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, &Denial{Reason: audit.DenyNoCredential, Detail: "no such credential"}
	case err != nil:
		return nil, fmt.Errorf("vault: reading a credential: %w", err)
	}

	switch {
	case c.AllowedUser != "" && c.AllowedUser == who.Subject:
		c.Personal = true
	case c.AllowedGroup != "" && holds(who.Groups, c.AllowedGroup):
		// Entitled through the group.
	default:
		return nil, &Denial{Reason: audit.DenyNoEntitlement, Detail: "this credential is not available to you"}
	}

	switch {
	case !c.Enabled:
		return nil, &Denial{Reason: audit.DenyCredentialDisabled, Detail: "this credential is disabled"}
	case c.PausedReason != "":
		return nil, &Denial{Reason: audit.DenyCredentialPaused, Detail: c.PausedReason}
	}

	return &c, nil
}

func holds(groups []string, want string) bool {
	for _, g := range groups {
		if g == want {
			return true
		}
	}
	return false
}

// Release reads the secret material and computes the one-time code.
//
// This is the moment that counts as usage: the secret leaves the server here and nowhere
// else. The seed is read, used and discarded within this call — it is never sent to the
// browser, which is the one guarantee that survives the residual risk of vaulting.
func (r *Resolver) Release(ctx context.Context, c *Candidate) (*Resolved, error) {
	out := &Resolved{Candidate: *c}

	username, err := r.read(ctx, c.UsernameRef)
	if err != nil {
		return nil, err
	}
	out.Username = string(username)
	zero(username)

	password, err := r.read(ctx, c.PasswordRef)
	if err != nil {
		return nil, err
	}
	out.Password = string(password)
	zero(password)

	if c.TOTPSeedRef != "" {
		seed, err := r.read(ctx, c.TOTPSeedRef)
		if err != nil {
			return nil, err
		}
		code, err := ComputeTOTP(string(seed), r.clock.Now())
		zero(seed)
		if err != nil {
			return nil, err
		}
		out.OTP = &code
	}

	return out, nil
}

func (r *Resolver) read(ctx context.Context, raw string) ([]byte, error) {
	ref, err := secrets.ParseRef(raw)
	if err != nil {
		return nil, err
	}
	value, err := r.secrets.Get(ctx, ref)
	if err != nil {
		if errors.Is(err, secrets.ErrNotFound) {
			return nil, fmt.Errorf("vault: the stored secret %s is missing; the credential may need to be re-entered", ref)
		}
		return nil, err
	}
	return value, nil
}

// RecordFailure counts a failed sign-in and pauses the credential once the stored secret
// is clearly the problem.
//
// Only reasons that indicate a wrong secret pause anything. Pausing on a detection
// failure would take a working credential out of service because somebody redesigned a
// login page.
func (r *Resolver) RecordFailure(ctx context.Context, credentialID string, reason audit.FailureReason, threshold int, window time.Duration) (paused bool, err error) {
	if !audit.PausesCredential(reason) {
		return false, nil
	}

	now := r.clock.Now().UTC()

	var count int
	var windowStart sql.NullString
	if err := r.db.QueryRowContext(ctx,
		"SELECT fail_count, fail_window_start FROM credentials WHERE id = ?", credentialID,
	).Scan(&count, &windowStart); err != nil {
		return false, fmt.Errorf("vault: reading the failure count: %w", err)
	}

	start := now
	if windowStart.Valid {
		if parsed, err := time.Parse(time.RFC3339Nano, windowStart.String); err == nil && now.Sub(parsed) < window {
			start = parsed
		} else {
			count = 0
		}
	}
	count++

	if count < threshold {
		_, err := r.db.ExecContext(ctx,
			"UPDATE credentials SET fail_count = ?, fail_window_start = ? WHERE id = ?",
			count, start.Format(time.RFC3339Nano), credentialID)
		return false, err
	}

	// Pausing rather than continuing is what stops FALH from submitting a stale
	// password until the account behind it is locked out.
	_, err = r.db.ExecContext(ctx, `
		UPDATE credentials
		SET fail_count = ?, fail_window_start = ?,
		    paused_reason = ?
		WHERE id = ?`,
		count, start.Format(time.RFC3339Nano),
		fmt.Sprintf("paused after %d sign-in failures reported as %s; the stored secret is probably out of date", count, reason),
		credentialID)
	return true, err
}

// RecordSuccess clears the failure count.
func (r *Resolver) RecordSuccess(ctx context.Context, credentialID string) error {
	_, err := r.db.ExecContext(ctx,
		"UPDATE credentials SET fail_count = 0, fail_window_start = NULL WHERE id = ?", credentialID)
	return err
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
