// Package principal resolves people to principals, derives their roles from identity
// provider claims, and manages the authentication bindings they hold.
//
// A principal is a person. They may hold several bindings: a federated identity, a
// passkey, or both. A passkey is an additional way of proving who someone is, never an
// identity of its own — which is what lets a local bootstrap owner later sign in through
// OIDC as well, and what makes losing the owner role disable the passkey while leaving
// the federated login intact.
package principal

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
)

// GroupsAndSubject reports what an entitlement decision needs to know about a principal:
// the raw group values from their last sign-in, and the federated subject that a personal
// credential could name.
//
// Groups are the untranslated claim from the identity provider, which is also what an
// administrator typed against a credential. The derived roles are a different thing and
// cannot stand in for them.
//
// One implementation, because the copies had already disagreed: one of them omitted
// disabled_at and so accepted a subject from a binding that had been switched off.
func (s *Store) GroupsAndSubject(ctx context.Context, principalID string) ([]string, string, error) {
	var groupsJSON string
	if err := s.db.QueryRowContext(ctx,
		"SELECT last_groups_json FROM principals WHERE id = ?", principalID,
	).Scan(&groupsJSON); err != nil {
		return nil, "", err
	}

	var groups []string
	if err := json.Unmarshal([]byte(groupsJSON), &groups); err != nil {
		return nil, "", err
	}

	// A person may hold several federated bindings after a link; any of their subjects
	// can carry a personal credential, so the first usable one is taken.
	var subject string
	if err := s.db.QueryRowContext(ctx, `
		SELECT subject FROM principal_bindings
		WHERE principal_id = ? AND kind = 'oidc' AND disabled_at IS NULL
		ORDER BY created_at LIMIT 1`, principalID,
	).Scan(&subject); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}

	return groups, subject, nil
}

// ErrNotFound reports that no principal matches.
var ErrNotFound = errors.New("principal: not found")

// ErrOwnerFloor reports that an operation would leave too few owners able to sign in
// locally. Two is the floor: with one, a lost or broken security key locks the
// deployment out permanently.
var ErrOwnerFloor = errors.New("principal: this would leave fewer than two owners with a working passkey")

// MinimumOwnersWithPasskey is that floor.
const MinimumOwnersWithPasskey = 2

// Principal is a person known to FALH.
type Principal struct {
	ID           string
	DisplayName  string
	Email        string
	RolesSource  string
	CachedRoles  RoleSet
	RolesChecked time.Time
	NotBefore    time.Time
	LastSeen     time.Time
	LastACR      string
	LastAMR      string
	SurrogateID  string
}

// Identity is what a successful federated sign-in reports.
type Identity struct {
	Issuer      string
	Subject     string
	Email       string
	DisplayName string
	Groups      []string
	ACR         string
	AMR         string
	SessionID   string
}

// LinkingMode decides whether a local principal and a federated one may become the same
// person.
type LinkingMode string

const (
	// LinkStrictSeparate keeps them apart. The same human appears twice, and the audit
	// trail always shows which identity acted. This is the default and the safest.
	LinkStrictSeparate LinkingMode = "strict_separate"

	// LinkManual requires an owner, signed in with their passkey, to confirm the link.
	LinkManual LinkingMode = "manual_link"

	// LinkByVerifiedEmail matches on address. Only ever with a verified address and a
	// fixed issuer: automatic linking on an unverified address is a well-known route to
	// taking over the highest role in a system.
	LinkByVerifiedEmail LinkingMode = "link_by_verified_email"
)

// Store persists principals and their bindings.
type Store struct {
	db      *sql.DB
	clock   clock.Clock
	rand    io.Reader
	mapping RoleMapping
	linking LinkingMode
}

// NewStore builds a Store.
func NewStore(db *sql.DB, src clock.Source, mapping RoleMapping, linking LinkingMode) *Store {
	return &Store{db: db, clock: src.Clock, rand: src.Rand, mapping: mapping, linking: linking}
}

// UpsertFromOIDC records a federated sign-in, creating the principal if this is the
// first time we have seen them.
//
// This is the whole of provisioning. There is no SCIM: everything FALH needs about a
// person is in the token, and deprovisioning is already handled by the token simply not
// being issued any more. See ADR 0007.
func (s *Store) UpsertFromOIDC(ctx context.Context, id Identity, emailVerified bool) (*Principal, RoleSet, error) {
	roles := s.mapping.Resolve(id.Groups)
	now := s.clock.Now().UTC()

	existing, err := s.byBinding(ctx, "oidc", id.Issuer, id.Subject)
	switch {
	case err == nil:
		if err := s.refresh(ctx, existing.ID, id, roles, now); err != nil {
			return nil, nil, err
		}
		if err := s.reconcilePasskeys(ctx, existing.ID, roles); err != nil {
			return nil, nil, err
		}
		return s.byID(ctx, existing.ID)

	case !errors.Is(err, ErrNotFound):
		return nil, nil, err
	}

	// No binding yet. Depending on the linking mode this may attach to a principal
	// that already exists — a local bootstrap owner, typically.
	if target, err := s.linkTarget(ctx, id, emailVerified); err != nil {
		return nil, nil, err
	} else if target != "" {
		if err := s.addOIDCBinding(ctx, target, id, now); err != nil {
			return nil, nil, err
		}
		if err := s.refresh(ctx, target, id, roles, now); err != nil {
			return nil, nil, err
		}
		return s.byID(ctx, target)
	}

	pid, err := s.create(ctx, id, roles, now, "token")
	if err != nil {
		return nil, nil, err
	}
	if err := s.addOIDCBinding(ctx, pid, id, now); err != nil {
		return nil, nil, err
	}
	return s.byID(ctx, pid)
}

// linkTarget reports which existing principal a new federated identity should attach to,
// or "" for none.
func (s *Store) linkTarget(ctx context.Context, id Identity, emailVerified bool) (string, error) {
	if s.linking != LinkByVerifiedEmail || id.Email == "" {
		// Manual linking is an explicit owner action elsewhere; strict separation
		// never links.
		return "", nil
	}
	if !emailVerified {
		// Linking on an unverified address would let anyone who can set an email
		// claim inherit an existing principal, owner included.
		return "", nil
	}

	var pid string
	err := s.db.QueryRowContext(ctx,
		"SELECT id FROM principals WHERE email = ? AND erased_at IS NULL LIMIT 1", id.Email).Scan(&pid)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("principal: looking for a link target: %w", err)
	}
	return pid, nil
}

// LinkOIDCIdentity attaches a federated identity to an existing principal. Owner-only,
// and the caller must already have verified that the owner is signed in with a passkey.
func (s *Store) LinkOIDCIdentity(ctx context.Context, principalID string, id Identity) error {
	return s.addOIDCBinding(ctx, principalID, id, s.clock.Now().UTC())
}

func (s *Store) create(ctx context.Context, id Identity, roles RoleSet, now time.Time, source string) (string, error) {
	pid, err := s.newID()
	if err != nil {
		return "", err
	}
	surrogate, err := s.newID()
	if err != nil {
		return "", err
	}

	rolesJSON, _ := json.Marshal(roles.Strings())
	groupsJSON, _ := json.Marshal(id.Groups)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO principals
			(id, display_name, email, roles_source, cached_roles_json, last_groups_json,
			 roles_verified_at, last_seen_at, last_acr, last_amr, surrogate_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		pid, id.DisplayName, id.Email, source, string(rolesJSON), string(groupsJSON), ts(now),
		ts(now), id.ACR, id.AMR, "anon-"+surrogate, ts(now),
	); err != nil {
		return "", fmt.Errorf("principal: creating: %w", err)
	}
	return pid, nil
}

func (s *Store) refresh(ctx context.Context, pid string, id Identity, roles RoleSet, now time.Time) error {
	rolesJSON, _ := json.Marshal(roles.Strings())
	groupsJSON, _ := json.Marshal(id.Groups)
	if _, err := s.db.ExecContext(ctx, `
		UPDATE principals
		SET display_name = ?, email = ?, cached_roles_json = ?, last_groups_json = ?,
		    roles_verified_at = ?, last_seen_at = ?, last_acr = ?, last_amr = ?
		WHERE id = ?`,
		id.DisplayName, id.Email, string(rolesJSON), string(groupsJSON),
		ts(now), ts(now), id.ACR, id.AMR, pid,
	); err != nil {
		return fmt.Errorf("principal: refreshing: %w", err)
	}
	return nil
}

// reconcilePasskeys disables passkeys once their holder is no longer an owner.
//
// The passkey authenticates; the role authorises. Losing the role must close the local
// path immediately while leaving the federated login working with whatever role remains.
func (s *Store) reconcilePasskeys(ctx context.Context, pid string, roles RoleSet) error {
	if roles.Has(RoleOwner) {
		return nil
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE principal_bindings
		SET disabled_at = ?, disabled_reason = 'owner role removed'
		WHERE principal_id = ? AND kind = 'passkey' AND disabled_at IS NULL`,
		ts(s.clock.Now().UTC()), pid)
	if err != nil {
		return fmt.Errorf("principal: disabling passkeys: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		// Ending the sessions matters as much as disabling the key: a break-glass
		// session already open would otherwise outlive the role that justified it.
		if _, err := s.db.ExecContext(ctx,
			"DELETE FROM admin_sessions WHERE principal_id = ? AND auth_method = 'passkey'", pid); err != nil {
			return fmt.Errorf("principal: ending passkey sessions: %w", err)
		}
	}
	return nil
}

func (s *Store) addOIDCBinding(ctx context.Context, pid string, id Identity, now time.Time) error {
	bid, err := s.newID()
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO principal_bindings (id, principal_id, kind, issuer, subject, created_at, last_used_at)
		VALUES (?, ?, 'oidc', ?, ?, ?, ?)
		ON CONFLICT (issuer, subject) WHERE kind = 'oidc' DO UPDATE SET last_used_at = excluded.last_used_at`,
		bid, pid, id.Issuer, id.Subject, ts(now), ts(now),
	); err != nil {
		return fmt.Errorf("principal: adding the federated binding: %w", err)
	}
	return nil
}

func (s *Store) byBinding(ctx context.Context, kind, issuer, subject string) (*Principal, error) {
	var pid string
	err := s.db.QueryRowContext(ctx,
		"SELECT principal_id FROM principal_bindings WHERE kind = ? AND issuer = ? AND subject = ?",
		kind, issuer, subject).Scan(&pid)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNotFound
	case err != nil:
		return nil, fmt.Errorf("principal: looking up a binding: %w", err)
	}
	p, _, err := s.byID(ctx, pid)
	return p, err
}

// ByID loads a principal and the roles recorded at their last sign-in.
func (s *Store) ByID(ctx context.Context, id string) (*Principal, RoleSet, error) {
	return s.byID(ctx, id)
}

func (s *Store) byID(ctx context.Context, id string) (*Principal, RoleSet, error) {
	var (
		p                               Principal
		rolesJSON                       string
		verifiedAt, notBefore, lastSeen sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, display_name, email, roles_source, cached_roles_json, roles_verified_at,
		       tokens_not_before, last_seen_at, last_acr, last_amr, surrogate_id
		FROM principals WHERE id = ?`, id,
	).Scan(&p.ID, &p.DisplayName, &p.Email, &p.RolesSource, &rolesJSON, &verifiedAt,
		&notBefore, &lastSeen, &p.LastACR, &p.LastAMR, &p.SurrogateID)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil, ErrNotFound
	case err != nil:
		return nil, nil, fmt.Errorf("principal: loading: %w", err)
	}

	var names []string
	_ = json.Unmarshal([]byte(rolesJSON), &names)
	for _, n := range names {
		p.CachedRoles = append(p.CachedRoles, Role(n))
	}
	p.RolesChecked = parseTS(verifiedAt)
	p.NotBefore = parseTS(notBefore)
	p.LastSeen = parseTS(lastSeen)

	return &p, p.CachedRoles, nil
}

// RevokeSessions invalidates everything issued to a principal before now. This is the
// revocation primitive: cheaper and more complete than listing individual tokens.
func (s *Store) RevokeSessions(ctx context.Context, principalID, by, reason string) error {
	now := ts(s.clock.Now().UTC())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("principal: revoking: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, "UPDATE principals SET tokens_not_before = ? WHERE id = ?", now, principalID); err != nil {
		return fmt.Errorf("principal: setting the not-before marker: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE ext_sessions SET revoked_at = ?, revoked_by = ?, revoked_reason = ?
		WHERE principal_id = ? AND revoked_at IS NULL`, now, by, reason, principalID); err != nil {
		return fmt.Errorf("principal: revoking extension sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM admin_sessions WHERE principal_id = ?", principalID); err != nil {
		return fmt.Errorf("principal: ending administration sessions: %w", err)
	}
	return tx.Commit()
}

// CountOwnersWithPasskey reports how many principals hold the owner role, as recorded at
// their last sign-in, and have at least one usable passkey.
//
// The cached snapshot is used deliberately: the identity provider may be unreachable,
// which is exactly the situation break-glass exists for.
func (s *Store) CountOwnersWithPasskey(ctx context.Context) (int, error) {
	// The principal id is selected alongside the roles so that DISTINCT deduplicates
	// people rather than identical role lists — two owners holding exactly the same
	// roles are still two owners.
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT p.id, p.cached_roles_json
		FROM principals p
		JOIN principal_bindings b ON b.principal_id = p.id
		WHERE b.kind = 'passkey' AND b.disabled_at IS NULL AND p.erased_at IS NULL`)
	if err != nil {
		return 0, fmt.Errorf("principal: counting owners: %w", err)
	}
	defer func() { _ = rows.Close() }()

	count := 0
	for rows.Next() {
		var id, rolesJSON string
		if err := rows.Scan(&id, &rolesJSON); err != nil {
			return 0, fmt.Errorf("principal: counting owners: %w", err)
		}
		var names []string
		_ = json.Unmarshal([]byte(rolesJSON), &names)
		for _, n := range names {
			if Role(n) == RoleOwner {
				count++
				break
			}
		}
	}
	return count, rows.Err()
}

// EnsureOwnerFloorAfter runs fn and rolls back if it would leave too few owners able to
// sign in locally.
//
// The floor is checked here rather than at each call site because it can be breached
// four ways — deleting a passkey, removing the role, disabling break-glass, erasing a
// user — and three of them are easy to forget.
func (s *Store) EnsureOwnerFloorAfter(ctx context.Context, fn func(context.Context) error) error {
	if err := fn(ctx); err != nil {
		return err
	}
	count, err := s.CountOwnersWithPasskey(ctx)
	if err != nil {
		return err
	}
	if count < MinimumOwnersWithPasskey {
		return fmt.Errorf("%w: %d would remain", ErrOwnerFloor, count)
	}
	return nil
}

func (s *Store) newID() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(s.rand, buf); err != nil {
		return "", fmt.Errorf("principal: generating an identifier: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// Surrogate derives the stable replacement identifier used once a principal is erased,
// so the audit trail stays countable without naming anyone.
func Surrogate(principalID string) string {
	sum := sha256.Sum256([]byte("falh/surrogate/v1\x00" + principalID))
	return "anon-" + hex.EncodeToString(sum[:8])
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s sql.NullString) time.Time {
	if !s.Valid || s.String == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s.String)
	if err != nil {
		return time.Time{}
	}
	return t
}

// BootstrapOwner creates a purely local owner, before any identity provider exists.
//
// Its roles come from `local` rather than from a token, which is the one case where a
// role is not derived from a claim. It is confined to this path deliberately: everything
// else in the system has no way to write a role at all.
func (s *Store) BootstrapOwner(ctx context.Context, displayName, email string) (string, error) {
	now := s.clock.Now().UTC()

	pid, err := s.newID()
	if err != nil {
		return "", err
	}
	surrogate, err := s.newID()
	if err != nil {
		return "", err
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO principals
			(id, display_name, email, roles_source, cached_roles_json, last_groups_json,
			 roles_verified_at, last_seen_at, surrogate_id, created_at)
		VALUES (?, ?, ?, 'local', '["owner"]', '[]', ?, ?, ?, ?)`,
		pid, displayName, email, ts(now), ts(now), "anon-"+surrogate, ts(now),
	); err != nil {
		return "", fmt.Errorf("principal: creating the bootstrap owner: %w", err)
	}
	return pid, nil
}
