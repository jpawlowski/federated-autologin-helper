// Package discovery finds FALH entries in a shared password manager vault and manages
// their approval.
//
// The point of the integration is that administrators rotate passwords in the tool they
// already use, and FALH picks the change up without being touched. The point of the
// approval is that they cannot, by editing a text field in that same shared vault, grant
// themselves access to any group they like.
//
// Those two goals pull against each other, and the resolution is the distinction this
// package exists to enforce: **value changes flow through freely, entitlement changes do
// not.** See ADR 0013.
package discovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// Tag marks the vault entries FALH should look at. Everything else in the vault is
// ignored, which is what allows a shared vault to hold other things too.
const Tag = "falh:"

// State is where a discovered entry stands.
type State string

const (
	// StateNew is found but not approved. It does nothing at all until an
	// administrator confirms what it is for.
	StateNew State = "new"

	// StateApproved is in use. Value changes now flow through with no interaction.
	StateApproved State = "approved"

	// StateChangePending means the entitlement-relevant fields changed after approval.
	// The previous mapping stays in force until somebody looks at it.
	StateChangePending State = "change_pending"

	// StateIgnored was deliberately dismissed.
	StateIgnored State = "ignored"

	// StateStale disappeared from the vault. The credential is not deleted, so the
	// audit trail keeps its references.
	StateStale State = "stale"
)

// Item is a discovered entry together with what FALH has decided about it.
type Item struct {
	ExternalID string
	Source     string
	Title      string
	Tags       []string

	ProposedHost    string
	ProposedGroup   string
	ProposedProfile string

	State               State
	LinkedCredentialID  string
	EntitlementHash     string
	ApprovedEntitlement string
	FirstSeen           time.Time
	LastSeen            time.Time
}

// PendingChange describes what differs from what was approved, for the interface to show.
type PendingChange struct {
	Field    string
	Approved string
	Proposed string
}

// Service reconciles a vault's contents with what FALH has approved.
type Service struct {
	db     *sql.DB
	clock  clock.Clock
	source string
}

// NewService builds one. source names the backend, so entries from two vaults cannot
// collide.
func NewService(db *sql.DB, c clock.Clock, source string) *Service {
	return &Service{db: db, clock: c, source: source}
}

// EntitlementHash covers exactly the fields that decide who may use a credential.
//
// Not the whole entry: the password must be free to change without disturbing anything,
// and the title is decoration. Length-prefixing keeps ("a","bc") and ("ab","c") apart, so
// a host and group cannot be shuffled between one another unnoticed.
func EntitlementHash(host, group, profile string) string {
	h := sha256.New()
	for _, part := range []string{host, group, profile} {
		fmt.Fprintf(h, "%d:%s\x00", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Reconcile compares what the vault holds with what FALH knows.
//
// New entries are recorded as found and do nothing. Entries whose values changed are left
// alone, because the reference has not moved and the next read simply gets the new value.
// Entries whose entitlement changed are flagged, and keep their previous mapping until
// somebody approves the change.
func (s *Service) Reconcile(ctx context.Context, found []secrets.DiscoveredItem) (*ReconcileResult, error) {
	result := &ReconcileResult{}
	now := s.clock.Now().UTC()
	seen := make(map[string]bool, len(found))

	for _, item := range found {
		seen[item.ExternalID] = true

		host, group, profile := proposalsFrom(item)
		hash := EntitlementHash(host, group, profile)

		existing, err := s.byExternalID(ctx, item.ExternalID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if err := s.insert(ctx, item, host, group, profile, hash, now); err != nil {
				return nil, err
			}
			result.New++
			continue
		case err != nil:
			return nil, err
		}

		// The crux. A changed value does not appear here at all, because the hash does
		// not cover values — so rotation is invisible and instantaneous. A changed
		// entitlement does, and stops.
		state := existing.State
		switch {
		case existing.State == StateApproved && hash != existing.ApprovedEntitlement:
			state = StateChangePending
			result.ChangePending++
		case existing.State == StateStale:
			// Back again after having gone missing.
			state = StateNew
			result.Returned++
		default:
			result.Unchanged++
		}

		if err := s.update(ctx, item, host, group, profile, hash, state, now); err != nil {
			return nil, err
		}
	}

	stale, err := s.markMissingAsStale(ctx, seen, now)
	if err != nil {
		return nil, err
	}
	result.Stale = stale

	return result, nil
}

// ReconcileResult reports what a pass found.
type ReconcileResult struct {
	New           int
	Unchanged     int
	ChangePending int
	Returned      int
	Stale         int
}

// Approve records the current proposal as the approved mapping.
//
// This is where the entitlement decision is made, by somebody holding a FALH role, rather
// than by whoever last edited a field in a shared vault.
func (s *Service) Approve(ctx context.Context, externalID, credentialID string) error {
	item, err := s.byExternalID(ctx, externalID)
	if err != nil {
		return err
	}
	if err := vault.ValidatePattern(item.ProposedHost); err != nil {
		return fmt.Errorf("discovery: the host pattern on this entry cannot be used: %w", err)
	}
	if item.ProposedGroup == "" {
		return errors.New("discovery: this entry names no group, so nobody would be entitled to it")
	}

	_, err = s.db.ExecContext(ctx, `
		UPDATE discovered_items
		SET state = ?, approved_entitlement_hash = entitlement_hash, linked_credential_id = ?
		WHERE source = ? AND external_id = ?`,
		string(StateApproved), nullIfEmpty(credentialID), s.source, externalID)
	if err != nil {
		return fmt.Errorf("discovery: approving: %w", err)
	}
	return nil
}

// Ignore dismisses an entry.
func (s *Service) Ignore(ctx context.Context, externalID string) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE discovered_items SET state = ? WHERE source = ? AND external_id = ?",
		string(StateIgnored), s.source, externalID)
	if err != nil {
		return fmt.Errorf("discovery: ignoring: %w", err)
	}
	return nil
}

// PendingChanges reports what differs from what was approved.
func (s *Service) PendingChanges(ctx context.Context, externalID string) ([]PendingChange, error) {
	item, err := s.byExternalID(ctx, externalID)
	if err != nil {
		return nil, err
	}
	if item.State != StateChangePending {
		return nil, nil
	}

	// The approved values are not stored separately — the credential row holds them,
	// because that is what is actually in force.
	var host, group, profile string
	err = s.db.QueryRowContext(ctx, `
		SELECT host_pattern, COALESCE(allowed_group, ''), COALESCE(login_profile_id, '')
		FROM credentials WHERE id = ?`, item.LinkedCredentialID).Scan(&host, &group, &profile)
	if err != nil {
		return nil, fmt.Errorf("discovery: reading the credential in force: %w", err)
	}

	var changes []PendingChange
	for _, c := range []PendingChange{
		{"host", host, item.ProposedHost},
		{"group", group, item.ProposedGroup},
		{"profile", profile, item.ProposedProfile},
	} {
		if c.Approved != c.Proposed {
			changes = append(changes, c)
		}
	}
	return changes, nil
}

// Effective reports whether an entry may currently be used, and under which mapping.
//
// A change pending approval keeps the previous mapping. That is the whole safeguard: an
// edit in the shared vault cannot take effect on its own.
func (s *Service) Effective(ctx context.Context, externalID string) (credentialID string, usable bool, err error) {
	item, err := s.byExternalID(ctx, externalID)
	if err != nil {
		return "", false, err
	}
	switch item.State {
	case StateApproved, StateChangePending:
		return item.LinkedCredentialID, item.LinkedCredentialID != "", nil
	default:
		return "", false, nil
	}
}

func proposalsFrom(item secrets.DiscoveredItem) (host, group, profile string) {
	host = strings.TrimSpace(item.ProposedHost)
	group = strings.TrimSpace(item.ProposedGroup)
	profile = strings.TrimSpace(item.ProposedProfile)

	// Fall back to reading them from the tags, since not every vault offers custom
	// fields on every plan.
	for _, tag := range item.Tags {
		value, found := strings.CutPrefix(tag, Tag)
		if !found {
			continue
		}
		key, rest, ok := strings.Cut(value, "=")
		if !ok {
			continue
		}
		switch key {
		case "host":
			if host == "" {
				host = rest
			}
		case "group":
			if group == "" {
				group = rest
			}
		case "profile":
			if profile == "" {
				profile = rest
			}
		}
	}
	return host, group, profile
}

func (s *Service) byExternalID(ctx context.Context, externalID string) (*Item, error) {
	var (
		item     Item
		tags     string
		approved sql.NullString
		linked   sql.NullString
		first    string
		last     string
		state    string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT external_id, source, title, tags_json, proposed_host, proposed_group,
		       proposed_profile, entitlement_hash, approved_entitlement_hash, state,
		       linked_credential_id, first_seen_at, last_seen_at
		FROM discovered_items WHERE source = ? AND external_id = ?`, s.source, externalID,
	).Scan(&item.ExternalID, &item.Source, &item.Title, &tags, &item.ProposedHost,
		&item.ProposedGroup, &item.ProposedProfile, &item.EntitlementHash, &approved,
		&state, &linked, &first, &last)
	if err != nil {
		return nil, err
	}

	item.State = State(state)
	item.ApprovedEntitlement = approved.String
	item.LinkedCredentialID = linked.String
	item.FirstSeen = parseTS(first)
	item.LastSeen = parseTS(last)
	return &item, nil
}

func (s *Service) insert(ctx context.Context, item secrets.DiscoveredItem, host, group, profile, hash string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO discovered_items
			(external_id, source, title, tags_json, proposed_host, proposed_group,
			 proposed_profile, entitlement_hash, state, first_seen_at, last_seen_at)
		VALUES (?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?)`,
		item.ExternalID, s.source, item.Title, host, group, profile, hash,
		string(StateNew), ts(now), ts(now))
	if err != nil {
		return fmt.Errorf("discovery: recording a new entry: %w", err)
	}
	return nil
}

func (s *Service) update(ctx context.Context, item secrets.DiscoveredItem, host, group, profile, hash string, state State, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE discovered_items
		SET title = ?, proposed_host = ?, proposed_group = ?, proposed_profile = ?,
		    entitlement_hash = ?, state = ?, last_seen_at = ?
		WHERE source = ? AND external_id = ?`,
		item.Title, host, group, profile, hash, string(state), ts(now),
		s.source, item.ExternalID)
	if err != nil {
		return fmt.Errorf("discovery: updating an entry: %w", err)
	}
	return nil
}

// markMissingAsStale flags entries the vault no longer holds.
//
// They are not deleted: the credential keeps its audit references, and an entry that
// vanished because somebody was reorganising the vault should be recoverable.
func (s *Service) markMissingAsStale(ctx context.Context, seen map[string]bool, now time.Time) (int, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT external_id FROM discovered_items WHERE source = ? AND state <> ?", s.source, string(StateStale))
	if err != nil {
		return 0, fmt.Errorf("discovery: listing entries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var missing []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		if !seen[id] {
			missing = append(missing, id)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	for _, id := range missing {
		if _, err := s.db.ExecContext(ctx,
			"UPDATE discovered_items SET state = ?, last_seen_at = ? WHERE source = ? AND external_id = ?",
			string(StateStale), ts(now), s.source, id); err != nil {
			return 0, fmt.Errorf("discovery: marking an entry stale: %w", err)
		}
	}
	return len(missing), nil
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// DB exposes the handle for tests that need to inspect what was recorded. Not part of
// the working interface.
func (s *Service) DB() *sql.DB { return s.db }
