package discovery_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/discovery"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

// The two goals of the integration pull against each other: rotation should be
// invisible, and entitlement should not be editable from the shared vault. These tests
// are the resolution.

func TestReconcile_ANewEntryDoesNothingUntilApproved(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)

	result, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{item("v1", "app.intern", "it-admins")})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if result.New != 1 {
		t.Errorf("reported %+v, want one new entry", result)
	}

	_, usable, err := s.Effective(t.Context(), "v1")
	if err != nil {
		t.Fatalf("Effective: %v", err)
	}
	if usable {
		t.Fatal("an unapproved entry was usable")
	}

	credentialID := addCredential(t, db, "c1", "app.intern", "it-admins")
	if err := s.Approve(t.Context(), "v1", credentialID); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	got, usable, err := s.Effective(t.Context(), "v1")
	if err != nil || !usable || got != credentialID {
		t.Errorf("after approval: %q usable=%v err=%v", got, usable, err)
	}
}

// The whole benefit of the integration: rotate the password in the vault and FALH picks
// it up with no interaction at all. The hash covers only entitlement, so a value change
// does not even register here.
func TestReconcile_AChangedValueFlowsThroughUntouched(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	found := item("v1", "app.intern", "it-admins")

	if _, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{found}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	credentialID := addCredential(t, db, "c1", "app.intern", "it-admins")
	if err := s.Approve(t.Context(), "v1", credentialID); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// The vault entry was edited: new password, later timestamp, different title.
	// None of that touches who may use it.
	found.Title = "App (rotated 2026-08)"
	found.ModifiedAt = time.Now()

	result, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{found})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if result.ChangePending != 0 {
		t.Errorf("a value change was treated as needing approval: %+v", result)
	}

	_, usable, _ := s.Effective(t.Context(), "v1")
	if !usable {
		t.Error("the entry stopped working after a value change")
	}
}

// The safeguard. Anyone who can edit the shared vault must not be able to hand themselves
// a credential by changing a text field.
func TestReconcile_MustNot_LetAnEntitlementChangeTakeEffectOnItsOwn(t *testing.T) {
	t.Parallel()

	for name, edit := range map[string]func(*secrets.DiscoveredItem){
		"group changed":   func(i *secrets.DiscoveredItem) { i.ProposedGroup = "everyone" },
		"host changed":    func(i *secrets.DiscoveredItem) { i.ProposedHost = "other.intern" },
		"profile changed": func(i *secrets.DiscoveredItem) { i.ProposedProfile = "different-profile" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, db, _ := newService(t)
			found := item("v1", "app.intern", "it-admins")

			if _, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{found}); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			credentialID := addCredential(t, db, "c1", "app.intern", "it-admins")
			if err := s.Approve(t.Context(), "v1", credentialID); err != nil {
				t.Fatalf("Approve: %v", err)
			}

			edit(&found)
			result, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{found})
			if err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			if result.ChangePending != 1 {
				t.Fatalf("the edit did not require re-approval: %+v", result)
			}

			// The previous mapping stays in force. Refusing outright would break a
			// working credential over an edit somebody may not have meant.
			got, usable, _ := s.Effective(t.Context(), "v1")
			if !usable || got != credentialID {
				t.Errorf("the previous mapping did not stay in force: %q usable=%v", got, usable)
			}

			changes, err := s.PendingChanges(t.Context(), "v1")
			if err != nil {
				t.Fatalf("PendingChanges: %v", err)
			}
			if len(changes) == 0 {
				t.Error("nothing was reported as changed, so nobody could review it")
			}
		})
	}
}

// A pattern the server would refuse must not become approved through this path either.
func TestApprove_MustNot_AcceptAnOverlyBroadHostOrAMissingGroup(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	credentialID := addCredential(t, db, "c1", "app.intern", "it-admins")

	if _, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{item("v1", "*.com", "it-admins")}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if err := s.Approve(t.Context(), "v1", credentialID); err == nil {
		t.Error("a pattern covering a public suffix was approved")
	}

	if _, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{item("v2", "app.intern", "")}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if err := s.Approve(t.Context(), "v2", credentialID); err == nil {
		t.Error("an entry naming no group was approved")
	}
}

// Deleting the credential would take its audit references with it.
func TestReconcile_AVanishedEntryGoesStaleRatherThanBeingDeleted(t *testing.T) {
	t.Parallel()

	s, db, _ := newService(t)
	if _, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{item("v1", "app.intern", "it-admins")}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	credentialID := addCredential(t, db, "c1", "app.intern", "it-admins")
	_ = s.Approve(t.Context(), "v1", credentialID)

	result, err := s.Reconcile(t.Context(), nil)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if result.Stale != 1 {
		t.Errorf("reported %+v, want one stale entry", result)
	}

	_, usable, _ := s.Effective(t.Context(), "v1")
	if usable {
		t.Error("a stale entry is still usable")
	}

	// Still present, so it can come back and so the audit trail still resolves.
	var count int
	if err := db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM discovered_items WHERE external_id = 'v1'").Scan(&count); err != nil {
		t.Fatalf("counting: %v", err)
	}
	if count != 1 {
		t.Error("the vanished entry was deleted rather than marked stale")
	}
}

func TestEntitlementHash_CoversOnlyEntitlement(t *testing.T) {
	t.Parallel()

	base := discovery.EntitlementHash("app.intern", "it-admins", "prof")

	if base != discovery.EntitlementHash("app.intern", "it-admins", "prof") {
		t.Error("the hash is not stable")
	}
	for name, other := range map[string]string{
		"host":    discovery.EntitlementHash("other.intern", "it-admins", "prof"),
		"group":   discovery.EntitlementHash("app.intern", "everyone", "prof"),
		"profile": discovery.EntitlementHash("app.intern", "it-admins", "other"),
	} {
		if other == base {
			t.Errorf("a changed %s produced the same hash", name)
		}
	}

	// Length prefixing keeps the fields apart, so a host and group cannot be shuffled
	// between one another unnoticed.
	if discovery.EntitlementHash("a", "bc", "") == discovery.EntitlementHash("ab", "c", "") {
		t.Error("field boundaries collide; a host and group could be swapped unnoticed")
	}
}

// Tags are the fallback where a vault plan offers no custom fields.
func TestReconcile_ReadsProposalsFromTagsWhenFieldsAreAbsent(t *testing.T) {
	t.Parallel()

	s, _, _ := newService(t)

	found := secrets.DiscoveredItem{
		ExternalID: "v1",
		Title:      "App",
		Tags:       []string{"falh:", "falh:host=app.intern", "falh:group=it-admins"},
	}
	if _, err := s.Reconcile(t.Context(), []secrets.DiscoveredItem{found}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	changes, err := s.PendingChanges(t.Context(), "v1")
	if err != nil {
		t.Fatalf("PendingChanges: %v", err)
	}
	_ = changes

	// The proposals were picked up from the tags rather than left empty.
	var host, group string
	if err := s.DB().QueryRowContext(t.Context(),
		"SELECT proposed_host, proposed_group FROM discovered_items WHERE external_id = 'v1'").Scan(&host, &group); err != nil {
		t.Fatalf("reading: %v", err)
	}
	if host != "app.intern" || group != "it-admins" {
		t.Errorf("read host=%q group=%q from tags", host, group)
	}
}

func item(id, host, group string) secrets.DiscoveredItem {
	return secrets.DiscoveredItem{
		ExternalID:    id,
		Title:         "App",
		Tags:          []string{"falh:"},
		ProposedHost:  host,
		ProposedGroup: group,
		HasTOTP:       true,
		ModifiedAt:    time.Now(),
	}
}

func newService(t *testing.T) (*discovery.Service, *store.DB, *clock.Fixed) {
	t.Helper()

	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}

	fixed := clock.NewFixed(time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC))
	return discovery.NewService(db.DB, fixed, "bitwarden"), db, fixed
}

func addCredential(t *testing.T, db *store.DB, id, host, group string) string {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO credentials (id, label, host_pattern, username_ref, password_ref,
		                         allowed_group, created_by, created_at, updated_by, updated_at)
		VALUES (?, 'App', ?, 'bitwarden://x#username', 'bitwarden://x#password', ?, 'admin', ?, 'admin', ?)`,
		id, host, group, now, now); err != nil {
		t.Fatalf("adding a credential: %v", err)
	}
	return id
}
