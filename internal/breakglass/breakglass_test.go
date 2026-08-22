package breakglass_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jpawlowski/federated-autologin-helper/internal/breakglass"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
)

// Off by default. A capability that bypasses federation should require a deliberate act
// to switch on.
func TestDisabledByDefault(t *testing.T) {
	t.Parallel()

	s := newService(t, breakglass.Options{}, nil)
	if s.Enabled() {
		t.Fatal("break-glass is available without being enabled")
	}
	if _, _, err := s.BeginLogin(); !errors.Is(err, breakglass.ErrDisabled) {
		t.Errorf("BeginLogin returned %v, want ErrDisabled", err)
	}
}

func TestNew_RefusesToEnableWithoutARelyingPartyIdentifier(t *testing.T) {
	t.Parallel()

	// Passkeys are bound to this value. Starting without it would enrol keys against
	// an empty identifier and make them unusable later.
	_, err := breakglass.New(nil, clock.System(), nil, breakglass.Options{Enabled: true})
	if err == nil {
		t.Fatal("New enabled break-glass with no relying party identifier")
	}
}

func TestCheckSource(t *testing.T) {
	t.Parallel()

	s := newService(t, breakglass.Options{
		Enabled:            true,
		RelyingPartyID:     "falh.example.com",
		AllowedSourceCIDRs: []string{"10.0.0.0/8", "2001:db8::/32"},
	}, nil)

	for _, allowed := range []string{"10.1.2.3", "10.1.2.3:44444", "2001:db8::1"} {
		if err := s.CheckSource(allowed); err != nil {
			t.Errorf("CheckSource(%q) = %v, want nil", allowed, err)
		}
	}
	for _, denied := range []string{"203.0.113.5", "192.168.1.1", "not-an-address"} {
		if err := s.CheckSource(denied); !errors.Is(err, breakglass.ErrSourceNotAllowed) {
			t.Errorf("CheckSource(%q) = %v, want ErrSourceNotAllowed", denied, err)
		}
	}
}

func TestCheckSource_NoRestrictionAllowsAnything(t *testing.T) {
	t.Parallel()

	s := newService(t, breakglass.Options{Enabled: true, RelyingPartyID: "falh.example.com"}, nil)
	if err := s.CheckSource("203.0.113.5"); err != nil {
		t.Errorf("CheckSource with no restriction returned %v", err)
	}
}

// One owner is a single point of failure: a lost or broken key locks the deployment out
// permanently, so the interface must warn continuously below the floor.
func TestBelowFloor(t *testing.T) {
	t.Parallel()

	db := newDB(t)
	principals := principal.NewStore(db.DB, clock.System(), principal.RoleMapping{}, principal.LinkStrictSeparate)
	s := newService(t, breakglass.Options{Enabled: true, RelyingPartyID: "falh.example.com"}, principals)

	below, n, err := s.BelowFloor(t.Context())
	if err != nil {
		t.Fatalf("BelowFloor: %v", err)
	}
	if !below || n != 0 {
		t.Errorf("with no owners: below=%v n=%d, want true/0", below, n)
	}

	addOwnerWithPasskey(t, db, "p1", "key-1")
	if below, n, _ := s.BelowFloor(t.Context()); !below || n != 1 {
		t.Errorf("with one owner: below=%v n=%d, want true/1", below, n)
	}

	addOwnerWithPasskey(t, db, "p2", "key-2")
	if below, n, _ := s.BelowFloor(t.Context()); below || n != 2 {
		t.Errorf("with two owners: below=%v n=%d, want false/2", below, n)
	}
}

// A disabled passkey must not keep counting towards the floor, or removing an owner
// would appear safe when it is not.
func TestBelowFloor_MustNot_CountDisabledPasskeys(t *testing.T) {
	t.Parallel()

	db := newDB(t)
	principals := principal.NewStore(db.DB, clock.System(), principal.RoleMapping{}, principal.LinkStrictSeparate)
	s := newService(t, breakglass.Options{Enabled: true, RelyingPartyID: "falh.example.com"}, principals)

	addOwnerWithPasskey(t, db, "p1", "key-1")
	addOwnerWithPasskey(t, db, "p2", "key-2")

	if _, err := db.ExecContext(t.Context(),
		"UPDATE principal_bindings SET disabled_at = '2026-01-01T00:00:00Z' WHERE webauthn_credential_id = ?",
		[]byte("key-2")); err != nil {
		t.Fatalf("disabling a passkey: %v", err)
	}

	below, n, err := s.BelowFloor(t.Context())
	if err != nil {
		t.Fatalf("BelowFloor: %v", err)
	}
	if !below || n != 1 {
		t.Errorf("below=%v n=%d; a disabled passkey was still counted", below, n)
	}
}

func TestCeremonyStateRoundTrips(t *testing.T) {
	t.Parallel()

	original := webauthn.SessionData{
		Challenge:        "a-challenge",
		UserID:           []byte("principal-1"),
		UserVerification: protocol.VerificationRequired,
	}

	encoded, err := breakglass.MarshalSession(original)
	if err != nil {
		t.Fatalf("MarshalSession: %v", err)
	}
	restored, err := breakglass.UnmarshalSession(encoded)
	if err != nil {
		t.Fatalf("UnmarshalSession: %v", err)
	}
	if restored.Challenge != original.Challenge || string(restored.UserID) != string(original.UserID) {
		t.Errorf("the ceremony state did not survive the round trip: %+v", restored)
	}
	if _, err := breakglass.UnmarshalSession("not base64!!"); err == nil {
		t.Error("UnmarshalSession accepted rubbish")
	}
}

func newService(t *testing.T, opts breakglass.Options, principals *principal.Store) *breakglass.Service {
	t.Helper()

	db := newDB(t)
	if principals == nil {
		principals = principal.NewStore(db.DB, clock.System(), principal.RoleMapping{}, principal.LinkStrictSeparate)
	}
	if opts.Enabled && len(opts.Origins) == 0 {
		opts.Origins = []string{"https://" + opts.RelyingPartyID}
	}

	s, err := breakglass.New(db.DB, clock.System(), principals, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func newDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}
	return db
}

func addOwnerWithPasskey(t *testing.T, db *store.DB, principalID, credentialID string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)

	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO principals (id, roles_source, cached_roles_json, roles_verified_at, surrogate_id, created_at)
		VALUES (?, 'token', '["owner"]', ?, ?, ?)`,
		principalID, now, "anon-"+principalID, now); err != nil {
		t.Fatalf("creating an owner: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO principal_bindings (id, principal_id, kind, webauthn_credential_id, public_key, created_at)
		VALUES (?, ?, 'passkey', ?, ?, ?)`,
		"b-"+credentialID, principalID, []byte(credentialID), []byte("pk"), now); err != nil {
		t.Fatalf("adding a passkey: %v", err)
	}
}
