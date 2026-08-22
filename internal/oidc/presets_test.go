package oidc_test

import (
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/oidc"
)

func TestLookupPreset_CoversEveryAdvertisedProvider(t *testing.T) {
	t.Parallel()

	for _, name := range oidc.PresetNames() {
		p, err := oidc.LookupPreset(name)
		if err != nil {
			t.Fatalf("LookupPreset(%q): %v", name, err)
		}
		if p.GroupsClaim == "" || p.GroupsShape == "" {
			t.Errorf("%s has an incomplete preset: %+v", name, p)
		}
		if len(p.Notes) == 0 {
			t.Errorf("%s has no notes; the notes are what save an operator an afternoon", name)
		}
	}
}

// Zitadel is the one provider whose shape differs, and getting it wrong produces an
// empty group list that reads as a permissions problem.
func TestLookupPreset_ZitadelUsesObjectKeys(t *testing.T) {
	t.Parallel()

	p, err := oidc.LookupPreset("zitadel")
	if err != nil {
		t.Fatalf("LookupPreset: %v", err)
	}
	if p.GroupsShape != oidc.ShapeObjectKeys {
		t.Errorf("GroupsShape = %q, want object_keys", p.GroupsShape)
	}
}

// Entra's group claim carries GUIDs and disappears above the group limit, so the preset
// points at app roles instead.
func TestLookupPreset_EntraPrefersAppRoles(t *testing.T) {
	t.Parallel()

	p, err := oidc.LookupPreset("entra")
	if err != nil {
		t.Fatalf("LookupPreset: %v", err)
	}
	if p.GroupsClaim != "roles" {
		t.Errorf("GroupsClaim = %q, want roles", p.GroupsClaim)
	}
}

func TestLookupPreset_RejectsAnUnknownName(t *testing.T) {
	t.Parallel()

	if _, err := oidc.LookupPreset("okta"); err == nil {
		t.Error("LookupPreset accepted an unknown provider")
	}
	if p, err := oidc.LookupPreset(""); err != nil || p.Name != "" {
		t.Errorf("an empty preset name should be a no-op, got %+v %v", p, err)
	}
}
