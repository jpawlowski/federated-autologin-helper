package oidc_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/oidc"
)

// One extractor, five providers, no per-provider code paths. These are the shapes that
// actually occur in the wild.
func TestExtractGroups(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		claim string
		shape oidc.ClaimShape
		token string
		want  []string
	}{
		{
			name:  "authentik and authelia: a plain array of names",
			claim: "groups",
			shape: oidc.ShapeStringArray,
			token: `{"groups":["it-admins","works-council"]}`,
			want:  []string{"it-admins", "works-council"},
		},
		{
			name:  "keycloak: a nested array under realm_access",
			claim: "realm_access.roles",
			shape: oidc.ShapeStringArray,
			token: `{"realm_access":{"roles":["falh-admins","offline_access"]}}`,
			want:  []string{"falh-admins", "offline_access"},
		},
		{
			name:  "keycloak with full group paths",
			claim: "groups",
			shape: oidc.ShapeStringArray,
			token: `{"groups":["/it/admins","/finance"]}`,
			want:  []string{"/it/admins", "/finance"},
		},
		{
			name:  "entra: object identifiers rather than names",
			claim: "groups",
			shape: oidc.ShapeStringArray,
			token: `{"groups":["11111111-2222-3333-4444-555555555555"]}`,
			want:  []string{"11111111-2222-3333-4444-555555555555"},
		},
		{
			name:  "entra app roles",
			claim: "roles",
			shape: oidc.ShapeStringArray,
			token: `{"roles":["FALH.Admin","FALH.Auditor"]}`,
			want:  []string{"FALH.Admin", "FALH.Auditor"},
		},
		{
			// Zitadel puts role names in the object keys, not the values. A shape
			// assuming an array finds nothing here and reads as "no groups", which
			// looks like a permissions problem rather than a configuration one.
			name:  "zitadel: role names as object keys",
			claim: "urn:zitadel:iam:org:project:roles",
			shape: oidc.ShapeObjectKeys,
			token: `{"urn:zitadel:iam:org:project:roles":{"falh-admin":{"orgid":"example.com"},"falh-auditor":{}}}`,
			want:  []string{"falh-admin", "falh-auditor"},
		},
		{
			name:  "space delimited",
			claim: "groups",
			shape: oidc.ShapeSpaceDelimited,
			token: `{"groups":"it-admins works-council"}`,
			want:  []string{"it-admins", "works-council"},
		},
		{
			name:  "claim absent yields no groups and no error",
			claim: "groups",
			shape: oidc.ShapeStringArray,
			token: `{"sub":"abc"}`,
			want:  nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := oidc.ExtractGroups(claimsOf(t, tc.token), tc.claim, tc.shape)
			if err != nil {
				t.Fatalf("ExtractGroups: %v", err)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// A claim name containing a dot must still be found. Splitting on dots unconditionally
// would break any provider using a dotted claim name.
func TestExtractGroups_PrefersTheLiteralClaimNameOverAPath(t *testing.T) {
	t.Parallel()

	claims := claimsOf(t, `{"a.b":["literal"],"a":{"b":["nested"]}}`)

	got, err := oidc.ExtractGroups(claims, "a.b", oidc.ShapeStringArray)
	if err != nil {
		t.Fatalf("ExtractGroups: %v", err)
	}
	if len(got) != 1 || got[0] != "literal" {
		t.Errorf("got %v, want the literal claim to win", got)
	}
}

// Above roughly 150–200 groups Entra replaces the claim with a pointer to Microsoft
// Graph. Treating that as "this user has no groups" turns a configuration problem into
// a permissions mystery, so it is detected and named.
func TestExtractGroups_MustNot_ReportOverageAsNoGroups(t *testing.T) {
	t.Parallel()

	claims := claimsOf(t, `{
		"_claim_names":   {"groups":"src1"},
		"_claim_sources": {"src1":{"endpoint":"https://graph.microsoft.com/v1.0/me/getMemberObjects"}}
	}`)

	_, err := oidc.ExtractGroups(claims, "groups", oidc.ShapeStringArray)
	if !errors.Is(err, oidc.ErrClaimOverage) {
		t.Fatalf("want ErrClaimOverage, got %v", err)
	}
	// The message is read by whoever is trying to work out why nobody can sign in.
	if !strings.Contains(err.Error(), "app role") {
		t.Errorf("the error does not point at the remedy: %v", err)
	}
}

func TestExtractGroups_RejectsAWrongShape(t *testing.T) {
	t.Parallel()

	// Silently returning nothing would look identical to a user with no groups.
	if _, err := oidc.ExtractGroups(claimsOf(t, `{"groups":{"a":{}}}`), "groups", oidc.ShapeStringArray); err == nil {
		t.Error("an object was accepted where an array was configured")
	}
	if _, err := oidc.ExtractGroups(claimsOf(t, `{"groups":["a"]}`), "groups", oidc.ShapeObjectKeys); err == nil {
		t.Error("an array was accepted where object keys were configured")
	}
	if _, err := oidc.ExtractGroups(claimsOf(t, `{"groups":[1,2]}`), "groups", oidc.ShapeStringArray); err == nil {
		t.Error("an array of numbers was accepted as group names")
	}
}

func TestParseShape(t *testing.T) {
	t.Parallel()

	for input, want := range map[string]oidc.ClaimShape{
		"string_array":    oidc.ShapeStringArray,
		"space_delimited": oidc.ShapeSpaceDelimited,
		"object_keys":     oidc.ShapeObjectKeys,
	} {
		got, err := oidc.ParseShape(input)
		if err != nil || got != want {
			t.Errorf("ParseShape(%q) = %v, %v", input, got, err)
		}
	}
	if _, err := oidc.ParseShape("whatever"); err == nil {
		t.Error("ParseShape accepted an unknown shape")
	}
}

func claimsOf(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("parsing the test token: %v", err)
	}
	return m
}
