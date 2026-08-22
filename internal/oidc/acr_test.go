package oidc_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/oidc"
)

func TestStrengthFromClaims(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		token   string
		wantACR string
		wantAMR string
	}{
		{"standard acr and amr", `{"acr":"phr","amr":["hwk","mfa"]}`, "phr", "hwk mfa"},
		{"entra uses acrs, plural", `{"acrs":["c1","c2"]}`, "c1", ""},
		{"amr as a bare string", `{"amr":"pwd otp"}`, "", "pwd otp"},
		{"nothing reported", `{"sub":"abc"}`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := oidc.StrengthFromClaims(claimsOf(t, tc.token))
			if got.ACR != tc.wantACR {
				t.Errorf("ACR = %q, want %q", got.ACR, tc.wantACR)
			}
			if strings.Join(got.AMR, " ") != tc.wantAMR {
				t.Errorf("AMR = %v, want %q", got.AMR, tc.wantAMR)
			}
		})
	}
}

func TestSatisfies_AcceptsAMatchingSignIn(t *testing.T) {
	t.Parallel()

	req := oidc.StrengthRequirement{AcceptedACR: []string{"c1", "phr"}, RequiredAMR: []string{"hwk"}}
	if err := req.Satisfies(oidc.Strength{ACR: "phr", AMR: []string{"hwk", "mfa"}}); err != nil {
		t.Errorf("a matching sign-in was rejected: %v", err)
	}
}

// The failure mode nobody notices: a provider that emits no acr claim silently disables
// the requirement. Absence must count as "not met".
func TestSatisfies_MustNot_TreatAMissingClaimAsSuccess(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		req oidc.StrengthRequirement
		got oidc.Strength
	}{
		"acr required, none reported": {
			oidc.StrengthRequirement{AcceptedACR: []string{"c1"}},
			oidc.Strength{},
		},
		"amr required, none reported": {
			oidc.StrengthRequirement{RequiredAMR: []string{"hwk"}},
			oidc.Strength{ACR: "c1"},
		},
		"acr reported but not accepted": {
			oidc.StrengthRequirement{AcceptedACR: []string{"c1"}},
			oidc.Strength{ACR: "c2"},
		},
		"one required method missing": {
			oidc.StrengthRequirement{RequiredAMR: []string{"hwk", "mfa"}},
			oidc.Strength{AMR: []string{"hwk"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tc.req.Satisfies(tc.got)
			if !errors.Is(err, oidc.ErrInsufficientAuthentication) {
				t.Fatalf("want ErrInsufficientAuthentication, got %v", err)
			}
		})
	}
}

// Whoever reads this message is trying to work out why their security key was refused.
// It has to say what arrived, not only what was wanted.
func TestSatisfies_ReportsWhatTheTokenActuallyCarried(t *testing.T) {
	t.Parallel()

	req := oidc.StrengthRequirement{AcceptedACR: []string{"c1"}}
	err := req.Satisfies(oidc.Strength{ACR: "urn:example:loa2"})

	if !strings.Contains(err.Error(), "urn:example:loa2") {
		t.Errorf("the error does not report the value received: %v", err)
	}
	if !strings.Contains(err.Error(), "c1") {
		t.Errorf("the error does not report the value expected: %v", err)
	}
}

func TestSatisfies_NoRequirementAcceptsAnything(t *testing.T) {
	t.Parallel()

	if err := (oidc.StrengthRequirement{}).Satisfies(oidc.Strength{}); err != nil {
		t.Errorf("an empty requirement rejected a sign-in: %v", err)
	}
}

func TestChallenge_IsAWellFormedStepUpHeader(t *testing.T) {
	t.Parallel()

	got := oidc.StrengthRequirement{AcceptedACR: []string{"c1", "c2"}}.Challenge()

	for _, want := range []string{
		`error="insufficient_user_authentication"`,
		`acr_values="c1 c2"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("challenge %q is missing %s", got, want)
		}
	}
}
