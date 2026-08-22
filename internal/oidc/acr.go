// Package oidc handles everything to do with the identity provider: discovery, token
// verification, claim extraction, authentication strength, provider presets and logout.
//
// There are no per-provider code paths. Differences between the five supported providers
// are expressed as configuration, which is what keeps a sixth from needing new code.
package oidc

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInsufficientAuthentication reports that the sign-in did not reach the required
// strength. It carries what was required so the caller can build an RFC 9470 challenge.
var ErrInsufficientAuthentication = errors.New("oidc: authentication strength not met")

// StrengthRequirement expresses what a sign-in must have achieved.
//
// The values are configurable rather than hard-coded because providers disagree on
// vocabulary: one calls a security key `hwk`, another `fido`, another `phr`. Guessing
// would either lock everyone out or let a password through.
type StrengthRequirement struct {
	// AcceptedACR lists acceptable acr, or Entra's acrs, values. Empty means the ACR
	// is not examined.
	AcceptedACR []string

	// RequiredAMR lists authentication methods that must all be present.
	RequiredAMR []string
}

// IsZero reports whether nothing is required.
func (r StrengthRequirement) IsZero() bool {
	return len(r.AcceptedACR) == 0 && len(r.RequiredAMR) == 0
}

// Strength is what a token actually reports.
type Strength struct {
	ACR string
	AMR []string
}

// StrengthFromClaims reads the reported strength. Entra uses `acrs` (plural) for
// authentication context, everyone else `acr`, so both are accepted.
func StrengthFromClaims(claims map[string]any) Strength {
	var s Strength

	if v, ok := claims["acr"].(string); ok {
		s.ACR = v
	} else if values, ok := claims["acrs"].([]any); ok && len(values) > 0 {
		if first, ok := values[0].(string); ok {
			s.ACR = first
		}
	}

	if values, ok := claims["amr"].([]any); ok {
		for _, v := range values {
			if str, ok := v.(string); ok {
				s.AMR = append(s.AMR, str)
			}
		}
	} else if single, ok := claims["amr"].(string); ok {
		// Not standard, but some providers emit a bare string.
		s.AMR = strings.Fields(single)
	}

	return s
}

// Satisfies reports whether a sign-in meets the requirement.
//
// It fails closed: if a requirement is configured and the token carries nothing to
// judge it by, the requirement is not met. Treating an absent claim as "probably fine"
// would quietly disable the control on any provider that does not emit it — the failure
// mode nobody notices.
func (r StrengthRequirement) Satisfies(s Strength) error {
	if r.IsZero() {
		return nil
	}

	if len(r.AcceptedACR) > 0 {
		if s.ACR == "" {
			return fmt.Errorf("%w: an authentication context is required (%s) but the token carries no acr claim",
				ErrInsufficientAuthentication, strings.Join(r.AcceptedACR, ", "))
		}
		if !contains(r.AcceptedACR, s.ACR) {
			return fmt.Errorf("%w: the token reports acr %q, which is not among the accepted values (%s)",
				ErrInsufficientAuthentication, s.ACR, strings.Join(r.AcceptedACR, ", "))
		}
	}

	if len(r.RequiredAMR) > 0 {
		if len(s.AMR) == 0 {
			return fmt.Errorf("%w: methods %s are required but the token carries no amr claim",
				ErrInsufficientAuthentication, strings.Join(r.RequiredAMR, ", "))
		}
		for _, want := range r.RequiredAMR {
			if !contains(s.AMR, want) {
				return fmt.Errorf("%w: the token reports methods [%s] and is missing %q",
					ErrInsufficientAuthentication, strings.Join(s.AMR, " "), want)
			}
		}
	}

	return nil
}

// Challenge renders the RFC 9470 WWW-Authenticate value asking the client to step up.
func (r StrengthRequirement) Challenge() string {
	var b strings.Builder
	b.WriteString(`Bearer error="insufficient_user_authentication"`)
	b.WriteString(`, error_description="a stronger sign-in is required for this credential"`)
	if len(r.AcceptedACR) > 0 {
		b.WriteString(`, acr_values="`)
		b.WriteString(strings.Join(r.AcceptedACR, " "))
		b.WriteString(`"`)
	}
	return b.String()
}

func contains(haystack []string, needle string) bool {
	for _, v := range haystack {
		if v == needle {
			return true
		}
	}
	return false
}
