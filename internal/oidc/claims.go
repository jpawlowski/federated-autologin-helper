package oidc

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrClaimOverage reports that the identity provider replaced the group claim with a
// pointer to a directory endpoint because the user is in too many groups.
//
// This is detected explicitly because the alternative — an empty group list — is
// indistinguishable from a user who genuinely has no groups, and sends whoever is
// debugging it looking at permissions instead of at configuration.
var ErrClaimOverage = errors.New("oidc: the group claim was replaced by an overage reference")

// ClaimShape describes how the values are arranged inside the claim. The five supported
// providers disagree enough on this that assuming one shape guarantees a broken
// deployment.
type ClaimShape string

const (
	// ShapeStringArray is a plain JSON array of strings: Keycloak, Authentik,
	// Authelia, and Entra for both groups and app roles.
	ShapeStringArray ClaimShape = "string_array"

	// ShapeSpaceDelimited is a single string with space-separated values.
	ShapeSpaceDelimited ClaimShape = "space_delimited"

	// ShapeObjectKeys takes the *keys* of an object. Zitadel puts role names there and
	// organisation detail in the values, so an array-shaped reading finds nothing.
	ShapeObjectKeys ClaimShape = "object_keys"
)

// ParseShape converts the configured value.
func ParseShape(s string) (ClaimShape, error) {
	switch ClaimShape(s) {
	case ShapeStringArray:
		return ShapeStringArray, nil
	case ShapeSpaceDelimited:
		return ShapeSpaceDelimited, nil
	case ShapeObjectKeys:
		return ShapeObjectKeys, nil
	default:
		return "", fmt.Errorf("oidc: unknown claim shape %q; expected string_array, space_delimited or object_keys", s)
	}
}

// ExtractGroups reads group or role values out of decoded token claims.
//
// A missing claim is not an error: a user genuinely may hold no groups. A claim that is
// present but shaped differently than configured *is* an error, because returning
// nothing there would be indistinguishable from the legitimate case and would read as a
// permissions problem.
func ExtractGroups(claims map[string]any, claimPath string, shape ClaimShape) ([]string, error) {
	if err := checkOverage(claims, claimPath); err != nil {
		return nil, err
	}

	value, found := lookup(claims, claimPath)
	if !found {
		return nil, nil
	}

	switch shape {
	case ShapeStringArray:
		return asStringArray(value, claimPath)
	case ShapeSpaceDelimited:
		return asSpaceDelimited(value, claimPath)
	case ShapeObjectKeys:
		return asObjectKeys(value, claimPath)
	default:
		return nil, fmt.Errorf("oidc: unknown claim shape %q", shape)
	}
}

// lookup finds a claim by name, preferring an exact match over a dotted path.
//
// Both forms occur: Keycloak nests roles under realm_access.roles, while other providers
// use claim names that themselves contain dots. Splitting unconditionally would break
// the second group.
func lookup(claims map[string]any, path string) (any, bool) {
	if v, ok := claims[path]; ok {
		return v, true
	}

	current := any(claims)
	for _, segment := range strings.Split(path, ".") {
		obj, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = obj[segment]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

// checkOverage looks for the distributed-claim markers Entra emits in place of a group
// claim that grew too large.
func checkOverage(claims map[string]any, claimPath string) error {
	names, ok := claims["_claim_names"].(map[string]any)
	if !ok {
		return nil
	}
	if _, referenced := names[claimPath]; !referenced {
		return nil
	}
	return fmt.Errorf(
		"%w: the identity provider moved %q to a directory endpoint because this user is in too many groups. "+
			"FALH does not follow that reference — it would need directory permissions and another network call in the "+
			"sign-in path. Configure app roles instead and point FALH_OIDC_GROUPS_CLAIM at them",
		ErrClaimOverage, claimPath)
}

func asStringArray(value any, claimPath string) ([]string, error) {
	items, ok := value.([]any)
	if !ok {
		return nil, shapeMismatch(claimPath, value, "an array of strings")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("oidc: claim %q contains a non-string value (%T); group values must be strings", claimPath, item)
		}
		out = append(out, s)
	}
	return out, nil
}

func asSpaceDelimited(value any, claimPath string) ([]string, error) {
	s, ok := value.(string)
	if !ok {
		return nil, shapeMismatch(claimPath, value, "a space-delimited string")
	}
	return strings.Fields(s), nil
}

func asObjectKeys(value any, claimPath string) ([]string, error) {
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, shapeMismatch(claimPath, value, "an object whose keys are the values")
	}
	out := make([]string, 0, len(obj))
	for key := range obj {
		out = append(out, key)
	}
	// Map iteration order is random; a stable order keeps audit entries comparable.
	sort.Strings(out)
	return out, nil
}

func shapeMismatch(claimPath string, value any, want string) error {
	return fmt.Errorf(
		"oidc: claim %q is %T but FALH_OIDC_GROUPS_SHAPE expects %s. "+
			"Use the claims inspector in the administration interface to see what your provider actually sends",
		claimPath, value, want)
}
