package principal

import (
	"fmt"
	"sort"
	"strings"
)

// Role is a named set of capabilities. Roles are derived from identity provider claims
// on every request and are never stored: there is deliberately no row a compromised
// administrator session could change. See ADR 0005.
type Role string

// The four roles. Anyone signed in without one is an ordinary user: the extension works
// for them, the administration interface does not.
const (
	// RoleOwner may do everything, including the operations that would otherwise be a
	// path to escalation: managing passkeys, linking identities, hard deletion, key
	// operations and revealing a stored secret.
	RoleOwner Role = "owner"

	// RoleAdmin runs the system day to day but cannot widen their own reach.
	RoleAdmin Role = "admin"

	// RoleCredentialManager tends the vault and the login profiles. Separation of
	// duties: they see the health of their own objects, never who used them.
	RoleCredentialManager Role = "credential-manager"

	// RoleAuditor reads usage and security events and exports them. Nothing else.
	// Employee usage data is exactly what a works council or security officer needs
	// to see, and exactly what they should not be able to change.
	RoleAuditor Role = "auditor"
)

// Capability is one thing a role may do. Checks happen server-side per endpoint.
type Capability string

// The capabilities. Keep this list and the matrix below in step; the table test in
// roles_test.go is the specification.
const (
	CapCredentialRead   Capability = "credential:read"
	CapCredentialWrite  Capability = "credential:write"
	CapCredentialDelete Capability = "credential:delete"

	CapProfileRead    Capability = "profile:read"
	CapProfileWrite   Capability = "profile:write"
	CapProfileApprove Capability = "profile:approve"
	CapLearnStart     Capability = "profile:learn"

	// CapUsageViewOperational covers health of credentials and profiles: failure
	// counts, drift, pause state. CapUsageViewPersonal covers who used what and when.
	CapUsageViewOperational Capability = "usage:operational"
	CapUsageViewPersonal    Capability = "usage:personal"

	CapSecurityEventsView Capability = "security-events:view"
	CapUserListView       Capability = "user:list"
	CapExport             Capability = "audit:export"

	CapSessionRevoke Capability = "session:revoke"

	// CapPrincipalErase pseudonymises; CapPrincipalPurge removes audit rows outright
	// and is owner-exclusive and justification-bearing.
	CapPrincipalErase Capability = "principal:erase"
	CapPrincipalPurge Capability = "principal:purge"

	CapPasskeyManage Capability = "passkey:manage"
	CapIdentityLink  Capability = "identity:link"

	CapKeyRotate      Capability = "key:rotate"
	CapSecretsMigrate Capability = "secrets:migrate"

	// CapSecretReveal exists only where the deployment has explicitly enabled it, and
	// raises its own security event when used.
	CapSecretReveal Capability = "secret:reveal"
)

// matrix maps each role to what it may do.
var matrix = map[Role]map[Capability]bool{
	RoleOwner: allTrue(AllCapabilities()),

	RoleAdmin: allTrue([]Capability{
		CapCredentialRead, CapCredentialWrite, CapCredentialDelete,
		CapProfileRead, CapProfileWrite, CapProfileApprove, CapLearnStart,
		CapUsageViewOperational, CapUsageViewPersonal,
		CapSecurityEventsView, CapUserListView, CapExport,
		CapSessionRevoke, CapPrincipalErase,
	}),

	RoleCredentialManager: allTrue([]Capability{
		CapCredentialRead, CapCredentialWrite, CapCredentialDelete,
		CapProfileRead, CapProfileWrite, CapProfileApprove, CapLearnStart,
		CapUsageViewOperational,
	}),

	RoleAuditor: allTrue([]Capability{
		CapUsageViewOperational, CapUsageViewPersonal,
		CapSecurityEventsView, CapUserListView, CapExport,
	}),
}

// AllCapabilities returns every capability, in a stable order.
func AllCapabilities() []Capability {
	return []Capability{
		CapCredentialRead, CapCredentialWrite, CapCredentialDelete,
		CapProfileRead, CapProfileWrite, CapProfileApprove, CapLearnStart,
		CapUsageViewOperational, CapUsageViewPersonal,
		CapSecurityEventsView, CapUserListView, CapExport,
		CapSessionRevoke, CapPrincipalErase, CapPrincipalPurge,
		CapPasskeyManage, CapIdentityLink,
		CapKeyRotate, CapSecretsMigrate, CapSecretReveal,
	}
}

func allTrue(caps []Capability) map[Capability]bool {
	m := make(map[Capability]bool, len(caps))
	for _, c := range caps {
		m[c] = true
	}
	return m
}

// RoleSet is what a principal holds for the duration of one request.
type RoleSet []Role

// Can reports whether any held role grants the capability.
func (rs RoleSet) Can(c Capability) bool {
	for _, role := range rs {
		if matrix[role][c] {
			return true
		}
	}
	return false
}

// Has reports whether the set contains a specific role.
func (rs RoleSet) Has(want Role) bool {
	for _, role := range rs {
		if role == want {
			return true
		}
	}
	return false
}

// CanAdminister reports whether the set reaches the administration interface at all.
func (rs RoleSet) CanAdminister() bool {
	for _, role := range rs {
		if _, known := matrix[role]; known {
			return true
		}
	}
	return false
}

// Strings renders the set for storage in a session row or an audit entry.
func (rs RoleSet) Strings() []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, string(r))
	}
	sort.Strings(out)
	return out
}

// RoleMapping ties identity provider groups to roles. It comes from the environment, so
// there is nothing here an administration session can rewrite.
type RoleMapping struct {
	Owner             []string
	Admin             []string
	CredentialManager []string
	Auditor           []string
}

// Resolve turns the group values in a token into a role set.
//
// Matching is exact and case sensitive. Group values arrive verbatim — Keycloak may
// prefix a full path, Entra sends object GUIDs — and a lenient comparison here would be
// an authorization bug, not a convenience.
func (m RoleMapping) Resolve(groups []string) RoleSet {
	held := make(map[string]bool, len(groups))
	for _, g := range groups {
		held[g] = true
	}

	var roles RoleSet
	for _, pair := range m.pairs() {
		for _, group := range pair.groups {
			if held[group] {
				roles = append(roles, pair.role)
				break
			}
		}
	}
	return roles
}

// Validate reports configuration mistakes. A group mapped to two roles is almost always
// a copy-and-paste error that silently grants more than intended, so it is refused at
// startup rather than discovered later.
func (m RoleMapping) Validate() error {
	seen := make(map[string]Role)
	for _, pair := range m.pairs() {
		for _, group := range pair.groups {
			if group == "" {
				return fmt.Errorf("principal: an empty group value is mapped to %s", pair.role)
			}
			if strings.TrimSpace(group) != group {
				return fmt.Errorf("principal: group %q mapped to %s has surrounding whitespace; matching is exact", group, pair.role)
			}
			if other, clash := seen[group]; clash {
				return fmt.Errorf("principal: group %q is mapped to both %s and %s", group, other, pair.role)
			}
			seen[group] = pair.role
		}
	}
	return nil
}

type rolePair struct {
	role   Role
	groups []string
}

func (m RoleMapping) pairs() []rolePair {
	return []rolePair{
		{RoleOwner, m.Owner},
		{RoleAdmin, m.Admin},
		{RoleCredentialManager, m.CredentialManager},
		{RoleAuditor, m.Auditor},
	}
}
