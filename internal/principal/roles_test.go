package principal_test

import (
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
)

// The matrix is enforced server-side per endpoint. Hiding a control in the interface is
// not enforcement, so this table is the actual specification.
func TestRoleSet_Can(t *testing.T) {
	t.Parallel()

	const (
		yes = true
		no  = false
	)

	for _, tc := range []struct {
		role principal.Role
		cap  principal.Capability
		want bool
	}{
		// An owner may do everything, including the things that would otherwise be a
		// path to escalation.
		{principal.RoleOwner, principal.CapCredentialWrite, yes},
		{principal.RoleOwner, principal.CapPasskeyManage, yes},
		{principal.RoleOwner, principal.CapPrincipalPurge, yes},
		{principal.RoleOwner, principal.CapKeyRotate, yes},
		{principal.RoleOwner, principal.CapSecretReveal, yes},

		// An administrator runs the system day to day but cannot widen their own
		// reach: no passkeys, no hard deletion, no key operations, no reveal.
		{principal.RoleAdmin, principal.CapCredentialWrite, yes},
		{principal.RoleAdmin, principal.CapProfileApprove, yes},
		{principal.RoleAdmin, principal.CapUsageViewPersonal, yes},
		{principal.RoleAdmin, principal.CapPrincipalErase, yes},
		{principal.RoleAdmin, principal.CapSessionRevoke, yes},
		{principal.RoleAdmin, principal.CapPasskeyManage, no},
		{principal.RoleAdmin, principal.CapPrincipalPurge, no},
		{principal.RoleAdmin, principal.CapKeyRotate, no},
		{principal.RoleAdmin, principal.CapSecretReveal, no},
		{principal.RoleAdmin, principal.CapIdentityLink, no},

		// A credential manager tends the vault. Separation of duties means they see
		// the health of their own objects but never who used them.
		{principal.RoleCredentialManager, principal.CapCredentialWrite, yes},
		{principal.RoleCredentialManager, principal.CapProfileWrite, yes},
		{principal.RoleCredentialManager, principal.CapLearnStart, yes},
		{principal.RoleCredentialManager, principal.CapUsageViewOperational, yes},
		{principal.RoleCredentialManager, principal.CapUsageViewPersonal, no},
		{principal.RoleCredentialManager, principal.CapUserListView, no},
		{principal.RoleCredentialManager, principal.CapSecurityEventsView, no},

		// An auditor reads. That is the entire point of the role.
		{principal.RoleAuditor, principal.CapUsageViewPersonal, yes},
		{principal.RoleAuditor, principal.CapSecurityEventsView, yes},
		{principal.RoleAuditor, principal.CapUserListView, yes},
		{principal.RoleAuditor, principal.CapExport, yes},
		{principal.RoleAuditor, principal.CapCredentialWrite, no},
		{principal.RoleAuditor, principal.CapCredentialDelete, no},
		{principal.RoleAuditor, principal.CapProfileWrite, no},
		{principal.RoleAuditor, principal.CapSessionRevoke, no},
	} {
		t.Run(string(tc.role)+"/"+string(tc.cap), func(t *testing.T) {
			t.Parallel()
			if got := (principal.RoleSet{tc.role}).Can(tc.cap); got != tc.want {
				t.Errorf("RoleSet{%s}.Can(%s) = %v, want %v", tc.role, tc.cap, got, tc.want)
			}
		})
	}
}

func TestRoleSet_CombinesCapabilities(t *testing.T) {
	t.Parallel()

	both := principal.RoleSet{principal.RoleAuditor, principal.RoleCredentialManager}

	if !both.Can(principal.CapUsageViewPersonal) {
		t.Error("the auditor half of the set lost its read access")
	}
	if !both.Can(principal.CapCredentialWrite) {
		t.Error("the credential manager half of the set lost its write access")
	}
	if both.Can(principal.CapPasskeyManage) {
		t.Error("combining two roles produced a capability neither has")
	}
}

// Anyone signed in without a mapped role is an ordinary user: the extension works, the
// administration interface does not.
func TestRoleSet_EmptyGrantsNothing(t *testing.T) {
	t.Parallel()

	var none principal.RoleSet
	for _, c := range principal.AllCapabilities() {
		if none.Can(c) {
			t.Errorf("an empty role set granted %s", c)
		}
	}
	if none.CanAdminister() {
		t.Error("an empty role set was treated as having administrative access")
	}
}

func TestResolveRoles_MapsGroupsToRoles(t *testing.T) {
	t.Parallel()

	mapping := principal.RoleMapping{
		Owner:             []string{"falh-owners"},
		Admin:             []string{"falh-admins", "it-leads"},
		CredentialManager: []string{"falh-cred-managers"},
		Auditor:           []string{"works-council", "security-office"},
	}

	got := mapping.Resolve([]string{"it-leads", "unrelated-group", "security-office"})

	if !got.Has(principal.RoleAdmin) {
		t.Error("a mapped admin group did not produce the admin role")
	}
	if !got.Has(principal.RoleAuditor) {
		t.Error("a mapped auditor group did not produce the auditor role")
	}
	if got.Has(principal.RoleOwner) {
		t.Error("an unmapped group produced the owner role")
	}
}

// Group values arrive verbatim from the identity provider. Keycloak may prefix a full
// path, Entra sends object GUIDs. Matching must be exact and case sensitive, because a
// loose comparison here is an authorization bug.
func TestResolveRoles_MustNot_MatchLoosely(t *testing.T) {
	t.Parallel()

	mapping := principal.RoleMapping{Owner: []string{"falh-owners"}}

	for _, group := range []string{
		"FALH-OWNERS",
		"falh-owners-readonly",
		"prefix-falh-owners",
		" falh-owners",
		"falh-owners ",
		"/falh-owners",
	} {
		if mapping.Resolve([]string{group}).Has(principal.RoleOwner) {
			t.Errorf("group %q was accepted as the owner group", group)
		}
	}

	if !mapping.Resolve([]string{"falh-owners"}).Has(principal.RoleOwner) {
		t.Error("the exact group value was not accepted")
	}
}

func TestRoleMapping_RejectsAGroupMappedTwice(t *testing.T) {
	t.Parallel()

	// Mapping one group to two roles is almost always a copy-and-paste mistake, and it
	// silently grants more than intended. Refusing it at startup is cheap.
	m := principal.RoleMapping{
		Owner: []string{"falh-owners"},
		Admin: []string{"falh-owners"},
	}
	if err := m.Validate(); err == nil {
		t.Fatal("Validate accepted a group mapped to two roles")
	}

	if err := (principal.RoleMapping{Owner: []string{"a"}, Admin: []string{"b"}}).Validate(); err != nil {
		t.Errorf("Validate rejected a sound mapping: %v", err)
	}
}

func TestCanAdminister(t *testing.T) {
	t.Parallel()

	for _, role := range []principal.Role{
		principal.RoleOwner, principal.RoleAdmin,
		principal.RoleCredentialManager, principal.RoleAuditor,
	} {
		if !(principal.RoleSet{role}).CanAdminister() {
			t.Errorf("%s should reach the administration interface", role)
		}
	}
}
