package audit_test

import (
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
)

// An action with no class would be given a lifetime by accident. Every one must be
// classified deliberately.
func TestClassOf_CoversEveryAction(t *testing.T) {
	t.Parallel()

	for _, a := range allActions() {
		if _, err := audit.ClassOf(a); err != nil {
			t.Errorf("%v", err)
		}
	}
	if _, err := audit.ClassOf(audit.Action("invented")); err == nil {
		t.Error("ClassOf accepted an unknown action instead of reporting it")
	}
}

// Size trimming removes the oldest entries of the lower classes. If a break-glass
// sign-in were classified as access, a busy week could push it out — losing exactly the
// entry an investigation would start from.
func TestSecurityRelevantActionsAreClassifiedAsSecurity(t *testing.T) {
	t.Parallel()

	for _, a := range []audit.Action{
		audit.ActionBreakGlassSignIn,
		audit.ActionBreakGlassEnrol,
		audit.ActionSecretRevealed,
		audit.ActionSessionRevoked,
		audit.ActionStrengthRefused,
		audit.ActionPrincipalPurged,
		audit.ActionIdentityLinked,
	} {
		class, err := audit.ClassOf(a)
		if err != nil {
			t.Fatalf("ClassOf(%s): %v", a, err)
		}
		if class != audit.ClassSecurity {
			t.Errorf("%s is classified %s; it must be security so size trimming cannot remove it", a, class)
		}
	}
}

// Only a server-side release means a secret reached someone. Counting anything else
// would overstate usage, and counting a page visit would turn the audit trail into a
// browsing record.
func TestCountsAsUsage_OnlyForAnActualRelease(t *testing.T) {
	t.Parallel()

	if !audit.CountsAsUsage(audit.ActionCredentialReleased) {
		t.Error("a credential release must count as usage")
	}
	for _, a := range []audit.Action{
		audit.ActionCredentialRequested,
		audit.ActionCredentialDenied,
		audit.ActionLoginOutcome,
		audit.ActionDetectionFailed,
	} {
		if audit.CountsAsUsage(a) {
			t.Errorf("%s must not count as usage", a)
		}
	}
}

// Pausing on a detection failure would take a perfectly good credential out of service
// because somebody redesigned a login page. The two cases need different handling and
// different tickets.
func TestPausesCredential_DistinguishesStaleSecretsFromChangedApplications(t *testing.T) {
	t.Parallel()

	for _, r := range []audit.FailureReason{audit.FailBadCredentials, audit.FailTOTPRejected} {
		if !audit.PausesCredential(r) {
			t.Errorf("%s indicates the stored secret is wrong and must pause the credential", r)
		}
	}
	for _, r := range []audit.FailureReason{
		audit.FailFormNotFound, audit.FailLocatorFailed,
		audit.FailTimeout, audit.FailUserCancelled, audit.FailPageError,
	} {
		if audit.PausesCredential(r) {
			t.Errorf("%s indicates the application changed and must not pause the credential", r)
		}
	}
}

func allActions() []audit.Action {
	return []audit.Action{
		audit.ActionCredentialRequested, audit.ActionCredentialDenied,
		audit.ActionCredentialReleased, audit.ActionLoginOutcome,
		audit.ActionAdminSignIn, audit.ActionAdminSignOut,
		audit.ActionCredentialCreate, audit.ActionCredentialUpdate,
		audit.ActionCredentialDelete, audit.ActionProfileApprove,
		audit.ActionBreakGlassSignIn, audit.ActionBreakGlassEnrol,
		audit.ActionPasskeyDisabled, audit.ActionSecretRevealed,
		audit.ActionSessionRevoked, audit.ActionStrengthRefused,
		audit.ActionRateLimited, audit.ActionPrincipalErased,
		audit.ActionPrincipalPurged, audit.ActionIdentityLinked,
		audit.ActionRoleSnapshotStale, audit.ActionBackendUnavailable,
		audit.ActionLocatorDrift, audit.ActionDetectionFailed,
		audit.ActionCredentialPaused,
	}
}
