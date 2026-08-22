package audit

import "fmt"

// Class decides how long an event is kept and whether size-based trimming may remove it.
//
// Staging matters: with one retention period, a burst of routine traffic would push out
// the rare entries that a protocol exists for in the first place.
type Class string

const (
	// ClassSecurity covers break-glass sign-ins, reveals, role changes, purges and
	// refused authentication strength. Kept longest and never trimmed for size.
	ClassSecurity Class = "security"

	// ClassAccess covers credential releases and denials — the record of who reached
	// which secret. Its retention is the one with a data protection dimension.
	ClassAccess Class = "access"

	// ClassOperational covers drift, escalation levels and similar. Short-lived, then
	// aggregated.
	ClassOperational Class = "operational"
)

// Action names what happened.
type Action string

const (
	// Credential lifecycle. Only CredentialReleased means a secret actually left the
	// server, and only it counts as usage.
	ActionCredentialRequested Action = "credential_requested"
	ActionCredentialDenied    Action = "credential_denied"
	ActionCredentialReleased  Action = "credential_released"
	ActionLoginOutcome        Action = "login_outcome"

	// Administration.
	ActionAdminSignIn      Action = "admin_sign_in"
	ActionAdminSignOut     Action = "admin_sign_out"
	ActionCredentialCreate Action = "credential_create"
	ActionCredentialUpdate Action = "credential_update"
	ActionCredentialDelete Action = "credential_delete"
	ActionProfileApprove   Action = "profile_approve"

	// Security-relevant. These are the entries an investigation starts from.
	ActionBreakGlassSignIn   Action = "break_glass_sign_in"
	ActionBreakGlassEnrol    Action = "break_glass_enrol"
	ActionPasskeyDisabled    Action = "passkey_disabled"
	ActionSecretRevealed     Action = "secret_revealed"
	ActionSessionRevoked     Action = "session_revoked"
	ActionStrengthRefused    Action = "authentication_strength_refused"
	ActionRateLimited        Action = "rate_limited"
	ActionPrincipalErased    Action = "principal_erased"
	ActionPrincipalPurged    Action = "principal_purged"
	ActionIdentityLinked     Action = "identity_linked"
	ActionRoleSnapshotStale  Action = "role_snapshot_stale"
	ActionBackendUnavailable Action = "backend_unavailable"

	// Operational.
	ActionLocatorDrift     Action = "locator_drift"
	ActionDetectionFailed  Action = "detection_failed"
	ActionCredentialPaused Action = "credential_paused"
)

// classOf maps each action to its retention class. An action missing from this map is a
// programming error rather than something to default quietly, because defaulting would
// silently give an event the wrong lifetime.
var classOf = map[Action]Class{
	ActionCredentialRequested: ClassAccess,
	ActionCredentialDenied:    ClassAccess,
	ActionCredentialReleased:  ClassAccess,
	ActionLoginOutcome:        ClassAccess,

	ActionAdminSignIn:      ClassAccess,
	ActionAdminSignOut:     ClassAccess,
	ActionCredentialCreate: ClassAccess,
	ActionCredentialUpdate: ClassAccess,
	ActionCredentialDelete: ClassAccess,
	ActionProfileApprove:   ClassAccess,

	ActionBreakGlassSignIn:   ClassSecurity,
	ActionBreakGlassEnrol:    ClassSecurity,
	ActionPasskeyDisabled:    ClassSecurity,
	ActionSecretRevealed:     ClassSecurity,
	ActionSessionRevoked:     ClassSecurity,
	ActionStrengthRefused:    ClassSecurity,
	ActionRateLimited:        ClassSecurity,
	ActionPrincipalErased:    ClassSecurity,
	ActionPrincipalPurged:    ClassSecurity,
	ActionIdentityLinked:     ClassSecurity,
	ActionRoleSnapshotStale:  ClassSecurity,
	ActionBackendUnavailable: ClassSecurity,

	ActionLocatorDrift:     ClassOperational,
	ActionDetectionFailed:  ClassOperational,
	ActionCredentialPaused: ClassOperational,
}

// ClassOf reports the retention class of an action.
func ClassOf(a Action) (Class, error) {
	if c, ok := classOf[a]; ok {
		return c, nil
	}
	return "", fmt.Errorf("audit: action %q has no retention class; add it to classOf", a)
}

// CountsAsUsage reports whether an action means a secret actually reached someone.
//
// Only a server-side release does. Visiting a page that happens to be configured is not
// usage, and it is never reported to the server at all — it would be browsing data with
// no operational value. See the anti-tracking rules in the extension.
func CountsAsUsage(a Action) bool { return a == ActionCredentialReleased }

// DenialReason explains a refused credential request. Naming them individually is what
// lets an administrator tell "this person is not entitled" from "this credential is
// paused because the stored password is stale".
type DenialReason string

const (
	DenyNoEntitlement      DenialReason = "no_entitlement"
	DenyNoCredential       DenialReason = "no_credential"
	DenyCredentialDisabled DenialReason = "credential_disabled"
	DenyCredentialPaused   DenialReason = "credential_paused"
	DenyRateLimited        DenialReason = "rate_limited"
	DenyTokenInvalid       DenialReason = "token_invalid"
	DenyACRInsufficient    DenialReason = "acr_insufficient"
	DenyRevoked            DenialReason = "revoked"
)

// Outcome is the result of an attempt as reported by the extension.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailed  Outcome = "failed"
	OutcomeAborted Outcome = "aborted"

	// OutcomeUndetermined is recorded when no report arrives within the window. The
	// extension could stay silent or lie, so an attempt whose end is unknown is
	// written down as unknown rather than dropped.
	OutcomeUndetermined Outcome = "undetermined"
)

// FailureReason distinguishes the two cases that otherwise both arrive as "it does not
// work": a stale stored password, and an application that has been rebuilt.
type FailureReason string

const (
	// FailBadCredentials means the stored password is wrong. The credential is paused
	// and the administrator alerted.
	FailBadCredentials FailureReason = "bad_credentials"

	// FailFormNotFound and FailLocatorFailed mean the application changed. That is a
	// drift entry, not a credential problem.
	FailFormNotFound  FailureReason = "form_not_found"
	FailLocatorFailed FailureReason = "locator_failed"

	FailTOTPRejected  FailureReason = "totp_rejected"
	FailTimeout       FailureReason = "timeout"
	FailUserCancelled FailureReason = "user_cancelled"
	FailPageError     FailureReason = "page_error"
)

// PausesCredential reports whether a failure indicates the stored secret itself is at
// fault. Pausing on a detection failure would take a working credential out of service
// because somebody redesigned a login page.
func PausesCredential(r FailureReason) bool {
	return r == FailBadCredentials || r == FailTOTPRejected
}
