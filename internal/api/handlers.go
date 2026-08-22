package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/extsession"
	"github.com/jpawlowski/federated-autologin-helper/internal/oidc"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

func withSession(r *http.Request, sc *sessionContext) context.Context {
	return context.WithValue(r.Context(), sessionKey, sc)
}

func sessionOf(r *http.Request) *sessionContext {
	sc, _ := r.Context().Value(sessionKey).(*sessionContext)
	return sc
}

// --- session ---------------------------------------------------------------

type sessionRequest struct {
	IDToken          string `json:"id_token"`
	ExtensionID      string `json:"extension_id"`
	ExtensionVersion string `json:"extension_version"`
}

type sessionResponse struct {
	AccessToken   string   `json:"access_token"`
	TokenType     string   `json:"token_type"`
	ExpiresIn     int      `json:"expires_in"`
	RefreshHandle string   `json:"refresh_handle"`
	Roles         []string `json:"roles"`
	Capabilities  []string `json:"capabilities"`
	APIVersion    string   `json:"api_version"`
}

// handleSessionCreate exchanges a verified identity provider token for a FALH session.
func (s *Server) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	if s.deps.Provider == nil {
		s.fail(w, http.StatusServiceUnavailable, "no_provider", "no identity provider is configured")
		return
	}

	var req sessionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		s.fail(w, http.StatusBadRequest, "invalid_request", "the request body could not be read")
		return
	}

	// The proof is verified without a token: none exists yet, and this is the request
	// that binds the session to the key presented here.
	proof, err := s.deps.DPoP.Verify(r.Header.Get("DPoP"), r.Method, s.absoluteURL(r), "")
	if err != nil {
		s.unauthorized(w, "invalid_dpop_proof", err.Error())
		return
	}

	identity, err := s.deps.Provider.VerifyIDToken(r.Context(), req.IDToken)
	if err != nil {
		s.deps.Logger.Warn("extension sign-in rejected", "error", err)
		s.unauthorized(w, "invalid_token", "the identity token could not be verified")
		return
	}

	p, roles, err := s.deps.Principals.UpsertFromOIDC(r.Context(), principal.Identity{
		Issuer:      identity.Issuer,
		Subject:     identity.Subject,
		Email:       identity.Email,
		DisplayName: identity.DisplayName,
		Groups:      identity.Groups,
		ACR:         identity.Strength.ACR,
		AMR:         strings.Join(identity.Strength.AMR, " "),
		SessionID:   identity.SessionID,
	}, identity.EmailVerified)
	if err != nil {
		s.deps.Logger.Error("recording the sign-in", "error", err)
		s.fail(w, http.StatusInternalServerError, "internal", "could not record the sign-in")
		return
	}

	grant, err := s.deps.Sessions.Issue(r.Context(), p.ID, roles, proof.Thumbprint,
		identity.Strength.ACR, identity.SessionID,
		req.ExtensionID, req.ExtensionVersion, s.deps.ClientIP.ClientIP(r))
	if err != nil {
		s.deps.Logger.Error("issuing a session", "error", err)
		s.fail(w, http.StatusInternalServerError, "internal", "could not issue a session")
		return
	}

	s.writeJSON(w, http.StatusOK, sessionResponse{
		AccessToken:   grant.AccessToken,
		TokenType:     "DPoP",
		ExpiresIn:     grant.ExpiresIn,
		RefreshHandle: grant.RefreshHandle,
		Roles:         grant.Roles,
		Capabilities:  capabilities,
		APIVersion:    Version,
	})
}

type refreshRequest struct {
	RefreshHandle string `json:"refresh_handle"`
}

func (s *Server) handleSessionRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		s.fail(w, http.StatusBadRequest, "invalid_request", "the request body could not be read")
		return
	}

	proof, err := s.deps.DPoP.Verify(r.Header.Get("DPoP"), r.Method, s.absoluteURL(r), "")
	if err != nil {
		s.unauthorized(w, "invalid_dpop_proof", err.Error())
		return
	}

	grant, err := s.deps.Sessions.Refresh(r.Context(), req.RefreshHandle, proof.Thumbprint, nil, "")
	if err != nil {
		switch {
		case errors.Is(err, extsession.ErrHandleReused):
			// Loud on purpose: a legitimate client never does this.
			s.record(r, audit.Event{
				Action:   audit.ActionSessionRevoked,
				ClientIP: s.deps.ClientIP.ClientIP(r),
				Result:   "denied",
				Detail:   "a spent refresh handle was presented again; the session chain was revoked",
			})
			s.unauthorized(w, "session_revoked", "this session has been ended and must be established again")
		case errors.Is(err, extsession.ErrKeyMismatch):
			s.unauthorized(w, "invalid_dpop_proof", "the handle is bound to a different key")
		default:
			s.unauthorized(w, "invalid_grant", "the session could not be refreshed")
		}
		return
	}

	s.writeJSON(w, http.StatusOK, sessionResponse{
		AccessToken:   grant.AccessToken,
		TokenType:     "DPoP",
		ExpiresIn:     grant.ExpiresIn,
		RefreshHandle: grant.RefreshHandle,
		Roles:         grant.Roles,
		Capabilities:  capabilities,
		APIVersion:    Version,
	})
}

func (s *Server) handleSessionDelete(w http.ResponseWriter, r *http.Request) {
	sc := sessionOf(r)
	if err := s.deps.Sessions.Revoke(r.Context(), sc.claims.SessionID, sc.claims.PrincipalID, "signed out from the extension"); err != nil {
		s.fail(w, http.StatusInternalServerError, "internal", "could not end the session")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- policy ----------------------------------------------------------------

type policyEntry struct {
	Host      string          `json:"host"`
	ProfileID string          `json:"profile_id,omitempty"`
	Mode      string          `json:"mode"`
	Approved  bool            `json:"approved"`
	Flow      json.RawMessage `json:"flow,omitempty"`
}

type policyResponse struct {
	APIVersion   string        `json:"api_version"`
	Capabilities []string      `json:"capabilities"`
	Entries      []policyEntry `json:"entries"`
}

// handlePolicy returns the hosts this person could obtain a credential for, with the
// profiles needed to act on them — and no secrets whatsoever.
//
// The extension matches navigations against this locally. It never asks the server
// whether a given site is covered, which is why visiting an unconfigured page produces no
// network traffic at all and leaves no record anywhere.
func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	sc := sessionOf(r)

	groups, subject, err := s.groupsAndSubject(r, sc)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "internal", "could not determine entitlements")
		return
	}

	entries, err := s.policyFor(r, groups, subject)
	if err != nil {
		s.deps.Logger.Error("building the policy", "error", err)
		s.fail(w, http.StatusInternalServerError, "internal", "could not build the policy")
		return
	}

	body := policyResponse{APIVersion: Version, Capabilities: capabilities, Entries: entries}

	// The ETag turns the poll into a cheap no-op most of the time, and the request
	// looks identical whatever the person is browsing.
	raw, _ := json.Marshal(body)
	sum := sha256.Sum256(raw)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`

	if r.Header.Get("If-None-Match") == etag {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	s.writeJSON(w, http.StatusOK, body)
}

func (s *Server) policyFor(r *http.Request, groups []string, subject string) ([]policyEntry, error) {
	rows, err := s.deps.DB.QueryContext(r.Context(), `
		SELECT c.host_pattern, COALESCE(c.login_profile_id, ''),
		       COALESCE(p.auto_login_policy, 'default_confirm'), COALESCE(p.approved, 0),
		       COALESCE(p.flow_json, ''), COALESCE(c.allowed_group, ''), COALESCE(c.allowed_user_sub, '')
		FROM credentials c
		LEFT JOIN login_profiles p ON p.id = c.login_profile_id
		WHERE c.enabled = 1 AND c.paused_reason IS NULL`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	held := make(map[string]bool, len(groups))
	for _, g := range groups {
		held[g] = true
	}

	seen := make(map[string]bool)
	var entries []policyEntry

	for rows.Next() {
		var e policyEntry
		var flow, group, user string
		var approved bool
		if err := rows.Scan(&e.Host, &e.ProfileID, &e.Mode, &approved, &flow, &group, &user); err != nil {
			return nil, err
		}
		if !(user != "" && user == subject) && !(group != "" && held[group]) {
			continue
		}
		// A pattern the server would not accept must not be handed to the extension
		// either; it would only be refused there, and the refusal is confusing at that
		// distance.
		if err := vault.ValidatePattern(e.Host); err != nil {
			s.deps.Logger.Warn("skipping an over-broad host pattern", "pattern", e.Host, "error", err)
			continue
		}
		if seen[e.Host+"|"+e.ProfileID] {
			continue
		}
		seen[e.Host+"|"+e.ProfileID] = true

		e.Approved = approved
		// Immediate sign-in requires a reviewed profile. Without one the banner may
		// only ever offer a button, whatever the configured mode says.
		if !approved {
			e.Mode = "default_confirm"
		}
		if flow != "" && approved {
			e.Flow = json.RawMessage(flow)
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Host < entries[j].Host })
	return entries, nil
}

// --- credentials -----------------------------------------------------------

type credentialRequest struct {
	Host      string `json:"host"`
	URL       string `json:"url"`
	ProfileID string `json:"profile_id"`
	AttemptID string `json:"attempt_id"`
}

type credentialResponse struct {
	AttemptID          string `json:"attempt_id"`
	Username           string `json:"username"`
	Password           string `json:"password"`
	OTP                string `json:"otp,omitempty"`
	OTPValidForSeconds int    `json:"otp_valid_for_seconds,omitempty"`
	ProfileID          string `json:"profile_id,omitempty"`
}

// handleCredentials releases a credential. This is the moment that counts as usage.
func (s *Server) handleCredentials(w http.ResponseWriter, r *http.Request) {
	sc := sessionOf(r)

	var req credentialRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		s.fail(w, http.StatusBadRequest, "invalid_request", "the request body could not be read")
		return
	}
	if req.Host == "" {
		s.fail(w, http.StatusBadRequest, "invalid_request", "no host given")
		return
	}

	groups, subject, err := s.groupsAndSubject(r, sc)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "internal", "could not determine entitlements")
		return
	}

	attemptID := req.AttemptID
	if attemptID == "" {
		attemptID = newAttemptID(sc.claims.SessionID, req.Host, s.deps.Source.Clock.Now())
	}
	clientIP := s.deps.ClientIP.ClientIP(r)

	_ = s.deps.Recorder.BeginAttempt(r.Context(), audit.Attempt{
		ID: attemptID, PrincipalID: sc.claims.PrincipalID, Host: req.Host,
		ProfileID: req.ProfileID, ClientIP: clientIP, ClientKind: "extension",
	})

	candidate, err := s.deps.Resolver.Find(r.Context(), vault.Requester{
		PrincipalID: sc.claims.PrincipalID, Subject: subject, Groups: groups, ACR: sc.claims.ACR,
	}, req.Host)
	if err != nil {
		s.denyAttempt(r, w, attemptID, sc, req.Host, clientIP, err)
		return
	}

	// A credential may demand a stronger sign-in than the session has. RFC 9470 lets
	// us say so precisely, so the extension can step up rather than simply fail.
	if candidate.RequireACR != "" {
		requirement := oidc.StrengthRequirement{AcceptedACR: []string{candidate.RequireACR}}
		if err := requirement.Satisfies(oidc.Strength{ACR: sc.claims.ACR}); err != nil {
			_ = s.deps.Recorder.MarkDenied(r.Context(), attemptID, audit.DenyACRInsufficient)
			s.record(r, audit.Event{
				Action: audit.ActionStrengthRefused, PrincipalID: sc.claims.PrincipalID,
				CredentialID: candidate.ID, Host: req.Host, ClientIP: clientIP,
				Result: "denied", Detail: err.Error(),
			})
			w.Header().Set("WWW-Authenticate", requirement.Challenge())
			s.fail(w, http.StatusUnauthorized, "insufficient_user_authentication",
				"this credential requires a stronger sign-in")
			return
		}
	}

	released, err := s.deps.Resolver.Release(r.Context(), candidate)
	if err != nil {
		s.deps.Logger.Error("releasing a credential", "credential", candidate.ID, "error", err)
		_ = s.deps.Recorder.MarkDenied(r.Context(), attemptID, audit.DenyNoCredential)
		s.fail(w, http.StatusInternalServerError, "internal", "the stored secret could not be read")
		return
	}

	_ = s.deps.Recorder.MarkReleased(r.Context(), attemptID)
	s.record(r, audit.Event{
		Action: audit.ActionCredentialReleased, PrincipalID: sc.claims.PrincipalID,
		CredentialID: candidate.ID, Host: req.Host, ClientIP: clientIP,
		ClientKind: "extension", Result: "ok",
	})

	body := credentialResponse{
		AttemptID: attemptID,
		Username:  released.Username,
		Password:  released.Password,
		ProfileID: candidate.ProfileID,
	}
	if released.OTP != nil {
		body.OTP = released.OTP.Value
		// The extension waits for the next step when little time is left. Submitting a
		// dying code produces a failure indistinguishable from a wrong password, which
		// would then pause a perfectly good credential.
		body.OTPValidForSeconds = int(released.OTP.ValidFor.Seconds())
	}

	s.writeJSON(w, http.StatusOK, body)
}

func (s *Server) denyAttempt(r *http.Request, w http.ResponseWriter, attemptID string, sc *sessionContext, host, clientIP string, cause error) {
	reason := audit.DenyNoCredential
	detail := cause.Error()

	var denial *vault.Denial
	if errors.As(cause, &denial) {
		reason, detail = denial.Reason, denial.Detail
	}

	_ = s.deps.Recorder.MarkDenied(r.Context(), attemptID, reason)
	s.record(r, audit.Event{
		Action: audit.ActionCredentialDenied, PrincipalID: sc.claims.PrincipalID,
		Host: host, ClientIP: clientIP, ClientKind: "extension",
		Result: string(reason), Detail: detail,
	})

	s.fail(w, http.StatusForbidden, string(reason), detail)
}

// --- telemetry -------------------------------------------------------------

type telemetryRequest struct {
	AttemptID     string `json:"attempt_id"`
	CredentialID  string `json:"credential_id"`
	ProfileID     string `json:"profile_id"`
	Outcome       string `json:"outcome"`
	FailureReason string `json:"failure_reason"`

	// LocatorRanks reports which rank of each locator bundle resolved. It is
	// aggregated on write rather than stored per event.
	LocatorRanks []struct {
		StepIndex int  `json:"step_index"`
		Rank      int  `json:"rank"`
		OK        bool `json:"ok"`
	} `json:"locator_ranks"`
}

// handleTelemetry accepts the outcome of an attempt and locator drift.
//
// Note what is absent: there is no way to report having seen a page. That would tell the
// server when someone visited a site, which is browsing data with no operational value.
// Everything accepted here follows from a credential the server already released.
func (s *Server) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	sc := sessionOf(r)

	var req telemetryRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		s.fail(w, http.StatusBadRequest, "invalid_request", "the request body could not be read")
		return
	}

	if req.Outcome != "" && req.AttemptID != "" {
		outcome := audit.Outcome(req.Outcome)
		reason := audit.FailureReason(req.FailureReason)

		if err := s.deps.Recorder.RecordOutcome(r.Context(), req.AttemptID, outcome, reason); err != nil {
			s.deps.Logger.Error("recording an outcome", "error", err)
		}

		if req.CredentialID != "" {
			switch outcome {
			case audit.OutcomeSuccess:
				_ = s.deps.Resolver.RecordSuccess(r.Context(), req.CredentialID)
			case audit.OutcomeFailed:
				paused, err := s.deps.Resolver.RecordFailure(r.Context(), req.CredentialID,
					reason, s.deps.FailureThreshold, s.deps.FailureWindow)
				if err != nil {
					s.deps.Logger.Error("recording a failure", "error", err)
				}
				if paused {
					s.record(r, audit.Event{
						Action: audit.ActionCredentialPaused, PrincipalID: sc.claims.PrincipalID,
						CredentialID: req.CredentialID, Result: "paused",
						Detail: "repeated sign-in failures indicate the stored secret is out of date",
					})
					s.deps.Logger.Warn("credential paused after repeated failures",
						"credential", req.CredentialID, "reason", reason)
				}
			}
		}
	}

	if req.ProfileID != "" && len(req.LocatorRanks) > 0 {
		s.recordLocatorRanks(r, req)
	}

	w.WriteHeader(http.StatusNoContent)
}

// recordLocatorRanks increments counters rather than inserting rows. One row per flow
// step per sign-in would be the fastest growing table in the system, for data that is
// meaningless individually.
func (s *Server) recordLocatorRanks(r *http.Request, req telemetryRequest) {
	day := s.deps.Source.Clock.Now().UTC().Format("2006-01-02")

	for _, entry := range req.LocatorRanks {
		okDelta, failDelta := 0, 1
		if entry.OK {
			okDelta, failDelta = 1, 0
		}
		if _, err := s.deps.DB.ExecContext(r.Context(), `
			INSERT INTO locator_stats (profile_id, step_index, locator_rank, day, ok_count, fail_count)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (profile_id, step_index, locator_rank, day) DO UPDATE SET
				ok_count   = ok_count + excluded.ok_count,
				fail_count = fail_count + excluded.fail_count`,
			req.ProfileID, entry.StepIndex, entry.Rank, day, okDelta, failDelta,
		); err != nil {
			s.deps.Logger.Error("recording locator statistics", "error", err)
			return
		}
	}
}

// --- preferences -----------------------------------------------------------

type preferenceRequest struct {
	Scope string `json:"scope"`
	Host  string `json:"host"`
	Mode  string `json:"mode"`
}

// handlePreferences stores how the banner should behave for this person.
//
// Note what is not here: which server to use when several are configured. That choice
// stays in the extension, because storing it would tell one server that another also
// holds credentials for the same host — information about a different organisation
// entirely.
func (s *Server) handlePreferences(w http.ResponseWriter, r *http.Request) {
	sc := sessionOf(r)

	var req preferenceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		s.fail(w, http.StatusBadRequest, "invalid_request", "the request body could not be read")
		return
	}
	if req.Scope != "global" && req.Scope != "host" {
		s.fail(w, http.StatusBadRequest, "invalid_request", "scope must be global or host")
		return
	}
	if req.Mode != "immediate" && req.Mode != "confirm" {
		s.fail(w, http.StatusBadRequest, "invalid_request", "mode must be immediate or confirm")
		return
	}

	if _, err := s.deps.DB.ExecContext(r.Context(), `
		INSERT INTO user_preferences (principal_id, scope, host, mode, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (principal_id, scope, host) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at`,
		sc.claims.PrincipalID, req.Scope, req.Host, req.Mode,
		s.deps.Source.Clock.Now().UTC().Format(time.RFC3339Nano),
	); err != nil {
		s.deps.Logger.Error("storing a preference", "error", err)
		s.fail(w, http.StatusInternalServerError, "internal", "could not store the preference")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// --- helpers ---------------------------------------------------------------

// groupsAndSubject reads the entitlement inputs from the principal record rather than
// from the access token, so a group change takes effect at the next revalidation instead
// of waiting for the token to expire.
//
// Entitlement matches against raw group values — the untranslated claim from the identity
// provider, which is also what an administrator typed against the credential. The derived
// roles are a different thing and cannot stand in for them.
func (s *Server) groupsAndSubject(r *http.Request, sc *sessionContext) (groups []string, subject string, err error) {
	var groupsJSON string
	if err := s.deps.DB.QueryRowContext(r.Context(),
		"SELECT last_groups_json FROM principals WHERE id = ?", sc.claims.PrincipalID,
	).Scan(&groupsJSON); err != nil {
		return nil, "", err
	}
	if err := json.Unmarshal([]byte(groupsJSON), &groups); err != nil {
		return nil, "", err
	}

	// A person may hold several federated bindings after a link; any of their subjects
	// can carry a personal credential, so all are considered.
	rows, err := s.deps.DB.QueryContext(r.Context(),
		"SELECT subject FROM principal_bindings WHERE principal_id = ? AND kind = 'oidc' AND disabled_at IS NULL",
		sc.claims.PrincipalID)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, "", err
		}
		if subject == "" {
			subject = s
		}
	}
	return groups, subject, rows.Err()
}

func newAttemptID(sessionID, host string, now time.Time) string {
	sum := sha256.Sum256([]byte(sessionID + "|" + host + "|" + now.Format(time.RFC3339Nano)))
	return hex.EncodeToString(sum[:16])
}
