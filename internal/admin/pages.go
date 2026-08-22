package admin

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

type stats struct {
	SecretStore       string
	KeyProvider       string
	Credentials       int
	Profiles          int
	ApprovedProfiles  int
	PausedCredentials int
	OwnersWithPasskey int
	DatabaseSize      string
}

type claimRow struct {
	Name  string
	Value string
}

type credentialRow struct {
	ID           string
	Label        string
	HostPattern  string
	LaunchURL    string
	AllowedGroup string
	AllowedUser  string
	RequireACR   string
	Enabled      bool
	PausedReason string
	LastUsed     string
}

type profileRow struct {
	ID              string
	Name            string
	HostPattern     string
	AutoLoginPolicy string
	Approved        bool
	Drifting        bool
}

type attemptRow struct {
	Requested     string
	Actor         string
	Credential    string
	Host          string
	Released      bool
	Outcome       string
	ReportedBy    string
	FailureReason string
}

type userRow struct {
	ID             string
	DisplayName    string
	Email          string
	Roles          []string
	RolesSource    string
	LastSeen       string
	LastACR        string
	LastAMR        string
	ActivePasskeys int
}

type eventRow struct {
	Timestamp  string
	Action     string
	Actor      string
	AuthMethod string
	Detail     string
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	p := s.newPage(r, sess, "dashboard.title", "dashboard")

	st := stats{SecretStore: s.deps.SecretStoreName, KeyProvider: s.deps.KeyProviderName}
	_ = s.deps.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM credentials").Scan(&st.Credentials)
	_ = s.deps.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM login_profiles").Scan(&st.Profiles)
	_ = s.deps.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM login_profiles WHERE approved = 1").Scan(&st.ApprovedProfiles)
	_ = s.deps.DB.QueryRowContext(r.Context(),
		"SELECT COUNT(*) FROM credentials WHERE paused_reason IS NOT NULL").Scan(&st.PausedCredentials)

	if s.deps.BreakGlass != nil {
		if n, err := s.deps.BreakGlass.OwnerCount(r.Context()); err == nil {
			st.OwnersWithPasskey = n
		}
	}
	if info, err := os.Stat(s.deps.DatabasePath); err == nil {
		st.DatabaseSize = fmt.Sprintf("%.1f MB", float64(info.Size())/(1024*1024))
	}
	p.Stats = st

	// The claims inspector removes the guesswork from configuring group mappings.
	// Prefixes, object identifiers and capitalisation all arrive verbatim, and reading
	// them off the screen beats guessing at what a provider sends.
	p.Claims = s.claimsOf(r)

	s.render(w, "dashboard", p)
}

func (s *Server) claimsOf(r *http.Request) []claimRow {
	sess := sessionOf(r)
	if sess == nil || s.deps.Provider == nil {
		return nil
	}

	pr, roles, err := s.deps.Principals.ByID(r.Context(), sess.PrincipalID)
	if err != nil {
		return nil
	}

	settings := s.deps.Provider.Settings()
	rows := []claimRow{
		{Name: "sub (principal)", Value: pr.ID},
		{Name: "email", Value: pr.Email},
		{Name: settings.GroupsClaim + " → roles", Value: strings.Join(roles.Strings(), ", ")},
		{Name: "acr", Value: pr.LastACR},
		{Name: "amr", Value: pr.LastAMR},
		{Name: "roles verified at", Value: formatTime(pr.RolesChecked)},
	}
	return rows
}

func (s *Server) handleCredentials(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	p := s.newPage(r, sess, "credentials.title", "credentials")

	rows, err := s.deps.DB.QueryContext(r.Context(), `
		SELECT c.id, c.label, c.host_pattern,
		       COALESCE(c.allowed_group, ''), COALESCE(c.allowed_user_sub, ''),
		       COALESCE(c.require_acr, ''), c.enabled, COALESCE(c.paused_reason, ''),
		       COALESCE((SELECT MAX(ts_released) FROM login_attempts a WHERE a.credential_id = c.id), '')
		FROM credentials c ORDER BY c.label`)
	if err != nil {
		s.deps.Logger.Error("listing credentials", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var c credentialRow
		var lastUsed string
		if err := rows.Scan(&c.ID, &c.Label, &c.HostPattern, &c.AllowedGroup, &c.AllowedUser,
			&c.RequireACR, &c.Enabled, &c.PausedReason, &lastUsed); err != nil {
			continue
		}
		c.LastUsed = shortTime(lastUsed)
		p.Credentials = append(p.Credentials, c)
	}

	s.render(w, "credentials", p)
}

func (s *Server) handleCredentialCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)

	label := strings.TrimSpace(r.PostFormValue("label"))
	host := strings.TrimSpace(r.PostFormValue("host_pattern"))
	group := strings.TrimSpace(r.PostFormValue("allowed_group"))
	user := strings.TrimSpace(r.PostFormValue("allowed_user_sub"))

	// Exactly one, or the entitlement rule is ambiguous at the point where it decides
	// who may read a password. The database enforces this too; refusing here gives a
	// comprehensible message instead of a constraint violation.
	if (group == "") == (user == "") {
		http.Error(w, "set exactly one of group or person", http.StatusBadRequest)
		return
	}

	id, err := newID(s.deps.Source.Rand)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	usernameRef, err := s.storeSecret(r, id, "username", r.PostFormValue("username"))
	if err != nil {
		s.deps.Logger.Error("storing the user name", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	passwordRef, err := s.storeSecret(r, id, "password", r.PostFormValue("password"))
	if err != nil {
		s.deps.Logger.Error("storing the password", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	var totpRef any
	if seed := strings.TrimSpace(r.PostFormValue("totp_seed")); seed != "" {
		ref, err := s.storeSecret(r, id, "totp_seed", seed)
		if err != nil {
			s.deps.Logger.Error("storing the TOTP seed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		totpRef = ref
	}

	now := s.deps.Source.Clock.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.deps.DB.ExecContext(r.Context(), `
		INSERT INTO credentials
			(id, label, host_pattern, launch_url, username_ref, password_ref, totp_seed_ref,
			 allowed_group, allowed_user_sub, created_by, created_at, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, label, host, nullIfEmpty(strings.TrimSpace(r.PostFormValue("launch_url"))),
		usernameRef, passwordRef, totpRef,
		nullIfEmpty(group), nullIfEmpty(user), sess.PrincipalID, now, sess.PrincipalID, now,
	); err != nil {
		s.deps.Logger.Error("creating a credential", "error", err)
		http.Error(w, "could not create the credential", http.StatusBadRequest)
		return
	}

	s.record(r.Context(), audit.Event{
		Action:       audit.ActionCredentialCreate,
		PrincipalID:  sess.PrincipalID,
		AuthMethod:   sess.AuthMethod,
		CredentialID: id,
		Host:         host,
		ClientIP:     s.deps.Resolver.ClientIP(r),
		Result:       "ok",
	})

	http.Redirect(w, r, "/admin/credentials", http.StatusSeeOther)
}

// storeSecret writes one field through the configured backend and returns the reference.
// The plaintext exists only for the duration of this call.
func (s *Server) storeSecret(r *http.Request, credentialID, field, value string) (string, error) {
	ref := secrets.Ref{Backend: secrets.BackendSQLite, Path: credentialID, Field: field}
	stored, err := s.deps.Secrets.Put(r.Context(), ref, []byte(value))
	if err != nil {
		return "", err
	}
	return stored.String(), nil
}

func (s *Server) handleCredentialEdit(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	p := s.newPage(r, sess, "credentials.title", "credentials")

	var c credentialRow
	err := s.deps.DB.QueryRowContext(r.Context(), `
		SELECT id, label, host_pattern, COALESCE(launch_url, ''),
		       COALESCE(allowed_group, ''), COALESCE(allowed_user_sub, ''),
		       COALESCE(require_acr, ''), enabled, COALESCE(paused_reason, '')
		FROM credentials WHERE id = ?`, r.PathValue("id"),
	).Scan(&c.ID, &c.Label, &c.HostPattern, &c.LaunchURL, &c.AllowedGroup, &c.AllowedUser,
		&c.RequireACR, &c.Enabled, &c.PausedReason)

	if err == sql.ErrNoRows {
		s.fail(w, r, http.StatusNotFound, "error.notFound")
		return
	} else if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Note what is absent: the secrets. They are never sent to the browser, not even
	// into a value attribute, so a compromised administration session cannot read them
	// back out of the page.
	p.Credential = &c
	s.render(w, "credential_edit", p)
}

func (s *Server) handleCredentialUpdate(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	id := r.PathValue("id")

	group := strings.TrimSpace(r.PostFormValue("allowed_group"))
	user := strings.TrimSpace(r.PostFormValue("allowed_user_sub"))
	if (group == "") == (user == "") {
		http.Error(w, "set exactly one of group or person", http.StatusBadRequest)
		return
	}

	// Each secret field is replaced only when a value was supplied. A blank field means
	// "keep what is stored", which is the only sensible behaviour when the current value
	// cannot be displayed for comparison.
	for _, field := range []string{"username", "password", "totp_seed"} {
		value := r.PostFormValue(field)
		if strings.TrimSpace(value) == "" {
			continue
		}
		ref, err := s.storeSecret(r, id, field, value)
		if err != nil {
			s.deps.Logger.Error("replacing a secret", "field", field, "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		column := map[string]string{"username": "username_ref", "password": "password_ref", "totp_seed": "totp_seed_ref"}[field]
		if _, err := s.deps.DB.ExecContext(r.Context(),
			"UPDATE credentials SET "+column+" = ? WHERE id = ?", ref, id); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}

	pausedReason := any(nil)
	if r.PostFormValue("resume") == "" {
		var current sql.NullString
		_ = s.deps.DB.QueryRowContext(r.Context(), "SELECT paused_reason FROM credentials WHERE id = ?", id).Scan(&current)
		if current.Valid {
			pausedReason = current.String
		}
	}

	now := s.deps.Source.Clock.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.deps.DB.ExecContext(r.Context(), `
		UPDATE credentials
		SET label = ?, host_pattern = ?, launch_url = ?, allowed_group = ?, allowed_user_sub = ?,
		    require_acr = ?, enabled = ?, paused_reason = ?,
		    fail_count = CASE WHEN ? IS NULL THEN 0 ELSE fail_count END,
		    updated_by = ?, updated_at = ?
		WHERE id = ?`,
		strings.TrimSpace(r.PostFormValue("label")), strings.TrimSpace(r.PostFormValue("host_pattern")),
		nullIfEmpty(strings.TrimSpace(r.PostFormValue("launch_url"))),
		nullIfEmpty(group), nullIfEmpty(user), nullIfEmpty(strings.TrimSpace(r.PostFormValue("require_acr"))),
		r.PostFormValue("enabled") != "", pausedReason, pausedReason,
		sess.PrincipalID, now, id,
	); err != nil {
		s.deps.Logger.Error("updating a credential", "error", err)
		http.Error(w, "could not save", http.StatusBadRequest)
		return
	}

	s.record(r.Context(), audit.Event{
		Action:       audit.ActionCredentialUpdate,
		PrincipalID:  sess.PrincipalID,
		AuthMethod:   sess.AuthMethod,
		CredentialID: id,
		ClientIP:     s.deps.Resolver.ClientIP(r),
		Result:       "ok",
	})

	http.Redirect(w, r, "/admin/credentials", http.StatusSeeOther)
}

func (s *Server) handleCredentialDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	id := r.PathValue("id")

	if _, err := s.deps.DB.ExecContext(r.Context(), "DELETE FROM credentials WHERE id = ?", id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// The stored material is removed too. Orphaned ciphertext is dead weight and
	// needless exposure; the sweep in the maintenance job is a backstop, not the plan.
	for _, field := range []string{"username", "password", "totp_seed"} {
		_ = s.deps.Secrets.Delete(r.Context(), secrets.Ref{
			Backend: secrets.BackendSQLite, Path: id, Field: field,
		})
	}

	s.record(r.Context(), audit.Event{
		Action:       audit.ActionCredentialDelete,
		PrincipalID:  sess.PrincipalID,
		AuthMethod:   sess.AuthMethod,
		CredentialID: id,
		ClientIP:     s.deps.Resolver.ClientIP(r),
		Result:       "ok",
	})

	http.Redirect(w, r, "/admin/credentials", http.StatusSeeOther)
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	p := s.newPage(r, sess, "profiles.title", "profiles")

	rows, err := s.deps.DB.QueryContext(r.Context(), `
		SELECT id, name, host_pattern, auto_login_policy, approved FROM login_profiles ORDER BY name`)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var pr profileRow
		if err := rows.Scan(&pr.ID, &pr.Name, &pr.HostPattern, &pr.AutoLoginPolicy, &pr.Approved); err != nil {
			continue
		}
		pr.Drifting = s.isDrifting(r, pr.ID)
		p.Profiles = append(p.Profiles, pr)
	}

	s.render(w, "profiles", p)
}

// isDrifting reports whether a profile is increasingly relying on lower-ranked locators,
// which is how an application change announces itself before it becomes an outage.
func (s *Server) isDrifting(r *http.Request, profileID string) bool {
	var topRank, lowerRank int
	_ = s.deps.DB.QueryRowContext(r.Context(),
		"SELECT COALESCE(SUM(ok_count), 0) FROM locator_stats WHERE profile_id = ? AND locator_rank <= 2",
		profileID).Scan(&topRank)
	_ = s.deps.DB.QueryRowContext(r.Context(),
		"SELECT COALESCE(SUM(ok_count), 0) FROM locator_stats WHERE profile_id = ? AND locator_rank > 2",
		profileID).Scan(&lowerRank)

	return lowerRank > topRank && lowerRank > 0
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	p := s.newPage(r, sess, "usage.title", "usage")
	p.Query = r.URL.Query().Get("q")

	like := "%" + p.Query + "%"
	rows, err := s.deps.DB.QueryContext(r.Context(), `
		SELECT a.ts_requested,
		       COALESCE(pr.display_name, pr.email, COALESCE(pr.surrogate_id, '')),
		       COALESCE(c.label, COALESCE(a.credential_id, '')),
		       a.host, a.ts_released IS NOT NULL,
		       COALESCE(a.outcome, ''), COALESCE(a.reported_by, ''), COALESCE(a.failure_reason, '')
		FROM login_attempts a
		LEFT JOIN principals  pr ON pr.id = a.principal_id
		LEFT JOIN credentials c  ON c.id = a.credential_id
		WHERE (? = '' OR a.host LIKE ? OR COALESCE(pr.email, '') LIKE ? OR COALESCE(c.label, '') LIKE ?)
		ORDER BY a.ts_requested DESC
		LIMIT 200`, p.Query, like, like, like)
	if err != nil {
		s.deps.Logger.Error("listing usage", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var a attemptRow
		var requested string
		if err := rows.Scan(&requested, &a.Actor, &a.Credential, &a.Host,
			&a.Released, &a.Outcome, &a.ReportedBy, &a.FailureReason); err != nil {
			continue
		}
		a.Requested = shortTime(requested)
		p.Attempts = append(p.Attempts, a)
	}

	s.render(w, "usage", p)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	p := s.newPage(r, sess, "users.title", "users")

	rows, err := s.deps.DB.QueryContext(r.Context(), `
		SELECT p.id, p.display_name, p.email, p.cached_roles_json, p.roles_source,
		       COALESCE(p.last_seen_at, ''), p.last_acr, p.last_amr,
		       (SELECT COUNT(*) FROM principal_bindings b
		         WHERE b.principal_id = p.id AND b.kind = 'passkey' AND b.disabled_at IS NULL)
		FROM principals p
		WHERE p.erased_at IS NULL
		ORDER BY p.last_seen_at DESC`)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var u userRow
		var rolesJSON, lastSeen string
		if err := rows.Scan(&u.ID, &u.DisplayName, &u.Email, &rolesJSON, &u.RolesSource,
			&lastSeen, &u.LastACR, &u.LastAMR, &u.ActivePasskeys); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(rolesJSON), &u.Roles)
		sort.Strings(u.Roles)
		u.LastSeen = shortTime(lastSeen)
		p.Users = append(p.Users, u)
	}

	s.render(w, "users", p)
}

func (s *Server) handleRevokeSessions(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	target := r.PathValue("id")

	if err := s.deps.Principals.RevokeSessions(r.Context(), target, sess.PrincipalID, "revoked from the administration interface"); err != nil {
		s.deps.Logger.Error("revoking sessions", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	s.record(r.Context(), audit.Event{
		Action:      audit.ActionSessionRevoked,
		PrincipalID: sess.PrincipalID,
		AuthMethod:  sess.AuthMethod,
		ClientIP:    s.deps.Resolver.ClientIP(r),
		Result:      "ok",
		Detail:      "target " + target,
	})

	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

func (s *Server) handleSecurityEvents(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	p := s.newPage(r, sess, "security.title", "security")

	rows, err := s.deps.DB.QueryContext(r.Context(), `
		SELECT a.ts, a.action, COALESCE(a.actor_label, COALESCE(p.email, '')),
		       COALESCE(a.auth_method, ''), a.detail
		FROM audit_log a
		LEFT JOIN principals p ON p.id = a.actor_principal_id
		WHERE a.event_class = 'security'
		ORDER BY a.ts DESC
		LIMIT 200`)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var e eventRow
		var timestamp string
		if err := rows.Scan(&timestamp, &e.Action, &e.Actor, &e.AuthMethod, &e.Detail); err != nil {
			continue
		}
		e.Timestamp = shortTime(timestamp)
		p.Events = append(p.Events, e)
	}

	s.render(w, "security", p)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func shortTime(raw string) string {
	if raw == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return raw
	}
	return t.UTC().Format("2006-01-02 15:04")
}
