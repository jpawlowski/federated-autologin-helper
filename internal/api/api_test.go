package api_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/api"
	"github.com/jpawlowski/federated-autologin-helper/internal/audit"
	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/dpop"
	"github.com/jpawlowski/federated-autologin-helper/internal/extsession"
	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
	"github.com/jpawlowski/federated-autologin-helper/internal/principal"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/sqlitestore"
	"github.com/jpawlowski/federated-autologin-helper/internal/store"
	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

const publicURL = "https://falh.example.com"

func TestCredentials_ReleasesToAnEntitledCaller(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "c1", "app.intern", "it-admins", "service-account", "hunter2", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	token := h.signIn(t, "p1", []string{"it-admins"})

	var got struct {
		Username           string `json:"username"`
		Password           string `json:"password"`
		OTP                string `json:"otp"`
		OTPValidForSeconds int    `json:"otp_valid_for_seconds"`
		AttemptID          string `json:"attempt_id"`
	}
	res := h.call(t, token, http.MethodPost, "/api/v1/credentials",
		map[string]string{"host": "app.intern"}, &got)

	if res.Code != http.StatusOK {
		t.Fatalf("status %d", res.Code)
	}
	if got.Username != "service-account" || got.Password != "hunter2" {
		t.Errorf("released %q/%q", got.Username, got.Password)
	}
	if len(got.OTP) != 6 || got.OTPValidForSeconds <= 0 {
		t.Errorf("no usable one-time code: %q valid for %ds", got.OTP, got.OTPValidForSeconds)
	}

	// Secrets must never be cacheable by anything in between.
	if cc := res.Header().Get("Cache-Control"); cc == "" || !bytes.Contains([]byte(cc), []byte("no-store")) {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}

	// The release is what counts as usage, and it is recorded by the server itself.
	var stage string
	if err := h.db.QueryRowContext(t.Context(),
		"SELECT stage FROM login_attempts WHERE id = ?", got.AttemptID).Scan(&stage); err != nil {
		t.Fatalf("reading the attempt: %v", err)
	}
	if stage != "credential_released" {
		t.Errorf("attempt stage = %q, want credential_released", stage)
	}
}

func TestCredentials_MustNot_ReleaseToAnUnentitledCaller(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "c1", "app.intern", "finance", "service-account", "hunter2", "")
	token := h.signIn(t, "p1", []string{"it-admins"})

	res := h.call(t, token, http.MethodPost, "/api/v1/credentials", map[string]string{"host": "app.intern"}, nil)
	if res.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", res.Code)
	}
	if bytes.Contains(res.Body.Bytes(), []byte("hunter2")) {
		t.Fatal("the refusal leaked the password")
	}
}

// The core promise of sender-constraining: a stolen token is worthless.
func TestCredentials_MustNot_AcceptATokenWithoutItsKey(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "c1", "app.intern", "it-admins", "u", "p", "")
	token := h.signIn(t, "p1", []string{"it-admins"})

	// A thief holding the token but not the key.
	thief, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, publicURL+"/api/v1/credentials",
		bytes.NewReader(mustJSON(t, map[string]string{"host": "app.intern"})))
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", proofFor(t, thief, http.MethodPost, publicURL+"/api/v1/credentials", token, h.now, "stolen"))

	res := httptest.NewRecorder()
	h.mux.ServeHTTP(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401 for a token presented with a foreign key", res.Code)
	}
}

func TestCredentials_MustNot_AcceptATokenWithNoProofAtAll(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "c1", "app.intern", "it-admins", "u", "p", "")
	token := h.signIn(t, "p1", []string{"it-admins"})

	req := httptest.NewRequest(http.MethodPost, publicURL+"/api/v1/credentials",
		bytes.NewReader(mustJSON(t, map[string]string{"host": "app.intern"})))
	req.Header.Set("Authorization", "DPoP "+token)

	res := httptest.NewRecorder()
	h.mux.ServeHTTP(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401 without a proof", res.Code)
	}
}

// Revocation has to bite on the next request, not at the next expiry.
func TestCredentials_MustNot_ServeARevokedSession(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "c1", "app.intern", "it-admins", "u", "p", "")
	token := h.signIn(t, "p1", []string{"it-admins"})

	if err := h.principals.RevokeSessions(t.Context(), "p1", "owner", "left the company"); err != nil {
		t.Fatalf("RevokeSessions: %v", err)
	}
	h.advance(time.Second)

	res := h.call(t, token, http.MethodPost, "/api/v1/credentials", map[string]string{"host": "app.intern"}, nil)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401 after revocation", res.Code)
	}
	// The extension has to know to discard its key rather than retry.
	if auth := res.Header().Get("WWW-Authenticate"); !bytes.Contains([]byte(auth), []byte("session_revoked")) {
		t.Errorf("WWW-Authenticate = %q, want it to name the revocation", auth)
	}
}

// A credential demanding a stronger sign-in asks for one rather than simply failing.
func TestCredentials_ChallengesForStepUp(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "c1", "app.intern", "it-admins", "u", "p", "")
	if _, err := h.db.ExecContext(t.Context(),
		"UPDATE credentials SET require_acr = 'phr' WHERE id = 'c1'"); err != nil {
		t.Fatalf("setting the requirement: %v", err)
	}
	token := h.signIn(t, "p1", []string{"it-admins"}) // signed in without any acr

	res := h.call(t, token, http.MethodPost, "/api/v1/credentials", map[string]string{"host": "app.intern"}, nil)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", res.Code)
	}
	auth := res.Header().Get("WWW-Authenticate")
	for _, want := range []string{"insufficient_user_authentication", `acr_values="phr"`} {
		if !bytes.Contains([]byte(auth), []byte(want)) {
			t.Errorf("WWW-Authenticate = %q, missing %s", auth, want)
		}
	}
}

func TestPolicy_ListsOnlyEntitledHostsAndNoSecrets(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "mine", "app.intern", "it-admins", "u", "hunter2", "")
	h.addCredential(t, "theirs", "finance.intern", "finance", "u", "s3cret", "")
	token := h.signIn(t, "p1", []string{"it-admins"})

	var got struct {
		Entries []struct {
			Host string `json:"host"`
			Mode string `json:"mode"`
		} `json:"entries"`
		Capabilities []string `json:"capabilities"`
	}
	res := h.call(t, token, http.MethodGet, "/api/v1/policy", nil, &got)
	if res.Code != http.StatusOK {
		t.Fatalf("status %d", res.Code)
	}

	if len(got.Entries) != 1 || got.Entries[0].Host != "app.intern" {
		t.Fatalf("entries = %+v, want only app.intern", got.Entries)
	}
	// Without an approved profile, only the click path may be offered.
	if got.Entries[0].Mode != "default_confirm" {
		t.Errorf("mode = %q; immediate sign-in must require an approved profile", got.Entries[0].Mode)
	}
	if len(got.Capabilities) == 0 {
		t.Error("no capabilities advertised; the extension cannot negotiate")
	}
	for _, secret := range []string{"hunter2", "s3cret"} {
		if bytes.Contains(res.Body.Bytes(), []byte(secret)) {
			t.Errorf("the policy leaked %q", secret)
		}
	}
}

// The poll must be cheap and must look identical whatever the person is browsing.
func TestPolicy_SupportsConditionalRequests(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "c1", "app.intern", "it-admins", "u", "p", "")
	token := h.signIn(t, "p1", []string{"it-admins"})

	first := h.call(t, token, http.MethodGet, "/api/v1/policy", nil, nil)
	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag was returned")
	}

	req := h.request(t, token, http.MethodGet, "/api/v1/policy", nil)
	req.Header.Set("If-None-Match", etag)
	second := httptest.NewRecorder()
	h.mux.ServeHTTP(second, req)

	if second.Code != http.StatusNotModified {
		t.Errorf("status %d, want 304 for an unchanged policy", second.Code)
	}
}

// There is deliberately no way to tell the server that a page was seen. Accepting one
// would turn FALH into a record of where people browse.
func TestAPI_MustNot_OfferAPageVisitEndpoint(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	token := h.signIn(t, "p1", nil)

	for _, path := range []string{
		"/api/v1/visit", "/api/v1/page", "/api/v1/seen", "/api/v1/match",
	} {
		res := h.call(t, token, http.MethodPost, path, map[string]string{"host": "app.intern"}, nil)
		if res.Code != http.StatusNotFound && res.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s answered %d; there must be no way to report a page visit", path, res.Code)
		}
	}
}

// A wrong stored password pauses the credential; a changed login page does not.
func TestTelemetry_PausesOnlyForAStaleSecret(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addCredential(t, "c1", "app.intern", "it-admins", "u", "p", "")
	token := h.signIn(t, "p1", []string{"it-admins"})

	for range 3 {
		h.call(t, token, http.MethodPost, "/api/v1/telemetry", map[string]any{
			"attempt_id":     "a1",
			"credential_id":  "c1",
			"outcome":        "failed",
			"failure_reason": "form_not_found",
		}, nil)
	}
	if h.pausedReason(t, "c1") != "" {
		t.Fatal("a changed login page paused the credential")
	}

	for range 3 {
		h.call(t, token, http.MethodPost, "/api/v1/telemetry", map[string]any{
			"attempt_id":     "a2",
			"credential_id":  "c1",
			"outcome":        "failed",
			"failure_reason": "bad_credentials",
		}, nil)
	}
	if h.pausedReason(t, "c1") == "" {
		t.Fatal("repeated bad-credential failures did not pause the credential")
	}

	// A paused credential stops being handed out, which is what prevents FALH from
	// submitting a stale password until the account behind it locks.
	res := h.call(t, token, http.MethodPost, "/api/v1/credentials", map[string]string{"host": "app.intern"}, nil)
	if res.Code != http.StatusForbidden {
		t.Errorf("status %d, want 403 for a paused credential", res.Code)
	}
}

func TestTelemetry_AggregatesLocatorRanks(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.addProfile(t, "prof1", "app.intern")
	token := h.signIn(t, "p1", nil)

	for range 5 {
		h.call(t, token, http.MethodPost, "/api/v1/telemetry", map[string]any{
			"profile_id": "prof1",
			"locator_ranks": []map[string]any{
				{"step_index": 0, "rank": 1, "ok": true},
				{"step_index": 1, "rank": 4, "ok": true},
			},
		}, nil)
	}

	// Five reports of two steps each must not produce ten rows.
	var rows, total int
	if err := h.db.QueryRowContext(t.Context(),
		"SELECT COUNT(*), COALESCE(SUM(ok_count), 0) FROM locator_stats WHERE profile_id = 'prof1'").Scan(&rows, &total); err != nil {
		t.Fatalf("reading statistics: %v", err)
	}
	if rows != 2 {
		t.Errorf("locator_stats has %d rows, want 2 — telemetry must aggregate on write", rows)
	}
	if total != 10 {
		t.Errorf("counted %d observations, want 10", total)
	}
}

func TestCORS_AllowsOnlyConfiguredExtensionOrigins(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	token := h.signIn(t, "p1", nil)

	allowed := h.request(t, token, http.MethodGet, "/api/v1/policy", nil)
	allowed.Header.Set("Origin", "chrome-extension://our-extension-id")
	res := httptest.NewRecorder()
	h.mux.ServeHTTP(res, allowed)
	if res.Header().Get("Access-Control-Allow-Origin") != "chrome-extension://our-extension-id" {
		t.Error("the configured extension origin was not allowed")
	}
	// Cookies are never used here; ambient authority is what this design avoids.
	if res.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Error("credentials are allowed in CORS; the API must not accept ambient authority")
	}

	foreign := h.request(t, token, http.MethodGet, "/api/v1/policy", nil)
	foreign.Header.Set("Origin", "https://evil.example.com")
	res2 := httptest.NewRecorder()
	h.mux.ServeHTTP(res2, foreign)
	if res2.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("an unconfigured origin was allowed")
	}
}

// --- harness ---------------------------------------------------------------

type harness struct {
	mux         *http.ServeMux
	db          *store.DB
	sessions    *extsession.Manager
	principals  *principal.Store
	secretStore secrets.SecretStore
	key         *ecdsa.PrivateKey
	fixed       *clock.Fixed
	now         time.Time
	counter     int
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	db, err := store.Open(t.Context(), store.Options{Path: filepath.Join(t.TempDir(), "falh.db")})
	if err != nil {
		t.Fatalf("opening the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrating: %v", err)
	}

	at := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	fixed := clock.NewFixed(at)
	src := clock.Source{Clock: fixed, Rand: rand.Reader}

	kek := make([]byte, local.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("rand: %v", err)
	}
	provider, err := local.NewFromKey(kek)
	if err != nil {
		t.Fatalf("NewFromKey: %v", err)
	}
	secretStore := sqlitestore.New(db.DB, crypto.NewEnvelope(provider, rand.Reader), src)

	sessions, err := extsession.NewManager(db.DB, src, extsession.Options{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	principals := principal.NewStore(db.DB, src, principal.RoleMapping{}, principal.LinkStrictSeparate)
	clientIP, err := httpx.NewClientIPResolver(nil)
	if err != nil {
		t.Fatalf("NewClientIPResolver: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}

	mux := http.NewServeMux()
	api.New(api.Deps{
		DB:             db.DB,
		Logger:         slog.New(slog.DiscardHandler),
		Source:         src,
		Sessions:       sessions,
		Principals:     principals,
		Resolver:       vault.NewResolver(db.DB, secretStore, fixed),
		Recorder:       audit.NewRecorder(db.DB, fixed, audit.IPTruncated),
		DPoP:           dpop.NewVerifier(fixed, time.Minute),
		ClientIP:       clientIP,
		RateLimiter:    httpx.NewRateLimiter(fixed, 1000, time.Second, 0),
		AllowedOrigins: []string{"chrome-extension://our-extension-id"},
		PublicURL:      publicURL,
	}).Routes(mux)

	return &harness{
		mux: mux, db: db, sessions: sessions, principals: principals,
		secretStore: secretStore, key: key, fixed: fixed, now: at,
	}
}

func (h *harness) advance(d time.Duration) {
	h.fixed.Advance(d)
	h.now = h.now.Add(d)
}

func (h *harness) signIn(t *testing.T, principalID string, groups []string) string {
	t.Helper()

	groupsJSON, _ := json.Marshal(groups)
	if _, err := h.db.ExecContext(t.Context(), `
		INSERT INTO principals (id, roles_source, cached_roles_json, last_groups_json, surrogate_id, created_at)
		VALUES (?, 'token', '[]', ?, ?, ?)`,
		principalID, string(groupsJSON), "anon-"+principalID, h.now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("creating a principal: %v", err)
	}
	if _, err := h.db.ExecContext(t.Context(), `
		INSERT INTO principal_bindings (id, principal_id, kind, issuer, subject, created_at)
		VALUES (?, ?, 'oidc', 'https://idp', ?, ?)`,
		"b-"+principalID, principalID, "sub-"+principalID, h.now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("adding a binding: %v", err)
	}

	grant, err := h.sessions.Issue(t.Context(), principalID, nil, thumbprintOf(h.key), "", "", "", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return grant.AccessToken
}

func (h *harness) addCredential(t *testing.T, id, host, group, username, password, seed string) {
	t.Helper()
	now := h.now.Format(time.RFC3339Nano)

	var seedRef any
	if seed != "" {
		seedRef = "falh+sqlite://" + id + "#totp_seed"
	}
	if _, err := h.db.ExecContext(t.Context(), `
		INSERT INTO credentials (id, label, host_pattern, username_ref, password_ref, totp_seed_ref,
		                         allowed_group, created_by, created_at, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'admin', ?, 'admin', ?)`,
		id, id, host,
		"falh+sqlite://"+id+"#username", "falh+sqlite://"+id+"#password", seedRef,
		group, now, now); err != nil {
		t.Fatalf("adding a credential: %v", err)
	}

	h.putSecret(t, id, "username", username)
	h.putSecret(t, id, "password", password)
	if seed != "" {
		h.putSecret(t, id, "totp_seed", seed)
	}
}

func (h *harness) putSecret(t *testing.T, credentialID, field, value string) {
	t.Helper()
	if _, err := h.secretStore.Put(t.Context(), secrets.Ref{
		Backend: secrets.BackendSQLite, Path: credentialID, Field: field,
	}, []byte(value)); err != nil {
		t.Fatalf("storing %s: %v", field, err)
	}
}

func (h *harness) addProfile(t *testing.T, id, host string) {
	t.Helper()
	now := h.now.Format(time.RFC3339Nano)
	if _, err := h.db.ExecContext(t.Context(), `
		INSERT INTO login_profiles (id, name, host_pattern, flow_json, created_at, updated_at)
		VALUES (?, ?, ?, '{"steps":[]}', ?, ?)`, id, id, host, now, now); err != nil {
		t.Fatalf("adding a profile: %v", err)
	}
}

func (h *harness) pausedReason(t *testing.T, id string) string {
	t.Helper()
	var reason *string
	if err := h.db.QueryRowContext(t.Context(),
		"SELECT paused_reason FROM credentials WHERE id = ?", id).Scan(&reason); err != nil {
		t.Fatalf("reading the pause state: %v", err)
	}
	if reason == nil {
		return ""
	}
	return *reason
}

func (h *harness) request(t *testing.T, token, method, path string, body any) *http.Request {
	t.Helper()

	var payload []byte
	if body != nil {
		payload = mustJSON(t, body)
	}

	url := publicURL + path
	req := httptest.NewRequest(method, url, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+token)

	h.counter++
	req.Header.Set("DPoP", proofFor(t, h.key, method, url, token, h.now, "jti-"+strconv.Itoa(h.counter)))
	return req
}

func (h *harness) call(t *testing.T, token, method, path string, body, into any) *httptest.ResponseRecorder {
	t.Helper()

	res := httptest.NewRecorder()
	h.mux.ServeHTTP(res, h.request(t, token, method, path, body))

	if into != nil && res.Code < 300 {
		if err := json.Unmarshal(res.Body.Bytes(), into); err != nil {
			t.Fatalf("decoding the response: %v (%s)", err, res.Body.String())
		}
	}
	return res
}

// --- DPoP client side ------------------------------------------------------

func thumbprintOf(key *ecdsa.PrivateKey) string {
	return dpop.Thumbprint("P-256",
		base64.RawURLEncoding.EncodeToString(key.X.Bytes()),
		base64.RawURLEncoding.EncodeToString(key.Y.Bytes()))
}

func proofFor(t *testing.T, key *ecdsa.PrivateKey, method, url, accessToken string, at time.Time, jti string) string {
	t.Helper()

	header := map[string]any{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": map[string]string{
			"kty": "EC", "crv": "P-256",
			"x": base64.RawURLEncoding.EncodeToString(key.X.Bytes()),
			"y": base64.RawURLEncoding.EncodeToString(key.Y.Bytes()),
		},
	}
	claims := map[string]any{"htm": method, "htu": url, "iat": at.Unix(), "jti": jti}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}

	encode := func(v any) string { return base64.RawURLEncoding.EncodeToString(mustJSON(t, v)) }
	signed := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(signed))

	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("signing the proof: %v", err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])

	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encoding: %v", err)
	}
	return raw
}
