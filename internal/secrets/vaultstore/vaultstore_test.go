package vaultstore_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/storetest"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/vaultstore"
)

// The same suite the SQLite store passes. A driver written against tests that already
// exist is a driver that behaves like the others, which is the point of having the suite
// before the first external backend.
func TestConformance(t *testing.T) {
	storetest.RunConformance(t,
		func(t *testing.T) secrets.SecretStore { return newStore(t) },
		func(name, field string) secrets.Ref {
			return secrets.Ref{Backend: secrets.BackendVault, Path: name, Field: field}
		},
	)
}

// OpenBao is API-compatible, so one driver covers both and the free one can be the CI
// target.
func TestAcceptsOpenBaoReferences(t *testing.T) {
	t.Parallel()

	store := newStore(t)
	ref := secrets.Ref{Backend: secrets.BackendOpenBao, Path: "app", Field: "password"}

	if _, err := store.Put(t.Context(), ref, []byte("secret")); err != nil {
		t.Fatalf("Put with an OpenBao reference: %v", err)
	}
	got, err := store.Get(t.Context(), ref)
	if err != nil || string(got) != "secret" {
		t.Errorf("Get returned %q, %v", got, err)
	}
}

func TestRejectsAReferenceForAnotherBackend(t *testing.T) {
	t.Parallel()

	store := newStore(t)
	foreign := secrets.Ref{Backend: secrets.BackendSQLite, Path: "app", Field: "password"}

	if _, err := store.Put(t.Context(), foreign, []byte("secret")); err == nil {
		t.Error("the Vault store accepted a SQLite reference")
	}
}

// Several fields share one KV path, so a naive write would discard the others. The
// check-and-set is what makes that safe.
func TestFieldsShareAPathWithoutOverwritingEachOther(t *testing.T) {
	t.Parallel()

	store := newStore(t)
	base := func(field string) secrets.Ref {
		return secrets.Ref{Backend: secrets.BackendVault, Path: "app-intern", Field: field}
	}

	for field, value := range map[string]string{"username": "svc", "password": "pw", "totp_seed": "seed"} {
		if _, err := store.Put(t.Context(), base(field), []byte(value)); err != nil {
			t.Fatalf("Put %s: %v", field, err)
		}
	}
	for field, want := range map[string]string{"username": "svc", "password": "pw", "totp_seed": "seed"} {
		got, err := store.Get(t.Context(), base(field))
		if err != nil {
			t.Fatalf("Get %s: %v", field, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", field, got, want)
		}
	}
}

// A permission problem and a missing secret send an administrator to different places.
func TestPermissionDeniedIsNotReportedAsMissing(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sys/health") {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
	}))
	t.Cleanup(server.Close)

	store, err := vaultstore.New(vaultstore.Config{Address: server.URL, Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = store.Get(t.Context(), secrets.Ref{Backend: secrets.BackendVault, Path: "app", Field: "password"})
	if errors.Is(err, secrets.ErrNotFound) {
		t.Fatal("permission denied was reported as a missing secret")
	}
	if !strings.Contains(err.Error(), "policy") {
		t.Errorf("the error does not point at the token's policy: %v", err)
	}
}

// Sealed is not the same as unreachable, and an operator needs to be told which.
func TestHealth_DistinguishesSealedFromUnreachable(t *testing.T) {
	t.Parallel()

	sealed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(sealed.Close)

	store, err := vaultstore.New(vaultstore.Config{Address: sealed.URL, Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := store.Health(t.Context()); err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Errorf("Health on a sealed vault returned %v", err)
	}
}

func TestNew_RequiresAnAddressAndToken(t *testing.T) {
	t.Parallel()

	if _, err := vaultstore.New(vaultstore.Config{Token: "t"}); err == nil {
		t.Error("New accepted a configuration with no address")
	}
	if _, err := vaultstore.New(vaultstore.Config{Address: "https://vault"}); err == nil {
		t.Error("New accepted a configuration with no token")
	}
}

// --- a small KV v2 stand-in -------------------------------------------------

func newStore(t *testing.T) *vaultstore.Store {
	t.Helper()

	server := httptest.NewServer(newFakeVault())
	t.Cleanup(server.Close)

	store, err := vaultstore.New(vaultstore.Config{
		Address: server.URL,
		Token:   "test-token",
		Mount:   "secret",
		Prefix:  "falh",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return store
}

// fakeVault implements just enough of KV v2 to exercise the driver, including the
// check-and-set behaviour the multi-field handling depends on.
type fakeVault struct {
	mu   sync.Mutex
	data map[string]map[string]any
	vers map[string]int
}

func newFakeVault() *fakeVault {
	return &fakeVault{data: map[string]map[string]any{}, vers: map[string]int{}}
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.URL.Path, "/sys/health") {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Header.Get("X-Vault-Token") == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	key := strings.TrimPrefix(r.URL.Path, "/v1/secret/data/")
	metadata := strings.HasPrefix(r.URL.Path, "/v1/secret/metadata/")
	if metadata {
		key = strings.TrimPrefix(r.URL.Path, "/v1/secret/metadata/")
	}

	switch {
	case r.Method == http.MethodDelete && metadata:
		delete(f.data, key)
		delete(f.vers, key)
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodGet:
		stored, ok := f.data[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data":     stored,
				"metadata": map[string]any{"version": f.vers[key]},
			},
		})

	case r.Method == http.MethodPost:
		var body struct {
			Data    map[string]any `json:"data"`
			Options struct {
				CAS int `json:"cas"`
			} `json:"options"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body.Options.CAS != f.vers[key] {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["check-and-set parameter did not match"]}`))
			return
		}
		f.data[key] = body.Data
		f.vers[key]++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"version": f.vers[key]},
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
