package onepasswordstore_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/onepasswordstore"
)

func TestNew_RequiresAddressTokenAndVault(t *testing.T) {
	t.Parallel()

	for name, cfg := range map[string]onepasswordstore.Config{
		"no address": {Token: "t", VaultID: "v"},
		"no token":   {Address: "https://connect", VaultID: "v"},
		"no vault":   {Address: "https://connect", Token: "t"},
	} {
		if _, err := onepasswordstore.New(cfg); err == nil {
			t.Errorf("New accepted a configuration with %s", name)
		}
	}

	// The vault requirement carries advice, because pointing FALH at the company-wide
	// vault is the tempting mistake.
	_, err := onepasswordstore.New(onepasswordstore.Config{Address: "https://connect", Token: "t"})
	if !strings.Contains(err.Error(), "vault of its own") {
		t.Errorf("the error does not advise a separate vault: %v", err)
	}
}

func TestGetAndPut(t *testing.T) {
	t.Parallel()

	store := newStore(t, newFakeConnect())
	ref := func(field string) secrets.Ref {
		return secrets.Ref{Backend: secrets.Backend1Password, Path: "item-1", Field: field}
	}

	for field, want := range map[string]string{
		"username":  "service-account",
		"password":  "hunter2",
		"totp_seed": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
	} {
		got, err := store.Get(t.Context(), ref(field))
		if err != nil {
			t.Fatalf("Get %s: %v", field, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", field, got, want)
		}
	}

	if _, err := store.Put(t.Context(), ref("password"), []byte("rotated")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := store.Get(t.Context(), ref("password"))
	if err != nil || string(got) != "rotated" {
		t.Errorf("after Put, password = %q (%v)", got, err)
	}
}

// 1Password can generate the code itself, but FALH computes it: the seed is the thing
// that must stay server-side, and fetching a live code per sign-in would put one on the
// network every time.
func TestGet_ReturnsTheSeedRatherThanAGeneratedCode(t *testing.T) {
	t.Parallel()

	store := newStore(t, newFakeConnect())
	got, err := store.Get(t.Context(), secrets.Ref{
		Backend: secrets.Backend1Password, Path: "item-1", Field: "totp_seed",
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got) == 6 {
		t.Errorf("got what looks like a generated code (%q) rather than the seed", got)
	}
	if !strings.HasPrefix(string(got), "GEZD") {
		t.Errorf("got %q, want the stored secret", got)
	}
}

func TestList_ReturnsOnlyTaggedEntriesAndNoSecrets(t *testing.T) {
	t.Parallel()

	store := newStore(t, newFakeConnect())

	found, err := store.List(t.Context())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("found %d entries, want only the tagged one", len(found))
	}
	if found[0].ProposedHost != "app.intern" || found[0].ProposedGroup != "it-admins" {
		t.Errorf("the proposals were not read: %+v", found[0])
	}
	if !found[0].HasTOTP {
		t.Error("the one-time-code field was not noticed")
	}

	encoded, _ := json.Marshal(found)
	for _, secret := range []string{"hunter2", "GEZDGNBVGY3TQOJQ"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("the listing carried %q", secret)
		}
	}
}

// A token problem and a configuration problem send an administrator to different places.
func TestGet_ReportsARefusedTokenDistinctly(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)

	store, err := onepasswordstore.New(onepasswordstore.Config{
		Address: server.URL, Token: "t", VaultID: "vault-1",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = store.Get(t.Context(), secrets.Ref{
		Backend: secrets.Backend1Password, Path: "item-1", Field: "password",
	})
	if errors.Is(err, secrets.ErrNotFound) {
		t.Fatal("a refused token was reported as a missing entry")
	}
	if !strings.Contains(err.Error(), "vault-1") {
		t.Errorf("the error does not name the vault to check: %v", err)
	}
}

func TestGet_RejectsAReferenceForAnotherBackend(t *testing.T) {
	t.Parallel()

	store := newStore(t, newFakeConnect())
	foreign := secrets.Ref{Backend: secrets.BackendBitwarden, Path: "item-1", Field: "password"}

	if _, err := store.Get(t.Context(), foreign); err == nil {
		t.Error("the 1Password store accepted a Bitwarden reference")
	}
}

func newStore(t *testing.T, fake http.Handler) *onepasswordstore.Store {
	t.Helper()

	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	store, err := onepasswordstore.New(onepasswordstore.Config{
		Address: server.URL, Token: "test-token", VaultID: "vault-1",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return store
}

// fakeConnect implements the few Connect routes the driver uses.
type fakeConnect struct {
	mu    sync.Mutex
	items map[string]map[string]any
}

func newFakeConnect() *fakeConnect {
	return &fakeConnect{items: map[string]map[string]any{
		"item-1": {
			"id":        "item-1",
			"title":     "App",
			"category":  "LOGIN",
			"tags":      []string{"falh", "falh:host=app.intern", "falh:group=it-admins"},
			"updatedAt": "2026-08-01T10:00:00Z",
			"fields": []map[string]any{
				{"id": "u", "purpose": "USERNAME", "type": "STRING", "value": "service-account"},
				{"id": "p", "purpose": "PASSWORD", "type": "CONCEALED", "value": "hunter2"},
				{"id": "o", "label": "one-time password", "type": "OTP", "value": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "totp": "123456"},
			},
		},
		"item-2": {
			"id":        "item-2",
			"title":     "Not for FALH",
			"category":  "LOGIN",
			"tags":      []string{"personal"},
			"updatedAt": "2026-08-01T10:00:00Z",
			"fields": []map[string]any{
				{"id": "p", "purpose": "PASSWORD", "type": "CONCEALED", "value": "private"},
			},
		},
	}}
}

func (f *fakeConnect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case strings.HasSuffix(r.URL.Path, "/items"):
		// The real listing omits field values; the driver fetches each entry it cares
		// about, which is what the test exercises.
		var summaries []map[string]any
		for _, item := range f.items {
			summaries = append(summaries, map[string]any{
				"id": item["id"], "title": item["title"], "tags": item["tags"],
				"updatedAt": item["updatedAt"],
			})
		}
		_ = json.NewEncoder(w).Encode(summaries)

	case strings.Contains(r.URL.Path, "/items/"):
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		item, ok := f.items[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPut {
			var updated map[string]any
			if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.items[id] = updated
			item = updated
		}
		_ = json.NewEncoder(w).Encode(item)

	case strings.Contains(r.URL.Path, "/vaults/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "vault-1", "name": "FALH"})

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
