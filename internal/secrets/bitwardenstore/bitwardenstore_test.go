package bitwardenstore_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/bitwardenstore"
)

// The sidecar authenticates nothing, so a published port is an unauthenticated copy of
// the entire vault. Catching it at startup is far better than during an incident.
func TestNew_MustNot_AcceptARoutableAddress(t *testing.T) {
	t.Parallel()

	for _, address := range []string{
		"http://203.0.113.10:8087",
		"https://vault.example.com:8087",
		"http://8.8.8.8:8087",
	} {
		_, err := bitwardenstore.New(bitwardenstore.Config{Address: address})
		if err == nil {
			t.Errorf("New accepted the routable address %q", address)
			continue
		}
		if !strings.Contains(err.Error(), "authenticates nothing") {
			t.Errorf("the error does not explain why %q is refused: %v", address, err)
		}
	}
}

func TestNew_AcceptsLocalAndContainerAddresses(t *testing.T) {
	t.Parallel()

	for _, address := range []string{
		"http://127.0.0.1:8087",
		"http://localhost:8087",
		"http://10.1.2.3:8087",
		"http://bw-sidecar:8087",                // a container name
		"http://bw.falh.svc.cluster.local:8087", // a Kubernetes service
	} {
		if _, err := bitwardenstore.New(bitwardenstore.Config{Address: address}); err != nil {
			t.Errorf("New refused %q: %v", address, err)
		}
	}
}

func TestGetAndPut(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)
	ref := func(field string) secrets.Ref {
		return secrets.Ref{Backend: secrets.BackendBitwarden, Path: "item-1", Field: field}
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

// A locked vault is reachable and useless, and looks like a working deployment right up
// until the first sign-in.
func TestHealth_ReportsALockedVault(t *testing.T) {
	t.Parallel()

	fake := newFakeSidecar()
	fake.status = "locked"
	store, _ := newStoreWith(t, fake)

	err := store.Health(t.Context())
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("Health on a locked vault returned %v", err)
	}
}

func TestList_ReturnsOnlyTaggedEntriesAndNoSecrets(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)

	found, err := store.List(t.Context())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("found %d entries, want only the tagged one", len(found))
	}

	item := found[0]
	if item.ExternalID != "item-1" || item.ProposedHost != "app.intern" || item.ProposedGroup != "it-admins" {
		t.Errorf("the proposals were not read: %+v", item)
	}
	if !item.HasTOTP {
		t.Error("the entry has a one-time-code secret but was not reported as such")
	}

	// Discovery runs periodically and in bulk; carrying secrets through it would
	// multiply the exposure for nothing.
	encoded, _ := json.Marshal(found)
	for _, secret := range []string{"hunter2", "GEZDGNBVGY3TQOJQ", "service-account"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("the listing carried %q", secret)
		}
	}
}

func TestGet_RejectsAReferenceForAnotherBackend(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)
	foreign := secrets.Ref{Backend: secrets.BackendVault, Path: "item-1", Field: "password"}

	if _, err := store.Get(t.Context(), foreign); err == nil {
		t.Error("the Bitwarden store accepted a Vault reference")
	}
}

func TestGet_ReportsAMissingFieldAsNotFound(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)
	ref := secrets.Ref{Backend: secrets.BackendBitwarden, Path: "item-2", Field: "totp_seed"}

	if _, err := store.Get(t.Context(), ref); !errors.Is(err, secrets.ErrNotFound) {
		t.Errorf("want ErrNotFound for an entry with no one-time-code secret, got %v", err)
	}
}

func newStore(t *testing.T) (*bitwardenstore.Store, *fakeSidecar) {
	return newStoreWith(t, newFakeSidecar())
}

func newStoreWith(t *testing.T, fake *fakeSidecar) (*bitwardenstore.Store, *fakeSidecar) {
	t.Helper()

	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	// httptest listens on loopback, which the address check accepts.
	store, err := bitwardenstore.New(bitwardenstore.Config{Address: server.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return store, fake
}

// fakeSidecar implements the handful of `bw serve` routes the driver uses.
type fakeSidecar struct {
	mu     sync.Mutex
	status string
	items  map[string]map[string]any
}

func newFakeSidecar() *fakeSidecar {
	return &fakeSidecar{
		status: "unlocked",
		items: map[string]map[string]any{
			"item-1": {
				"id":            "item-1",
				"name":          "App",
				"collectionIds": []string{},
				"revisionDate":  "2026-08-01T10:00:00Z",
				"login": map[string]any{
					"username": "service-account",
					"password": "hunter2",
					"totp":     "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
				},
				"fields": []map[string]string{
					{"name": "falh-host", "value": "app.intern"},
					{"name": "falh-group", "value": "it-admins"},
				},
			},
			// Not tagged for FALH, and with no one-time-code secret.
			"item-2": {
				"id":            "item-2",
				"name":          "Someone's personal thing",
				"collectionIds": []string{},
				"revisionDate":  "2026-08-01T10:00:00Z",
				"login":         map[string]any{"username": "someone", "password": "private"},
				"fields":        []map[string]string{},
			},
		},
	}
}

func (f *fakeSidecar) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case r.URL.Path == "/status":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"template": map[string]any{"status": f.status}},
		})

	case r.URL.Path == "/list/object/items":
		var all []any
		for _, item := range f.items {
			all = append(all, item)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": all},
		})

	case strings.HasPrefix(r.URL.Path, "/object/item/"):
		id := strings.TrimPrefix(r.URL.Path, "/object/item/")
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
		_ = json.NewEncoder(w).Encode(map[string]any{"data": item})

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
