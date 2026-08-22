package transit_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/keyprovidertest"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/transit"
)

// The same suite the local provider passes.
func TestConformance(t *testing.T) {
	keyprovidertest.RunConformance(t, func(t *testing.T) crypto.KeyProvider {
		return newProvider(t, newFakeTransit())
	})
}

func TestNew_RequiresAddressKeyAndToken(t *testing.T) {
	t.Parallel()

	for name, cfg := range map[string]transit.Config{
		"no address": {KeyName: "falh", Token: "t"},
		"no key":     {Address: "https://vault", Token: "t"},
		"no token":   {Address: "https://vault", KeyName: "falh"},
	} {
		if _, err := transit.New(cfg); err == nil {
			t.Errorf("New accepted a configuration with %s", name)
		}
	}
}

// A reachable Vault with the wrong mount or a missing key would otherwise look healthy
// right up until the first sign-in fails.
func TestHealth_ReportsAMissingKeyRatherThanSuccess(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)

	p, err := transit.New(transit.Config{Address: server.URL, KeyName: "falh", Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = p.Health(t.Context())
	if err == nil {
		t.Fatal("Health reported success for a key that does not exist")
	}
	if !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("the error does not say the key is missing: %v", err)
	}
}

func TestHealth_ReportsAPolicyProblemDistinctly(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)

	p, err := transit.New(transit.Config{Address: server.URL, KeyName: "falh", Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = p.Health(t.Context())
	if err == nil || !strings.Contains(err.Error(), "policy") {
		t.Errorf("a permission problem should point at the token's policy, got %v", err)
	}
}

// The key identifier records which version wrapped a value, which is what makes rotation
// traceable without FALH tracking versions itself.
func TestWrapDEK_RecordsTheKeyVersion(t *testing.T) {
	t.Parallel()

	fake := newFakeTransit()
	p := newProvider(t, fake)

	_, keyID, err := p.WrapDEK(t.Context(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if !strings.HasPrefix(keyID, "transit:falh:v") {
		t.Errorf("key identifier = %q, want it to name the key and version", keyID)
	}
}

func newProvider(t *testing.T, fake http.Handler) *transit.Provider {
	t.Helper()

	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	p, err := transit.New(transit.Config{
		Address: server.URL, Mount: "transit", KeyName: "falh", Token: "test-token",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

// fakeTransit implements enough of the transit engine to exercise the driver, including
// authenticating the ciphertext — a stand-in that did not would make the tamper test pass
// for the wrong reason.
type fakeTransit struct {
	mu     sync.Mutex
	stored map[string][]byte
	next   int
}

func newFakeTransit() *fakeTransit {
	return &fakeTransit{stored: map[string][]byte{}}
}

func (f *fakeTransit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case strings.Contains(r.URL.Path, "/keys/"):
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"name": "falh"}})

	case strings.Contains(r.URL.Path, "/encrypt/"):
		var body struct {
			Plaintext string `json:"plaintext"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dek, err := base64.StdEncoding.DecodeString(body.Plaintext)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		// A fresh handle each time, so the same key wraps to a different value — as a
		// real nonce would produce.
		handle := make([]byte, 12)
		_, _ = rand.Read(handle)
		f.next++
		ciphertext := "vault:v1:" + base64.StdEncoding.EncodeToString(handle)
		f.stored[ciphertext] = dek

		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"ciphertext": ciphertext, "key_version": 1},
		})

	case strings.Contains(r.URL.Path, "/decrypt/"):
		var body struct {
			Ciphertext string `json:"ciphertext"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dek, ok := f.stored[body.Ciphertext]
		if !ok {
			// Exactly what a real transit engine does with an altered ciphertext.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid ciphertext"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"plaintext": base64.StdEncoding.EncodeToString(dek)},
		})

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
