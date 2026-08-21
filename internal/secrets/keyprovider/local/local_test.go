package local_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
)

func TestWrapUnwrap_RoundTrip(t *testing.T) {
	t.Parallel()

	p := newProvider(t, testKEK)
	dek := []byte("0123456789abcdef0123456789abcdef")

	wrapped, keyID, err := p.WrapDEK(t.Context(), dek)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if keyID == "" {
		t.Error("WrapDEK returned an empty key identifier")
	}
	if bytes.Contains(wrapped, dek) {
		t.Fatal("the wrapped form contains the data key in the clear")
	}

	got, err := p.UnwrapDEK(t.Context(), wrapped, keyID)
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Errorf("UnwrapDEK returned %x, want %x", got, dek)
	}
}

// Required by the KeyProvider contract: a wrapped key that has been altered must be
// refused, never unwrapped to a silently wrong value.
func TestUnwrapDEK_MustNot_AcceptAlteredInput(t *testing.T) {
	t.Parallel()

	p := newProvider(t, testKEK)
	wrapped, keyID, err := p.WrapDEK(t.Context(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	for i := range wrapped {
		damaged := append([]byte(nil), wrapped...)
		damaged[i] ^= 0x01
		if _, err := p.UnwrapDEK(t.Context(), damaged, keyID); err == nil {
			t.Fatalf("UnwrapDEK accepted a wrapped key with byte %d altered", i)
		}
	}
}

// A wrong key encryption key must produce a clear failure rather than a confusing
// downstream decryption error.
func TestUnwrapDEK_MustNot_AcceptAnotherProvidersKey(t *testing.T) {
	t.Parallel()

	other := make([]byte, 32)
	if _, err := rand.Read(other); err != nil {
		t.Fatalf("rand: %v", err)
	}

	wrapped, keyID, err := newProvider(t, testKEK).WrapDEK(t.Context(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	if _, err := newProvider(t, other).UnwrapDEK(t.Context(), wrapped, keyID); err == nil {
		t.Fatal("a provider with a different key encryption key unwrapped the value")
	}
}

// The identifier lets an operator see at a glance whether two deployments share a key,
// so it must be stable and must not be derived in a way that reveals the key itself.
func TestKeyID_IsStableAndDistinct(t *testing.T) {
	t.Parallel()

	a1 := keyIDOf(t, testKEK)
	a2 := keyIDOf(t, testKEK)
	if a1 != a2 {
		t.Errorf("the same key produced different identifiers: %q and %q", a1, a2)
	}

	other := append([]byte(nil), testKEK...)
	other[0] ^= 0xff
	if b := keyIDOf(t, other); b == a1 {
		t.Error("different keys produced the same identifier")
	}
}

func TestFromEnvironment_ReadsRawKeyAndKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")
	if err := os.WriteFile(path, []byte(testKEKBase64+"\n"), 0o600); err != nil {
		t.Fatalf("writing key file: %v", err)
	}

	fromValue, err := local.New(local.Config{MasterKeyBase64: testKEKBase64})
	if err != nil {
		t.Fatalf("New from value: %v", err)
	}
	fromFile, err := local.New(local.Config{MasterKeyFile: path})
	if err != nil {
		t.Fatalf("New from file: %v", err)
	}

	// A trailing newline in the file is normal and must not change the key.
	if fromValue.KeyID() != fromFile.KeyID() {
		t.Error("the same key read from a value and from a file produced different identifiers")
	}
}

func TestNew_RejectsUnusableConfiguration(t *testing.T) {
	t.Parallel()

	for name, cfg := range map[string]local.Config{
		"nothing configured":  {},
		"key far too short":   {MasterKeyBase64: "c2hvcnQ="},
		"not base64":          {MasterKeyBase64: "not base64 at all!!"},
		"missing file":        {MasterKeyFile: "/nonexistent/master.key"},
		"passphrase no salt":  {Passphrase: "correct horse battery staple"},
		"passphrase too weak": {Passphrase: "abc", PassphraseSalt: "0123456789abcdef"},
	} {
		if _, err := local.New(cfg); err == nil {
			t.Errorf("New accepted an unusable configuration: %s", name)
		}
	}
}

func TestNew_DerivesFromPassphrase(t *testing.T) {
	t.Parallel()

	cfg := local.Config{Passphrase: "correct horse battery staple", PassphraseSalt: "0123456789abcdef"}
	a, err := local.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	b, err := local.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if a.KeyID() != b.KeyID() {
		t.Error("the same passphrase and salt produced different keys")
	}

	cfg.PassphraseSalt = "fedcba9876543210"
	c, err := local.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.KeyID() == a.KeyID() {
		t.Error("changing the salt did not change the derived key")
	}
}

func TestHealth_IsAlwaysAvailable(t *testing.T) {
	t.Parallel()
	if err := newProvider(t, testKEK).Health(context.Background()); err != nil {
		t.Errorf("Health: %v", err)
	}
}

const testKEKBase64 = "bXktdGVzdC1rZXktMzItYnl0ZXMtbG9uZy0wMDAwMDA="

var testKEK = mustDecodeTestKEK()

func mustDecodeTestKEK() []byte {
	b := make([]byte, 32)
	copy(b, "my-test-key-32-bytes-long-000000")
	return b
}

func newProvider(t *testing.T, kek []byte) *local.Provider {
	t.Helper()
	p, err := local.NewFromKey(kek)
	if err != nil {
		t.Fatalf("NewFromKey: %v", err)
	}
	return p
}

func keyIDOf(t *testing.T, kek []byte) string {
	t.Helper()
	return newProvider(t, kek).KeyID()
}
