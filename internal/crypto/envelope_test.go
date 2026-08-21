package crypto_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
)

func TestSealOpen_RoundTrip(t *testing.T) {
	t.Parallel()

	env, _ := newEnvelope(t)
	aad := crypto.AAD{CredentialID: "cred-1", Field: "password"}
	plaintext := []byte("correct horse battery staple")

	sealed, err := env.Seal(t.Context(), aad, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Contains(sealed.Ciphertext, plaintext) {
		t.Fatal("ciphertext contains the plaintext")
	}

	got, err := env.Open(t.Context(), aad, sealed)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("Open returned %q, want %q", got, plaintext)
	}
}

// The AAD binds a ciphertext to one row and one field. Without it, an attacker with
// database write access could move another user's password ciphertext onto a credential
// they are entitled to and have FALH decrypt it for them. These cases are the reason
// the AAD exists, so they are tested individually rather than as one loop.
func TestOpen_MustNot_AcceptForeignCredentialID(t *testing.T) {
	t.Parallel()
	env, _ := newEnvelope(t)

	sealed, err := env.Seal(t.Context(), crypto.AAD{CredentialID: "cred-1", Field: "password"}, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = env.Open(t.Context(), crypto.AAD{CredentialID: "cred-2", Field: "password"}, sealed)
	if !errors.Is(err, crypto.ErrAuthentication) {
		t.Fatalf("want ErrAuthentication when the credential differs, got %v", err)
	}
}

func TestOpen_MustNot_AcceptForeignField(t *testing.T) {
	t.Parallel()
	env, _ := newEnvelope(t)

	sealed, err := env.Seal(t.Context(), crypto.AAD{CredentialID: "cred-1", Field: "password"}, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = env.Open(t.Context(), crypto.AAD{CredentialID: "cred-1", Field: "totp_seed"}, sealed)
	if !errors.Is(err, crypto.ErrAuthentication) {
		t.Fatalf("want ErrAuthentication when the field differs, got %v", err)
	}
}

// A separator-based AAD encoding would make ("ab","c") and ("a","bc") identical, which
// would reopen exactly the swap this is meant to prevent.
func TestOpen_MustNot_ConfuseAmbiguousFieldBoundaries(t *testing.T) {
	t.Parallel()
	env, _ := newEnvelope(t)

	sealed, err := env.Seal(t.Context(), crypto.AAD{CredentialID: "ab", Field: "c"}, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = env.Open(t.Context(), crypto.AAD{CredentialID: "a", Field: "bc"}, sealed)
	if !errors.Is(err, crypto.ErrAuthentication) {
		t.Fatalf("want ErrAuthentication for a shifted field boundary, got %v", err)
	}
}

func TestOpen_MustNot_AcceptTamperedInput(t *testing.T) {
	t.Parallel()

	aad := crypto.AAD{CredentialID: "cred-1", Field: "password"}

	for _, tc := range []struct {
		name   string
		damage func(*crypto.Sealed)
	}{
		{"ciphertext bit flipped", func(s *crypto.Sealed) { s.Ciphertext[0] ^= 0x01 }},
		{"nonce bit flipped", func(s *crypto.Sealed) { s.Nonce[0] ^= 0x01 }},
		{"wrapped key bit flipped", func(s *crypto.Sealed) { s.WrappedDEK[0] ^= 0x01 }},
		{"ciphertext truncated", func(s *crypto.Sealed) { s.Ciphertext = s.Ciphertext[:len(s.Ciphertext)-1] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newEnvelope(t)

			sealed, err := env.Seal(t.Context(), aad, []byte("secret"))
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			tc.damage(sealed)

			if _, err := env.Open(t.Context(), aad, sealed); err == nil {
				t.Fatal("Open accepted damaged input")
			}
		})
	}
}

func TestSeal_UsesAFreshKeyAndNoncePerSecret(t *testing.T) {
	t.Parallel()
	env, _ := newEnvelope(t)
	aad := crypto.AAD{CredentialID: "cred-1", Field: "password"}

	a, err := env.Seal(t.Context(), aad, []byte("same plaintext"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	b, err := env.Seal(t.Context(), aad, []byte("same plaintext"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if bytes.Equal(a.Nonce, b.Nonce) {
		t.Error("two seals reused the same nonce")
	}
	if bytes.Equal(a.WrappedDEK, b.WrappedDEK) {
		t.Error("two seals reused the same data key")
	}
	if bytes.Equal(a.Ciphertext, b.Ciphertext) {
		t.Error("identical plaintext produced identical ciphertext")
	}
}

// Rotation must rewrap data keys only. Re-encrypting every secret would turn a routine
// key change into a migration.
func TestRewrap_ChangesTheWrappedKeyButNotTheCiphertext(t *testing.T) {
	t.Parallel()

	env, provider := newEnvelope(t)
	aad := crypto.AAD{CredentialID: "cred-1", Field: "password"}
	plaintext := []byte("secret")

	sealed, err := env.Seal(t.Context(), aad, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	original := append([]byte(nil), sealed.Ciphertext...)

	provider.rotate()

	rewrapped, err := env.Rewrap(t.Context(), sealed)
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	if !bytes.Equal(rewrapped.Ciphertext, original) {
		t.Error("Rewrap re-encrypted the payload; it must only rewrap the data key")
	}
	if bytes.Equal(rewrapped.WrappedDEK, sealed.WrappedDEK) {
		t.Error("Rewrap left the wrapped data key unchanged")
	}
	if rewrapped.KeyID == sealed.KeyID {
		t.Error("Rewrap left the key identifier unchanged")
	}

	got, err := env.Open(t.Context(), aad, rewrapped)
	if err != nil {
		t.Fatalf("Open after Rewrap: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("after Rewrap, Open returned %q, want %q", got, plaintext)
	}
}

func TestSeal_RejectsIncompleteAAD(t *testing.T) {
	t.Parallel()
	env, _ := newEnvelope(t)

	for _, aad := range []crypto.AAD{
		{Field: "password"},
		{CredentialID: "cred-1"},
		{},
	} {
		if _, err := env.Seal(t.Context(), aad, []byte("secret")); err == nil {
			t.Errorf("Seal accepted incomplete AAD %+v", aad)
		}
	}
}

func newEnvelope(t *testing.T) (*crypto.Envelope, *stubProvider) {
	t.Helper()
	p := &stubProvider{version: 1}
	return crypto.NewEnvelope(p, rand.Reader), p
}

// stubProvider is a minimal key provider: it prefixes the data key with its version so a
// rotation is observable, and appends a digest so that altering any byte is detected.
// The digest is not optional — KeyProvider requires implementations to authenticate the
// wrapped key, and a stub that skipped it would make the tamper tests pass vacuously.
type stubProvider struct{ version byte }

func (p *stubProvider) rotate() { p.version++ }

func (p *stubProvider) WrapDEK(_ context.Context, dek []byte) ([]byte, string, error) {
	body := append([]byte{p.version}, dek...)
	sum := sha256.Sum256(body)
	return append(body, sum[:]...), string(rune('A'+p.version)) + "-key", nil
}

func (p *stubProvider) UnwrapDEK(_ context.Context, wrapped []byte, _ string) ([]byte, error) {
	if len(wrapped) < 1+sha256.Size+1 {
		return nil, errors.New("wrapped key too short")
	}
	body, sum := wrapped[:len(wrapped)-sha256.Size], wrapped[len(wrapped)-sha256.Size:]
	want := sha256.Sum256(body)
	if !hmac.Equal(sum, want[:]) {
		return nil, errors.New("wrapped key failed authentication")
	}
	return body[1:], nil
}

func (p *stubProvider) Health(context.Context) error { return nil }
