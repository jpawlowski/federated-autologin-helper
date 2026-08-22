package dpop_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/dpop"
)

const (
	method = "POST"
	url    = "https://falh.example.com/api/v1/credentials"
)

func TestVerify_AcceptsAWellFormedProof(t *testing.T) {
	t.Parallel()

	v, key, at := newVerifier(t)
	proof := sign(t, key, method, url, "", at, "jti-1")

	got, err := v.Verify(proof, method, url, "")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Thumbprint == "" {
		t.Error("no thumbprint was reported; the session could not be bound to the key")
	}
}

// The whole point: a token without its key is worthless, and a proof for one request
// cannot be reused for another.
func TestVerify_MustNot_AcceptAProofForADifferentRequest(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		proofMethod, proofURL string
		reqMethod, reqURL     string
	}{
		"different method": {"GET", url, "POST", url},
		"different path":   {method, "https://falh.example.com/api/v1/policy", method, url},
		"different host":   {method, "https://evil.example.com/api/v1/credentials", method, url},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v, key, at := newVerifier(t)
			proof := sign(t, key, tc.proofMethod, tc.proofURL, "", at, "jti-"+name)

			if _, err := v.Verify(proof, tc.reqMethod, tc.reqURL, ""); !errors.Is(err, dpop.ErrInvalidProof) {
				t.Fatalf("Verify accepted a mismatched proof: %v", err)
			}
		})
	}
}

// Query and fragment are excluded by the specification, so a proof must still match when
// they differ.
func TestVerify_IgnoresQueryAndFragment(t *testing.T) {
	t.Parallel()

	v, key, at := newVerifier(t)
	proof := sign(t, key, method, url, "", at, "jti-q")

	if _, err := v.Verify(proof, method, url+"?domain=app.intern", ""); err != nil {
		t.Errorf("Verify rejected a proof over a differing query: %v", err)
	}
}

func TestVerify_MustNot_AcceptAReplayedProof(t *testing.T) {
	t.Parallel()

	v, key, at := newVerifier(t)
	proof := sign(t, key, method, url, "", at, "jti-once")

	if _, err := v.Verify(proof, method, url, ""); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	if _, err := v.Verify(proof, method, url, ""); !errors.Is(err, dpop.ErrReplayed) {
		t.Fatalf("want ErrReplayed on the second use, got %v", err)
	}
}

// A proof captured alongside one token must not work with another.
func TestVerify_MustNot_AcceptAProofBoundToAnotherToken(t *testing.T) {
	t.Parallel()

	v, key, at := newVerifier(t)
	proof := sign(t, key, method, url, "token-a", at, "jti-tok")

	if _, err := v.Verify(proof, method, url, "token-b"); !errors.Is(err, dpop.ErrInvalidProof) {
		t.Fatalf("Verify accepted a proof bound to a different token: %v", err)
	}
	if _, err := v.Verify(proof, method, url, "token-a"); err != nil {
		t.Fatalf("Verify rejected the matching token: %v", err)
	}
}

func TestVerify_MustNot_AcceptAProofSignedByAnotherKey(t *testing.T) {
	t.Parallel()

	v, key, at := newVerifier(t)

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}

	// A proof whose header advertises our key but is signed with a different one.
	proof := signWithMismatchedKey(t, key, other, method, url, at, "jti-mix")
	if _, err := v.Verify(proof, method, url, ""); !errors.Is(err, dpop.ErrInvalidProof) {
		t.Fatalf("Verify accepted a proof signed by a different key: %v", err)
	}
}

func TestVerify_MustNot_AcceptAStaleOrFutureProof(t *testing.T) {
	t.Parallel()

	for name, offset := range map[string]time.Duration{
		"far in the past":   -10 * time.Minute,
		"far in the future": 10 * time.Minute,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v, key, at := newVerifier(t)
			proof := sign(t, key, method, url, "", at.Add(offset), "jti-"+name)

			if _, err := v.Verify(proof, method, url, ""); !errors.Is(err, dpop.ErrInvalidProof) {
				t.Fatalf("Verify accepted a proof %s: %v", name, err)
			}
		})
	}
}

// Accepting a set of algorithms invites the confusion attacks that come with agility,
// and the extension only ever produces one.
func TestVerify_MustNot_AcceptAnotherAlgorithmOrType(t *testing.T) {
	t.Parallel()

	v, key, at := newVerifier(t)

	for name, tamper := range map[string]func(map[string]any){
		"alg none":  func(h map[string]any) { h["alg"] = "none" },
		"alg HS256": func(h map[string]any) { h["alg"] = "HS256" },
		"wrong typ": func(h map[string]any) { h["typ"] = "JWT" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			proof := signWithTamperedHeader(t, key, at, "jti-"+name, tamper)
			if _, err := v.Verify(proof, method, url, ""); !errors.Is(err, dpop.ErrInvalidProof) {
				t.Fatalf("Verify accepted %s: %v", name, err)
			}
		})
	}
}

func TestVerify_MustNot_AcceptMalformedInput(t *testing.T) {
	t.Parallel()

	v, _, _ := newVerifier(t)

	for _, proof := range []string{"", "not.a.jwt", "one-segment", "a.b", "a.b.c.d"} {
		if _, err := v.Verify(proof, method, url, ""); err == nil {
			t.Errorf("Verify accepted %q", proof)
		}
	}
}

// The thumbprint is what a session is bound to. Changing how it is computed would
// invalidate every existing session, so the member order is fixed by specification.
func TestThumbprint_IsStable(t *testing.T) {
	t.Parallel()

	a := dpop.Thumbprint("P-256", "eDEyMw", "eTQ1Ng")
	b := dpop.Thumbprint("P-256", "eDEyMw", "eTQ1Ng")
	if a != b || a == "" {
		t.Errorf("Thumbprint is not stable: %q vs %q", a, b)
	}
	if c := dpop.Thumbprint("P-256", "b3RoZXI", "eTQ1Ng"); c == a {
		t.Error("two different keys produced the same thumbprint")
	}
}

func newVerifier(t *testing.T) (*dpop.Verifier, *ecdsa.PrivateKey, time.Time) {
	t.Helper()

	at := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	return dpop.NewVerifier(clock.NewFixed(at), time.Minute), key, at
}

func sign(t *testing.T, key *ecdsa.PrivateKey, method, url, accessToken string, at time.Time, jti string) string {
	t.Helper()
	return assemble(t, key, headerFor(key), claimsFor(method, url, accessToken, at, jti))
}

func signWithMismatchedKey(t *testing.T, advertised, actual *ecdsa.PrivateKey, method, url string, at time.Time, jti string) string {
	t.Helper()
	return assemble(t, actual, headerFor(advertised), claimsFor(method, url, "", at, jti))
}

func signWithTamperedHeader(t *testing.T, key *ecdsa.PrivateKey, at time.Time, jti string, tamper func(map[string]any)) string {
	t.Helper()
	h := headerFor(key)
	tamper(h)
	return assemble(t, key, h, claimsFor(method, url, "", at, jti))
}

func headerFor(key *ecdsa.PrivateKey) map[string]any {
	return map[string]any{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": map[string]string{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(key.X.Bytes()),
			"y":   base64.RawURLEncoding.EncodeToString(key.Y.Bytes()),
		},
	}
}

func claimsFor(method, url, accessToken string, at time.Time, jti string) map[string]any {
	c := map[string]any{"htm": method, "htu": url, "iat": at.Unix(), "jti": jti}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		c["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	return c
}

func assemble(t *testing.T, signingKey *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()

	encode := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("encoding: %v", err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}

	signed := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(signed))

	r, s, err := ecdsa.Sign(rand.Reader, signingKey, digest[:])
	if err != nil {
		t.Fatalf("signing: %v", err)
	}

	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])

	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}
