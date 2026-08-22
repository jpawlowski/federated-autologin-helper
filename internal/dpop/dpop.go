// Package dpop verifies proof-of-possession headers as specified in RFC 9449.
//
// A DPoP proof binds a session to a key the client holds and cannot export. It proves
// that the client presenting a token is the same one that obtained it — which covers
// token theft, replay, and a token leaked from anywhere else.
//
// It does not prove that the client is our extension. Nothing does: an extension bundle
// can be unpacked and modified, and a shared secret compiled into it would be public. The
// honest statement of what this achieves is in SECURITY.md.
package dpop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
)

var (
	// ErrInvalidProof reports a proof that does not verify.
	ErrInvalidProof = errors.New("dpop: the proof is not valid")

	// ErrReplayed reports a proof identifier already seen. Accepting one twice would
	// let an intercepted request be resent.
	ErrReplayed = errors.New("dpop: this proof has already been used")
)

// Verifier checks proofs and remembers recent identifiers.
type Verifier struct {
	clock clock.Clock

	// window is how far a proof's timestamp may be from now. Long enough for ordinary
	// clock drift, short enough that a captured proof is not useful for long.
	window time.Duration

	mu   sync.Mutex
	seen map[string]time.Time
}

// NewVerifier builds a Verifier.
func NewVerifier(c clock.Clock, window time.Duration) *Verifier {
	if window == 0 {
		window = 60 * time.Second
	}
	return &Verifier{clock: c, window: window, seen: make(map[string]time.Time)}
}

// Proof is what a verified header contained.
type Proof struct {
	// Thumbprint is the RFC 7638 JWK thumbprint of the public key. A session is bound
	// to this value, and a request presenting a different key is refused whatever token
	// it carries.
	Thumbprint string

	Method   string
	URL      string
	IssuedAt time.Time
	ID       string
}

type header struct {
	Type      string          `json:"typ"`
	Algorithm string          `json:"alg"`
	JWK       json.RawMessage `json:"jwk"`
}

type claims struct {
	Method      string `json:"htm"`
	URL         string `json:"htu"`
	IssuedAt    int64  `json:"iat"`
	ID          string `json:"jti"`
	AccessToken string `json:"ath"`
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// Verify checks a proof against the request it accompanies.
//
// accessToken may be empty during the initial exchange, when no token exists yet. When
// it is supplied, the proof must carry its hash, which is what stops a proof captured on
// one request from being reused with a different token.
func (v *Verifier) Verify(proofHeader, method, url, accessToken string) (*Proof, error) {
	parts := strings.Split(proofHeader, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected three segments", ErrInvalidProof)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: unreadable header", ErrInvalidProof)
	}
	var h header
	if err := json.Unmarshal(headerBytes, &h); err != nil {
		return nil, fmt.Errorf("%w: unreadable header", ErrInvalidProof)
	}
	if h.Type != "dpop+jwt" {
		return nil, fmt.Errorf("%w: wrong token type %q", ErrInvalidProof, h.Type)
	}
	// One algorithm, deliberately. Accepting a set invites the confusion attacks that
	// come with algorithm agility, and the extension only ever produces this one.
	if h.Algorithm != "ES256" {
		return nil, fmt.Errorf("%w: unsupported algorithm %q; only ES256 is accepted", ErrInvalidProof, h.Algorithm)
	}

	key, thumbprint, err := parseKey(h.JWK)
	if err != nil {
		return nil, err
	}

	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: unreadable claims", ErrInvalidProof)
	}
	var c claims
	if err := json.Unmarshal(claimBytes, &c); err != nil {
		return nil, fmt.Errorf("%w: unreadable claims", ErrInvalidProof)
	}

	if err := verifySignature(key, parts[0]+"."+parts[1], parts[2]); err != nil {
		return nil, err
	}

	if !strings.EqualFold(c.Method, method) {
		return nil, fmt.Errorf("%w: the proof is for %s, the request is %s", ErrInvalidProof, c.Method, method)
	}
	if !sameURL(c.URL, url) {
		return nil, fmt.Errorf("%w: the proof is for a different URL", ErrInvalidProof)
	}

	issued := time.Unix(c.IssuedAt, 0)
	now := v.clock.Now()
	if issued.After(now.Add(v.window)) || issued.Before(now.Add(-v.window)) {
		return nil, fmt.Errorf("%w: the proof timestamp is outside the accepted window", ErrInvalidProof)
	}

	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		if c.AccessToken != base64.RawURLEncoding.EncodeToString(sum[:]) {
			return nil, fmt.Errorf("%w: the proof does not match the token presented", ErrInvalidProof)
		}
	}

	if c.ID == "" {
		return nil, fmt.Errorf("%w: the proof has no identifier", ErrInvalidProof)
	}
	if err := v.remember(c.ID, now); err != nil {
		return nil, err
	}

	return &Proof{
		Thumbprint: thumbprint,
		Method:     c.Method,
		URL:        c.URL,
		IssuedAt:   issued,
		ID:         c.ID,
	}, nil
}

func (v *Verifier) remember(id string, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	// Anything older than the acceptance window can no longer be replayed, so it need
	// not be remembered. This keeps the map bounded without a background sweep.
	for seenID, at := range v.seen {
		if now.Sub(at) > v.window {
			delete(v.seen, seenID)
		}
	}

	if _, replayed := v.seen[id]; replayed {
		return ErrReplayed
	}
	v.seen[id] = now
	return nil
}

// parseKey reads the embedded public key and computes its thumbprint.
func parseKey(raw json.RawMessage) (*ecdsa.PublicKey, string, error) {
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("%w: the header carries no key", ErrInvalidProof)
	}

	var k jwk
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, "", fmt.Errorf("%w: unreadable key", ErrInvalidProof)
	}
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, "", fmt.Errorf("%w: unsupported key type %s/%s", ErrInvalidProof, k.Kty, k.Crv)
	}

	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, "", fmt.Errorf("%w: unreadable key coordinate", ErrInvalidProof)
	}
	y, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, "", fmt.Errorf("%w: unreadable key coordinate", ErrInvalidProof)
	}

	// Assembled through the uncompressed point encoding rather than by setting the
	// coordinates directly. The parser validates the point itself, which is both
	// stronger than a manual on-curve check and the only supported way to do this since
	// Go deprecated raw coordinate access.
	if len(x) > 32 || len(y) > 32 {
		return nil, "", fmt.Errorf("%w: key coordinates are too long for P-256", ErrInvalidProof)
	}
	point := make([]byte, 65)
	point[0] = 4 // uncompressed
	copy(point[1+32-len(x):33], x)
	copy(point[33+32-len(y):], y)

	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, "", fmt.Errorf("%w: the key is not a valid point on the curve", ErrInvalidProof)
	}

	return key, Thumbprint(k.Crv, k.X, k.Y), nil
}

// Thumbprint computes the RFC 7638 thumbprint. The member order is fixed by the
// specification and must not be changed: a different order produces a different value,
// and every session bound to the old one stops verifying.
func Thumbprint(crv, x, y string) string {
	canonical := fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, crv, x, y)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func verifySignature(key *ecdsa.PublicKey, signed, encodedSignature string) error {
	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil {
		return fmt.Errorf("%w: unreadable signature", ErrInvalidProof)
	}
	if len(signature) != 64 {
		return fmt.Errorf("%w: the signature has the wrong length", ErrInvalidProof)
	}

	digest := sha256.Sum256([]byte(signed))
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])

	if !ecdsa.Verify(key, digest[:], r, s) {
		return fmt.Errorf("%w: the signature does not verify", ErrInvalidProof)
	}
	return nil
}

// sameURL compares the proof's URL to the request's, ignoring query and fragment as the
// specification requires.
func sameURL(a, b string) bool {
	strip := func(s string) string {
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
		return strings.TrimSuffix(s, "/")
	}
	return strip(a) == strip(b)
}
