// Package crypto implements envelope encryption for stored secrets.
//
// Each secret gets its own data key, wrapped by a KeyProvider, so rotating the key that
// protects them rewraps data keys rather than re-encrypting the vault. See ADR 0003.
package crypto

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// ErrAuthentication is returned when a sealed value fails to authenticate: the payload
// was altered, or it is being opened under different additional authenticated data than
// it was sealed with. Callers must treat this as a security event, not a decode error.
var ErrAuthentication = errors.New("crypto: authentication failed")

// KeyProvider wraps and unwraps data keys. It is the only part of encryption that a
// deployment can move elsewhere — to a KMS, to Vault Transit — while the ciphertext
// stays where it is. See ADR 0002.
type KeyProvider interface {
	// WrapDEK protects a freshly generated data key and reports the identifier of the
	// key encryption key that protected it.
	WrapDEK(ctx context.Context, dek []byte) (wrapped []byte, keyID string, err error)

	// UnwrapDEK recovers a data key. keyID names the key encryption key recorded at
	// wrap time, so a provider can support rotation.
	//
	// Implementations MUST authenticate the wrapped key and fail on any alteration.
	// Returning a silently wrong data key would let an attacker with database write
	// access probe for a wrapped value that decrypts, instead of being refused
	// outright. The conformance suite checks this.
	UnwrapDEK(ctx context.Context, wrapped []byte, keyID string) ([]byte, error)

	// Health reports whether the provider can currently serve requests.
	Health(ctx context.Context) error
}

// AAD is the additional authenticated data bound to every sealed secret. Both fields are
// required: the binding is what stops an attacker with database write access from moving
// a ciphertext onto a different credential or a different field and having FALH decrypt
// it for them.
type AAD struct {
	CredentialID string
	Field        string
}

// Validate reports whether the AAD is complete. An empty component would weaken the
// binding to the point of uselessness, so it is refused rather than tolerated.
func (a AAD) Validate() error {
	if a.CredentialID == "" {
		return errors.New("crypto: AAD is missing the credential identifier")
	}
	if a.Field == "" {
		return errors.New("crypto: AAD is missing the field name")
	}
	return nil
}

// bytes encodes the AAD unambiguously. Each component is length-prefixed rather than
// separated by a delimiter, so ("ab", "c") and ("a", "bc") cannot collide — a collision
// there would reopen the very swap this binding prevents.
func (a AAD) bytes() []byte {
	out := make([]byte, 0, 8+len(a.CredentialID)+len(a.Field))
	out = binary.BigEndian.AppendUint32(out, uint32(len(a.CredentialID)))
	out = append(out, a.CredentialID...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(a.Field)))
	out = append(out, a.Field...)
	return out
}

// Sealed is the stored form of a secret. It never contains the data key in the clear.
type Sealed struct {
	Ciphertext []byte
	Nonce      []byte
	WrappedDEK []byte
	KeyID      string
}

// Envelope seals and opens secrets using a fresh data key per secret, wrapped by a
// KeyProvider. Rotating the key encryption key therefore rewraps data keys instead of
// re-encrypting every secret. See ADR 0003.
type Envelope struct {
	provider KeyProvider
	rand     io.Reader
}

// NewEnvelope returns an Envelope using the given provider and randomness source. The
// randomness source is injected so tests are deterministic; production passes
// clock.System().Rand.
func NewEnvelope(provider KeyProvider, random io.Reader) *Envelope {
	return &Envelope{provider: provider, rand: random}
}

// Seal encrypts plaintext under a freshly generated data key.
func (e *Envelope) Seal(ctx context.Context, aad AAD, plaintext []byte) (*Sealed, error) {
	if err := aad.Validate(); err != nil {
		return nil, err
	}

	dek := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(e.rand, dek); err != nil {
		return nil, fmt.Errorf("crypto: generating data key: %w", err)
	}
	defer zero(dek)

	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, fmt.Errorf("crypto: initialising cipher: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(e.rand, nonce); err != nil {
		return nil, fmt.Errorf("crypto: generating nonce: %w", err)
	}

	wrapped, keyID, err := e.provider.WrapDEK(ctx, dek)
	if err != nil {
		return nil, fmt.Errorf("crypto: wrapping data key: %w", err)
	}

	return &Sealed{
		Ciphertext: aead.Seal(nil, nonce, plaintext, aad.bytes()),
		Nonce:      nonce,
		WrappedDEK: wrapped,
		KeyID:      keyID,
	}, nil
}

// Open decrypts a sealed secret. The caller must pass the same AAD used to seal it;
// anything else fails with ErrAuthentication.
func (e *Envelope) Open(ctx context.Context, aad AAD, sealed *Sealed) ([]byte, error) {
	if err := aad.Validate(); err != nil {
		return nil, err
	}
	if sealed == nil {
		return nil, errors.New("crypto: nothing to open")
	}

	dek, err := e.provider.UnwrapDEK(ctx, sealed.WrappedDEK, sealed.KeyID)
	if err != nil {
		return nil, fmt.Errorf("crypto: unwrapping data key: %w", err)
	}
	defer zero(dek)

	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		// A damaged wrapped key can unwrap to the wrong length. That is an
		// authentication failure, not a configuration problem.
		return nil, fmt.Errorf("%w: %w", ErrAuthentication, err)
	}
	if len(sealed.Nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("%w: nonce has the wrong length", ErrAuthentication)
	}

	plaintext, err := aead.Open(nil, sealed.Nonce, sealed.Ciphertext, aad.bytes())
	if err != nil {
		return nil, ErrAuthentication
	}
	return plaintext, nil
}

// Rewrap re-protects the data key under whatever key the provider currently offers,
// leaving the ciphertext untouched. This is what key rotation does; re-encrypting every
// secret would turn a routine operation into a migration.
func (e *Envelope) Rewrap(ctx context.Context, sealed *Sealed) (*Sealed, error) {
	if sealed == nil {
		return nil, errors.New("crypto: nothing to rewrap")
	}

	dek, err := e.provider.UnwrapDEK(ctx, sealed.WrappedDEK, sealed.KeyID)
	if err != nil {
		return nil, fmt.Errorf("crypto: unwrapping data key: %w", err)
	}
	defer zero(dek)

	wrapped, keyID, err := e.provider.WrapDEK(ctx, dek)
	if err != nil {
		return nil, fmt.Errorf("crypto: rewrapping data key: %w", err)
	}

	return &Sealed{
		Ciphertext: sealed.Ciphertext,
		Nonce:      sealed.Nonce,
		WrappedDEK: wrapped,
		KeyID:      keyID,
	}, nil
}

// zero overwrites key material once it is no longer needed. Go gives no guarantee that
// the compiler keeps this, and a copy may already have been made by the garbage
// collector, so it narrows the window rather than closing it.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
