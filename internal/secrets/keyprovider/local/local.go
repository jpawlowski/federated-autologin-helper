// Package local wraps data keys with a key encryption key held by the FALH process
// itself, taken from the environment, a mounted secret file, or derived from a
// passphrase.
//
// This is the default provider and the only one that keeps key material on the FALH
// host. Deployments that want the key to stay inside a KMS use one of the remote
// providers instead; the ciphertext can stay in SQLite either way. See ADR 0002.
//
// Losing this key means losing every locally stored secret. Operations documentation
// must say so, and the key belongs somewhere other than next to the backup.
package local

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// KeySize is the length of the key encryption key, in bytes.
const KeySize = chacha20poly1305.KeySize

// minPassphraseLength is a floor, not a policy. A passphrase shorter than this cannot be
// rescued by Argon2id, and accepting one would be security theatre.
const minPassphraseLength = 12

// Argon2id parameters. These follow the commonly recommended settings for a
// server-side, interactive-latency derivation and are fixed rather than configurable:
// a deployment that lowers them silently weakens every stored secret.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
)

// Config selects where the key encryption key comes from. Exactly one source must be
// set.
type Config struct {
	// MasterKeyBase64 is the key itself, base64 encoded. Suitable for a container
	// secret injected as an environment variable.
	MasterKeyBase64 string

	// MasterKeyFile points at a file containing the base64 encoded key. Preferred over
	// MasterKeyBase64: a file does not appear in the process environment.
	MasterKeyFile string

	// Passphrase derives the key with Argon2id. Requires PassphraseSalt.
	Passphrase     string
	PassphraseSalt string
}

// Provider wraps and unwraps data keys with a locally held key.
type Provider struct {
	kek   []byte
	keyID string
}

// New builds a Provider from configuration, reporting a clear error when the
// configuration cannot yield a usable key. Failing loudly at startup is deliberate: a
// wrong key discovered later surfaces as unexplained decryption failures in production.
func New(cfg Config) (*Provider, error) {
	sources := 0
	if cfg.MasterKeyBase64 != "" {
		sources++
	}
	if cfg.MasterKeyFile != "" {
		sources++
	}
	if cfg.Passphrase != "" {
		sources++
	}

	switch {
	case sources == 0:
		return nil, errors.New("local: no key encryption key configured; set FALH_MASTER_KEY, FALH_MASTER_KEY_FILE or FALH_MASTER_PASSPHRASE")
	case sources > 1:
		return nil, errors.New("local: more than one key source configured; choose exactly one")
	}

	switch {
	case cfg.MasterKeyFile != "":
		raw, err := os.ReadFile(cfg.MasterKeyFile)
		if err != nil {
			return nil, fmt.Errorf("local: reading key file: %w", err)
		}
		return newFromBase64(strings.TrimSpace(string(raw)))

	case cfg.MasterKeyBase64 != "":
		return newFromBase64(strings.TrimSpace(cfg.MasterKeyBase64))

	default:
		if len(cfg.Passphrase) < minPassphraseLength {
			return nil, fmt.Errorf("local: passphrase must be at least %d characters", minPassphraseLength)
		}
		if cfg.PassphraseSalt == "" {
			return nil, errors.New("local: a passphrase requires FALH_MASTER_PASSPHRASE_SALT; without it the derivation is not reproducible across deployments")
		}
		kek := argon2.IDKey([]byte(cfg.Passphrase), []byte(cfg.PassphraseSalt),
			argonTime, argonMemory, argonThreads, KeySize)
		return NewFromKey(kek)
	}
}

func newFromBase64(encoded string) (*Provider, error) {
	kek, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("local: decoding key: %w", err)
	}
	return NewFromKey(kek)
}

// NewFromKey builds a Provider from raw key material.
func NewFromKey(kek []byte) (*Provider, error) {
	if len(kek) != KeySize {
		return nil, fmt.Errorf("local: key must be %d bytes, got %d", KeySize, len(kek))
	}
	return &Provider{kek: append([]byte(nil), kek...), keyID: deriveKeyID(kek)}, nil
}

// KeyID reports the identifier of the configured key. It is a one-way digest with a
// domain separator, so publishing it in logs or the admin interface reveals nothing
// about the key while still letting an operator tell two keys apart.
func (p *Provider) KeyID() string { return p.keyID }

func deriveKeyID(kek []byte) string {
	sum := sha256.Sum256(append([]byte("falh/local-kek-id/v1\x00"), kek...))
	return "local:" + hex.EncodeToString(sum[:8])
}

// WrapDEK encrypts a data key under the key encryption key. The nonce is prepended to
// the ciphertext, and the AEAD tag is what makes any alteration detectable, as the
// KeyProvider contract requires.
func (p *Provider) WrapDEK(_ context.Context, dek []byte) ([]byte, string, error) {
	aead, err := chacha20poly1305.NewX(p.kek)
	if err != nil {
		return nil, "", fmt.Errorf("local: initialising cipher: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, "", fmt.Errorf("local: generating nonce: %w", err)
	}

	// The key identifier is bound in as additional data, so a wrapped key cannot be
	// replayed against a deployment using a different key without being detected.
	wrapped := aead.Seal(nonce, nonce, dek, []byte(p.keyID))
	return wrapped, p.keyID, nil
}

// UnwrapDEK recovers a data key, failing on any alteration or on a key mismatch.
func (p *Provider) UnwrapDEK(_ context.Context, wrapped []byte, keyID string) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(p.kek)
	if err != nil {
		return nil, fmt.Errorf("local: initialising cipher: %w", err)
	}
	if len(wrapped) < aead.NonceSize() {
		return nil, errors.New("local: wrapped key is too short")
	}

	nonce, ciphertext := wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():]
	dek, err := aead.Open(nil, nonce, ciphertext, []byte(keyID))
	if err != nil {
		if keyID != p.keyID {
			return nil, fmt.Errorf("local: this secret was wrapped with key %s but the configured key is %s", keyID, p.keyID)
		}
		return nil, errors.New("local: wrapped key failed authentication")
	}
	return dek, nil
}

// Health always succeeds: the key is in memory, so there is nothing to be unavailable.
func (p *Provider) Health(context.Context) error { return nil }
