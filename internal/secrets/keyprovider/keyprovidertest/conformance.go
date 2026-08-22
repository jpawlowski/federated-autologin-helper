// Package keyprovidertest holds the conformance suite every KeyProvider must pass.
//
// Its reason for existing is one requirement that is easy to get wrong and invisible when
// it is: a provider must authenticate the wrapped key. One that returns a silently wrong
// data key lets an attacker with database write access probe for a value that decrypts,
// rather than being refused outright.
package keyprovidertest

import (
	"bytes"
	"context"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
)

// Factory builds a provider for one test.
type Factory func(t *testing.T) crypto.KeyProvider

// RunConformance exercises the behaviour every provider must share.
func RunConformance(t *testing.T, newProvider Factory) {
	t.Helper()

	t.Run("WrapThenUnwrapReturnsTheKey", func(t *testing.T) {
		p := newProvider(t)
		dek := []byte("0123456789abcdef0123456789abcdef")

		wrapped, keyID, err := p.WrapDEK(t.Context(), dek)
		if err != nil {
			t.Fatalf("WrapDEK: %v", err)
		}
		if keyID == "" {
			t.Error("WrapDEK returned no key identifier; rotation could not be tracked")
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
	})

	t.Run("AlteredWrappedKeyIsRefused", func(t *testing.T) {
		p := newProvider(t)
		dek := []byte("0123456789abcdef0123456789abcdef")

		wrapped, keyID, err := p.WrapDEK(t.Context(), dek)
		if err != nil {
			t.Fatalf("WrapDEK: %v", err)
		}

		// Every byte, because a provider that authenticates only part of the value is
		// as good as one that authenticates none of it.
		for i := range wrapped {
			damaged := append([]byte(nil), wrapped...)
			damaged[i] ^= 0x01

			got, err := p.UnwrapDEK(t.Context(), damaged, keyID)
			if err == nil {
				t.Fatalf("byte %d altered and UnwrapDEK still returned a key (%x); "+
					"a provider must authenticate the wrapped key rather than return a silently wrong one", i, got)
			}
		}
	})

	t.Run("EachWrapProducesADistinctValue", func(t *testing.T) {
		p := newProvider(t)
		dek := []byte("0123456789abcdef0123456789abcdef")

		first, _, err := p.WrapDEK(t.Context(), dek)
		if err != nil {
			t.Fatalf("WrapDEK: %v", err)
		}
		second, _, err := p.WrapDEK(t.Context(), dek)
		if err != nil {
			t.Fatalf("WrapDEK: %v", err)
		}
		if bytes.Equal(first, second) {
			t.Error("wrapping the same key twice produced identical output; the nonce is not fresh")
		}
	})

	t.Run("HealthReportsAvailability", func(t *testing.T) {
		p := newProvider(t)
		if err := p.Health(context.Background()); err != nil {
			t.Errorf("Health on a working provider returned %v", err)
		}
	})
}
