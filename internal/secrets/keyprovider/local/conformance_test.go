package local_test

import (
	"crypto/rand"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/crypto"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/keyprovidertest"
	"github.com/jpawlowski/federated-autologin-helper/internal/secrets/keyprovider/local"
)

func TestConformance(t *testing.T) {
	keyprovidertest.RunConformance(t, func(t *testing.T) crypto.KeyProvider {
		key := make([]byte, local.KeySize)
		if _, err := rand.Read(key); err != nil {
			t.Fatalf("rand: %v", err)
		}
		p, err := local.NewFromKey(key)
		if err != nil {
			t.Fatalf("NewFromKey: %v", err)
		}
		return p
	})
}
