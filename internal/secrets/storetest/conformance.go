// Package storetest holds the conformance suite that every SecretStore implementation
// must pass.
//
// The suite exists before the first external driver does, so each new driver is written
// against tests that already exist. Do not write a parallel test suite for a driver:
// extend this one, and every other driver inherits the coverage.
package storetest

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

// Factory builds a store for one test, with whatever cleanup it needs registered on t.
type Factory func(t *testing.T) secrets.SecretStore

// RefFor builds a reference the store under test understands. Backends differ in what a
// path may look like — Azure Key Vault allows only letters, digits and hyphens, for
// instance — so the driver supplies this rather than the suite guessing.
type RefFor func(name, field string) secrets.Ref

// RunConformance exercises the behaviour every store must share.
func RunConformance(t *testing.T, newStore Factory, refFor RefFor) {
	t.Helper()

	t.Run("PutThenGetReturnsWhatWasStored", func(t *testing.T) {
		store := newStore(t)
		want := []byte("correct horse battery staple")

		ref, err := store.Put(t.Context(), refFor("round-trip", "password"), want)
		if err != nil {
			t.Fatalf("Put: %v", err)
		}
		if ref.IsZero() {
			t.Fatal("Put returned an empty reference; callers persist what they get back")
		}

		got, err := store.Get(t.Context(), ref)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("Get returned %q, want %q", got, want)
		}
	})

	t.Run("GetReportsNotFoundForAnUnknownReference", func(t *testing.T) {
		store := newStore(t)

		_, err := store.Get(t.Context(), refFor("never-stored", "password"))
		if !errors.Is(err, secrets.ErrNotFound) {
			// Reporting a missing secret as a transport failure would hide a
			// configuration mistake behind an availability alert.
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})

	t.Run("PutOverwritesAnExistingValue", func(t *testing.T) {
		store := newStore(t)

		first, err := store.Put(t.Context(), refFor("overwrite", "password"), []byte("old"))
		if err != nil {
			t.Fatalf("first Put: %v", err)
		}
		second, err := store.Put(t.Context(), first, []byte("new"))
		if err != nil {
			t.Fatalf("second Put: %v", err)
		}

		got, err := store.Get(t.Context(), second)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if string(got) != "new" {
			t.Errorf("after overwrite Get returned %q, want %q", got, "new")
		}
	})

	t.Run("DeleteRemovesTheSecret", func(t *testing.T) {
		store := newStore(t)

		ref, err := store.Put(t.Context(), refFor("to-delete", "password"), []byte("secret"))
		if err != nil {
			t.Fatalf("Put: %v", err)
		}
		if err := store.Delete(t.Context(), ref); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := store.Get(t.Context(), ref); !errors.Is(err, secrets.ErrNotFound) {
			t.Errorf("after Delete, Get returned %v, want ErrNotFound", err)
		}
	})

	t.Run("DeleteIsIdempotent", func(t *testing.T) {
		store := newStore(t)

		// Cleanup paths run repeatedly and after partial failures. A second delete
		// must not turn a completed cleanup into an error.
		if err := store.Delete(t.Context(), refFor("never-stored", "password")); err != nil {
			t.Errorf("deleting something absent returned %v, want nil", err)
		}
	})

	t.Run("FieldsAreStoredIndependently", func(t *testing.T) {
		store := newStore(t)

		password, err := store.Put(t.Context(), refFor("multi-field", "password"), []byte("pw"))
		if err != nil {
			t.Fatalf("Put password: %v", err)
		}
		seed, err := store.Put(t.Context(), refFor("multi-field", "totp_seed"), []byte("seed"))
		if err != nil {
			t.Fatalf("Put totp_seed: %v", err)
		}

		got, err := store.Get(t.Context(), password)
		if err != nil {
			t.Fatalf("Get password: %v", err)
		}
		if string(got) != "pw" {
			t.Errorf("password field returned %q; the two fields are not independent", got)
		}
		if err := store.Delete(t.Context(), seed); err != nil {
			t.Fatalf("Delete totp_seed: %v", err)
		}
		if _, err := store.Get(t.Context(), password); err != nil {
			t.Errorf("deleting one field affected another: %v", err)
		}
	})

	t.Run("ConcurrentAccessIsSafe", func(t *testing.T) {
		store := newStore(t)

		const workers = 16
		var wg sync.WaitGroup
		errs := make(chan error, workers*2)

		for i := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ref, err := store.Put(t.Context(), refFor("concurrent-"+string(rune('a'+i)), "password"), []byte("value"))
				if err != nil {
					errs <- err
					return
				}
				if _, err := store.Get(t.Context(), ref); err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)

		for err := range errs {
			t.Errorf("concurrent access: %v", err)
		}
	})

	t.Run("HealthReportsAvailability", func(t *testing.T) {
		store := newStore(t)
		if err := store.Health(context.Background()); err != nil {
			t.Errorf("Health on a working store returned %v", err)
		}
	})
}
