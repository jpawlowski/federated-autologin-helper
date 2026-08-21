package secrets

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned when a reference names nothing. It is distinct from a
// transport failure on purpose: a missing secret is a configuration problem the
// administrator must see, while an unreachable backend is an availability problem that
// must not be reported as "this credential does not exist".
var ErrNotFound = errors.New("secrets: not found")

// SecretStore decides where secret material lives. Implementations must be safe for
// concurrent use.
//
// This interface is deliberately narrow, and deliberately separate from KeyProvider:
// they answer different questions, and merging them would rule out the most useful
// combination — ciphertext held locally while the key stays inside a KMS. See ADR 0002.
type SecretStore interface {
	// Put stores plaintext and reports the reference under which it can be read back.
	// The returned reference may differ from the one supplied — a store is free to
	// allocate its own identifier — so callers must persist what they get back.
	Put(ctx context.Context, ref Ref, plaintext []byte) (Ref, error)

	// Get retrieves plaintext. It returns ErrNotFound if the reference names nothing.
	//
	// The result is secret material: callers must not log it, must not persist it
	// outside a store, and should discard it as soon as it has been used.
	Get(ctx context.Context, ref Ref) ([]byte, error)

	// Delete removes a secret. Deleting something that is already gone is not an
	// error, so that cleanup is idempotent.
	Delete(ctx context.Context, ref Ref) error

	// Health reports whether the store can currently serve requests. It feeds /readyz
	// and the metrics, and must not be optimistic.
	Health(ctx context.Context) error
}

// DiscoveredItem is an entry a password manager vault offers to FALH. It carries only
// metadata — never the secret values — because discovery runs periodically and in bulk,
// and pulling secrets during it would multiply the exposure for no benefit.
type DiscoveredItem struct {
	ExternalID string
	Title      string
	Tags       []string

	// Proposed values read from the vault entry. They are proposals, not settings:
	// they take effect only once an administrator approves them, and a later change to
	// them requires re-approval. Otherwise anyone able to edit the shared vault could
	// grant themselves access to any group. See ADR 0013.
	ProposedHost    string
	ProposedGroup   string
	ProposedProfile string

	HasTOTP    bool
	ModifiedAt time.Time
}

// DiscoverableStore is implemented by stores that can enumerate what they hold —
// currently the password manager backends. It is optional: the enterprise vaults are
// addressed by reference only.
type DiscoverableStore interface {
	SecretStore

	// List returns the entries carrying the FALH tag. Implementations must not return
	// secret values.
	List(ctx context.Context) ([]DiscoveredItem, error)
}
