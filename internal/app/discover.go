package app

import (
	"context"
	"math/rand/v2"
	"time"
)

// StartDiscovery polls the configured password manager for entries carrying the FALH tag.
//
// Only the mapping is reconciled; no secret is read. Nothing found here takes effect until
// an administrator approves it, which is what keeps the entitlement decision inside the
// role model rather than in a text field in a shared vault.
func (a *App) StartDiscovery(ctx context.Context) {
	if a.Discoverable == nil || a.Discovery == nil {
		return
	}

	go func() {
		// A short jittered delay before the first pass, so a restart does not hit the
		// vault at the same instant as everything else coming up with it.
		// Ordinary randomness is right for jitter: nothing here is a secret.
		timer := time.NewTimer(time.Duration(rand.IntN(60)) * time.Second) //nolint:gosec // jitter, not a secret
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				timer.Reset(a.Config.DiscoveryInterval)
				a.discoverOnce(ctx)
			}
		}
	}()
}

func (a *App) discoverOnce(ctx context.Context) {
	found, err := a.Discoverable.List(ctx)
	if err != nil {
		a.Logger.Warn("could not list the password manager vault", "error", err)
		return
	}

	result, err := a.Discovery.Reconcile(ctx, found)
	if err != nil {
		a.Logger.Error("reconciling discovered entries failed", "error", err)
		return
	}

	if result.New > 0 || result.ChangePending > 0 || result.Stale > 0 {
		a.Logger.Info("password manager vault reconciled",
			"new", result.New,
			"awaiting_approval_after_change", result.ChangePending,
			"gone", result.Stale,
			"unchanged", result.Unchanged)
	}

	// Worth saying out loud: an entitlement edit in the shared vault is exactly the case
	// this integration is built to stop taking effect on its own.
	if result.ChangePending > 0 {
		a.Logger.Warn("entries changed who may use them and are waiting for approval",
			"count", result.ChangePending)
	}
}
