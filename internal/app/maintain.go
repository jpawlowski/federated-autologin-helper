package app

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/privacy"
)

// vacuumPages bounds how much space one run returns to the filesystem. Bounded so the
// nightly job stays short rather than holding the database for a full rewrite.
const vacuumPages = 2000

// Maintain runs retention, the sweeps and the vacuum once.
//
// The order matters: retention and the sweeps free pages, and the incremental vacuum
// afterwards is what actually returns them. Without it a delete only moves pages to the
// free list and the file never shrinks — the failure that is discovered months later.
func (a *App) Maintain(ctx context.Context, dryRun bool, out io.Writer) error {
	maintainer := privacy.NewMaintainer(a.DB.DB, a.Source.Clock, privacy.Policy{
		SecurityDays:    a.Config.RetentionSecurityDays,
		AccessDays:      a.Config.RetentionAccessDays,
		OperationalDays: a.Config.RetentionOperationalDays,
		RollupDays:      a.Config.RetentionRollupDays,
		InactivityDays:  a.Config.UserInactivityDays,
		MaxSizeBytes:    int64(a.Config.DatabaseMaxSizeMB) * 1024 * 1024,
	})

	before, err := a.databaseSize(ctx)
	if err != nil {
		return err
	}

	result, err := maintainer.Run(ctx, dryRun)
	if err != nil {
		return err
	}

	// An attempt whose outcome never arrived is written down as unknown rather than left
	// open: the server released a secret and does not know what followed.
	if !dryRun {
		if closed, err := a.Recorder.CloseStaleAttempts(ctx, 10*time.Minute); err == nil {
			result.StaleAttemptsClosed = closed
		}

		if swept, err := a.Sessions.Sweep(ctx); err == nil {
			result.SessionsSwept += swept
		}
		if swept, err := a.ExtSessions.Sweep(ctx); err == nil {
			result.SessionsSwept += swept
		}
		result.SessionsSwept += int64(a.SweepProxySessions())

		// An enrollment target is a record of where somebody was sent. It is useless after
		// twenty minutes and should not outlive its purpose by longer than the sweep.
		if a.Enrol != nil {
			if swept, err := a.Enrol.Sweep(ctx); err == nil {
				result.SessionsSwept += swept
			}
		}

		// Orphaned ciphertext is dead weight and needless exposure.
		if a.SQLiteStore != nil {
			if orphans, err := a.SQLiteStore.GarbageCollect(ctx, false); err == nil {
				result.OrphanBlobsRemoved = int64(len(orphans))
			}
		}

		if err := a.DB.IncrementalVacuum(ctx, vacuumPages); err != nil {
			a.Logger.Warn("could not reclaim free pages", "error", err)
		} else {
			result.PagesReclaimed = true
		}
		if err := a.DB.Checkpoint(ctx); err != nil {
			a.Logger.Warn("could not checkpoint the write-ahead log", "error", err)
		}
	}

	after, err := a.databaseSize(ctx)
	if err != nil {
		return err
	}

	report(out, result, before, after, dryRun)
	return nil
}

func (a *App) databaseSize(ctx context.Context) (int64, error) {
	var pageCount, pageSize int64
	if err := a.DB.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil {
		return 0, fmt.Errorf("reading the page count: %w", err)
	}
	if err := a.DB.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("reading the page size: %w", err)
	}
	return pageCount * pageSize, nil
}

func report(out io.Writer, r *privacy.Result, before, after int64, dryRun bool) {
	verb := "removed"
	if dryRun {
		verb = "would remove"
		fmt.Fprintln(out, "dry run: nothing was changed")
	}

	fmt.Fprintf(out, "%s %d security, %d access and %d operational event(s)\n",
		verb, r.SecurityEventsRemoved, r.AccessEventsRemoved, r.OperationalEventsRemoved)
	fmt.Fprintf(out, "%s %d attempt(s), %d rollup(s), %d locator statistic(s)\n",
		verb, r.AttemptsRemoved, r.RollupsRemoved, r.LocatorStatsRemoved)
	fmt.Fprintf(out, "%s %d inactive principal(s)\n", verb, r.PrincipalsRemoved)

	if r.SizeTrimmed > 0 {
		fmt.Fprintf(out, "trimmed %d further event(s) to stay under the size ceiling; security events were not touched\n",
			r.SizeTrimmed)
	}
	if !dryRun {
		fmt.Fprintf(out, "swept %d expired session(s), %d orphaned secret blob(s), closed %d attempt(s) with no reported outcome\n",
			r.SessionsSwept, r.OrphanBlobsRemoved, r.StaleAttemptsClosed)
		fmt.Fprintf(out, "database %.1f MB -> %.1f MB\n",
			float64(before)/(1024*1024), float64(after)/(1024*1024))
		if !r.PagesReclaimed {
			fmt.Fprintln(out, "note: free pages were not reclaimed, so the file will not have shrunk")
		}
	}
}

// StartMaintenance runs the job nightly until the context is cancelled.
//
// The start time is jittered so a fleet of deployments does not all begin at the same
// instant, and a run that is still going when the next is due is skipped rather than
// queued — a retention pass on a large database can outlast a day, and stacking them up
// would make a slow deployment slower.
func (a *App) StartMaintenance(ctx context.Context) {
	// Buffered with one slot: holding it is what marks a run as in progress. A select
	// on it skips rather than waits, which is the behaviour wanted here.
	slot := make(chan struct{}, 1)

	go func() {
		// A random offset within the hour, drawn once per process. Ordinary randomness
		// is right for jitter: nothing here is a secret.
		initial := time.Duration(rand.IntN(3600)) * time.Second //nolint:gosec // jitter, not a secret
		timer := time.NewTimer(initial)
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				timer.Reset(24 * time.Hour)

				select {
				case slot <- struct{}{}:
				default:
					a.Logger.Warn("skipping maintenance: the previous run has not finished")
					continue
				}

				// In its own goroutine, so a long run does not delay the next tick
				// past its schedule.
				go func() {
					defer func() { <-slot }()
					if err := a.Maintain(ctx, false, io.Discard); err != nil {
						a.Logger.Error("maintenance failed", "error", err)
					}
				}()
			}
		}
	}()
}
