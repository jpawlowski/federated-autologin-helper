package httpx_test

import (
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
	"github.com/jpawlowski/federated-autologin-helper/internal/httpx"
)

func TestRateLimiter_AllowsUpToCapacityThenRefuses(t *testing.T) {
	t.Parallel()

	c := clock.NewFixed(time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC))
	l := httpx.NewRateLimiter(c, 3, time.Second, 0)

	for i := range 3 {
		if allowed, _ := l.Allow("alice"); !allowed {
			t.Fatalf("request %d was refused within capacity", i+1)
		}
	}
	if allowed, _ := l.Allow("alice"); allowed {
		t.Fatal("a request past capacity was allowed")
	}
}

func TestRateLimiter_RefillsOverTime(t *testing.T) {
	t.Parallel()

	c := clock.NewFixed(time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC))
	l := httpx.NewRateLimiter(c, 2, time.Second, 0)

	l.Allow("alice")
	l.Allow("alice")
	if allowed, _ := l.Allow("alice"); allowed {
		t.Fatal("the bucket did not empty")
	}

	c.Advance(time.Second)
	if allowed, _ := l.Allow("alice"); !allowed {
		t.Error("the bucket did not refill after the interval")
	}
}

// One key exhausting its budget must not affect anyone else.
func TestRateLimiter_KeysAreIndependent(t *testing.T) {
	t.Parallel()

	c := clock.NewFixed(time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC))
	l := httpx.NewRateLimiter(c, 1, time.Minute, 0)

	l.Allow("alice")
	if allowed, _ := l.Allow("alice"); allowed {
		t.Fatal("alice was not limited")
	}
	if allowed, _ := l.Allow("bob"); !allowed {
		t.Error("bob was limited by alice's usage")
	}
}

// Being refused once is routine. Being refused repeatedly is worth recording, and the
// alert must fire once rather than on every subsequent attempt.
func TestRateLimiter_AlertsOnceAtTheThreshold(t *testing.T) {
	t.Parallel()

	c := clock.NewFixed(time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC))
	l := httpx.NewRateLimiter(c, 1, time.Hour, 3)

	l.Allow("alice")

	alerts := 0
	for range 10 {
		if _, alert := l.Allow("alice"); alert {
			alerts++
		}
	}
	if alerts != 1 {
		t.Errorf("the threshold alerted %d times, want exactly 1", alerts)
	}
}

func TestRateLimiter_SweepDiscardsIdleBuckets(t *testing.T) {
	t.Parallel()

	c := clock.NewFixed(time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC))
	l := httpx.NewRateLimiter(c, 1, time.Second, 0)

	l.Allow("alice")
	if allowed, _ := l.Allow("alice"); allowed {
		t.Fatal("alice was not limited")
	}

	c.Advance(time.Hour)
	l.Sweep()

	// A swept bucket starts fresh, which is the same outcome a full refill would give.
	if allowed, _ := l.Allow("alice"); !allowed {
		t.Error("a swept bucket did not start fresh")
	}
}
