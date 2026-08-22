package httpx

import (
	"sync"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/clock"
)

// RateLimiter is a token bucket per key, held in memory.
//
// In memory is sufficient because FALH runs as a single instance by design (ADR 0004).
// If that ever changes, this is one of the pieces that has to move.
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	clock   clock.Clock

	capacity int
	refill   time.Duration

	// alertAt is the number of refusals for one key that is worth recording as a
	// security event. Rate limiting is routine; being rate limited repeatedly is not.
	alertAt int
}

type bucket struct {
	tokens     float64
	lastRefill time.Time
	refusals   int
}

// NewRateLimiter builds a limiter allowing capacity requests, refilling one token every
// refill interval.
func NewRateLimiter(c clock.Clock, capacity int, refill time.Duration, alertAt int) *RateLimiter {
	return &RateLimiter{
		buckets:  make(map[string]*bucket),
		clock:    c,
		capacity: capacity,
		refill:   refill,
		alertAt:  alertAt,
	}
}

// Allow reports whether a request for the key may proceed, and whether this refusal has
// crossed the threshold worth alerting on.
func (l *RateLimiter) Allow(key string) (allowed bool, shouldAlert bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.clock.Now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(l.capacity), lastRefill: now}
		l.buckets[key] = b
	}

	elapsed := now.Sub(b.lastRefill)
	if elapsed > 0 && l.refill > 0 {
		b.tokens += elapsed.Seconds() / l.refill.Seconds()
		if b.tokens > float64(l.capacity) {
			b.tokens = float64(l.capacity)
		}
		b.lastRefill = now
	}

	if b.tokens < 1 {
		b.refusals++
		return false, l.alertAt > 0 && b.refusals == l.alertAt
	}

	b.tokens--
	b.refusals = 0
	return true, false
}

// Sweep discards buckets that have been idle long enough to have refilled completely, so
// the map does not grow without bound.
func (l *RateLimiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()

	full := l.refill * time.Duration(l.capacity)
	cutoff := l.clock.Now().Add(-2 * full)

	for key, b := range l.buckets {
		if b.lastRefill.Before(cutoff) {
			delete(l.buckets, key)
		}
	}
}
