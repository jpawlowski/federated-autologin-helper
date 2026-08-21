// Package clock provides the injectable time and randomness sources used throughout
// FALH.
//
// Nothing outside this package calls time.Now or reads entropy directly. TOTP windows,
// session expiry, retention cut-offs, rate limits and typing jitter are all time
// dependent, and none of them is testable if the clock is implicit. The same applies to
// randomness: nonces, session identifiers and key material must be deterministic under
// test without weakening production.
package clock

import (
	"crypto/rand"
	"io"
	"sync"
	"time"
)

// Clock reports the current time.
type Clock interface {
	Now() time.Time
}

// Source bundles the two ambient dependencies so they travel together. Passing one
// without the other is almost always a mistake.
type Source struct {
	Clock Clock
	Rand  io.Reader
}

// System returns the production source: the real clock and the operating system's
// cryptographic randomness.
func System() Source {
	return Source{Clock: systemClock{}, Rand: rand.Reader}
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// Fixed is a Clock that stays where it is put. Safe for concurrent use.
type Fixed struct {
	mu  sync.Mutex
	now time.Time
}

// NewFixed returns a Fixed clock reading t.
func NewFixed(t time.Time) *Fixed { return &Fixed{now: t} }

// Now reports the current value.
func (f *Fixed) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// Advance moves the clock forward by d.
func (f *Fixed) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

// Set moves the clock to t.
func (f *Fixed) Set(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = t
}
