package clock

import (
	"testing"
	"time"
)

func TestFixed_StaysPutUntilMoved(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC)
	c := NewFixed(start)

	if got := c.Now(); !got.Equal(start) {
		t.Fatalf("Now() = %v, want %v", got, start)
	}

	c.Advance(90 * time.Second)
	want := start.Add(90 * time.Second)
	if got := c.Now(); !got.Equal(want) {
		t.Errorf("after Advance, Now() = %v, want %v", got, want)
	}
}

func TestSystem_ProvidesBothSources(t *testing.T) {
	t.Parallel()

	s := System()
	if s.Clock == nil || s.Rand == nil {
		t.Fatal("System() must provide both a clock and a randomness source")
	}

	buf := make([]byte, 16)
	if _, err := s.Rand.Read(buf); err != nil {
		t.Fatalf("reading randomness: %v", err)
	}
}
