// Package logging configures the structured logger.
//
// One rule governs everything here: a secret never reaches a log. Not at debug level,
// not inside an error wrapping a failed decryption, not "temporarily". When a value
// needs investigating, log its length or a digest prefix.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// New builds a logger from the configured level and format.
func New(out io.Writer, level, format string) (*slog.Logger, error) {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("logging: unknown level %q", level)
	}

	opts := &slog.HandlerOptions{Level: lvl}

	switch strings.ToLower(format) {
	case "json":
		return slog.New(slog.NewJSONHandler(out, opts)), nil
	case "text":
		return slog.New(slog.NewTextHandler(out, opts)), nil
	default:
		return nil, fmt.Errorf("logging: unknown format %q", format)
	}
}

// Redacted wraps a value that must never appear in a log. Passing the wrapper instead of
// the value turns "someone logged a password" from a review question into a type the
// compiler helps with.
type Redacted struct{ length int }

// Redact reports the length of a secret without exposing it.
func Redact(secret []byte) Redacted { return Redacted{length: len(secret)} }

// LogValue implements slog.LogValuer.
func (r Redacted) LogValue() slog.Value {
	return slog.GroupValue(slog.String("value", "[redacted]"), slog.Int("length", r.length))
}

// String keeps the value out of %s and %v formatting too, since those bypass slog.
func (r Redacted) String() string { return "[redacted]" }
