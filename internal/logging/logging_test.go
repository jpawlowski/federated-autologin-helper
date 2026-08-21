package logging_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/logging"
)

func TestNew_RejectsUnknownLevelOrFormat(t *testing.T) {
	t.Parallel()

	if _, err := logging.New(&bytes.Buffer{}, "chatty", "json"); err == nil {
		t.Error("New accepted an unknown level")
	}
	if _, err := logging.New(&bytes.Buffer{}, "info", "yaml"); err == nil {
		t.Error("New accepted an unknown format")
	}
}

func TestRedacted_MustNot_RevealTheValue(t *testing.T) {
	t.Parallel()

	const secret = "correct horse battery staple"

	var buf bytes.Buffer
	logger, err := logging.New(&buf, "info", "json")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	logger.Info("handled credential", slog.Any("password", logging.Redact([]byte(secret))))

	if strings.Contains(buf.String(), secret) {
		t.Fatalf("the secret reached the log output:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "redacted") {
		t.Errorf("the log entry does not mark the value as redacted:\n%s", buf.String())
	}
	// The length is useful for debugging and reveals little on its own.
	if !strings.Contains(buf.String(), "28") {
		t.Errorf("the log entry does not carry the length:\n%s", buf.String())
	}
}

// slog is not the only way a value reaches output. Formatting must be safe too.
func TestRedacted_MustNot_RevealTheValueWhenFormatted(t *testing.T) {
	t.Parallel()

	r := logging.Redact([]byte("correct horse battery staple"))
	for _, got := range []string{fmt.Sprintf("%v", r), fmt.Sprintf("%s", r), fmt.Sprint(r)} {
		if strings.Contains(got, "correct horse") {
			t.Errorf("formatting revealed the value: %q", got)
		}
	}
}
