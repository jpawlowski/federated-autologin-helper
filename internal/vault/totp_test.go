package vault_test

import (
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

// RFC 6238 test vectors. The reference secret is the ASCII string "12345678901234567890",
// which is GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ in base32.
func TestComputeTOTP_MatchesTheRFCVectors(t *testing.T) {
	t.Parallel()

	const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

	for _, tc := range []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	} {
		got, err := vault.ComputeTOTP(seed, time.Unix(tc.unix, 0).UTC())
		if err != nil {
			t.Fatalf("ComputeTOTP at %d: %v", tc.unix, err)
		}
		if got.Value != tc.want {
			t.Errorf("at %d got %q, want %q", tc.unix, got.Value, tc.want)
		}
	}
}

// The extension decides whether to submit now or wait for the next step. Sending a code
// with two seconds left produces a failed sign-in that looks exactly like a wrong
// password, and would pause a perfectly good credential.
func TestComputeTOTP_ReportsTimeLeftInTheStep(t *testing.T) {
	t.Parallel()

	const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

	// 1700000010 is exactly divisible by 30, so it is the first instant of a step.
	atStart, err := vault.ComputeTOTP(seed, time.Unix(1700000010, 0))
	if err != nil {
		t.Fatalf("ComputeTOTP: %v", err)
	}
	if atStart.ValidFor != 30*time.Second {
		t.Errorf("at the start of a step, ValidFor = %v, want 30s", atStart.ValidFor)
	}

	// Twenty-five seconds later only five remain — the point at which the extension
	// should wait for the next code rather than submit this one.
	nearEnd, err := vault.ComputeTOTP(seed, time.Unix(1700000035, 0))
	if err != nil {
		t.Fatalf("ComputeTOTP: %v", err)
	}
	if nearEnd.ValidFor != 5*time.Second {
		t.Errorf("near the end of a step, ValidFor = %v, want 5s", nearEnd.ValidFor)
	}

	// Both instants lie inside the same step, so the code is the same — which is what
	// makes the remaining time, rather than the code, the thing worth reporting.
	if atStart.Value != nearEnd.Value {
		t.Error("the code changed within a single step")
	}

	// The following step must produce a different code, or the window is measuring
	// something other than the step.
	nextStep, err := vault.ComputeTOTP(seed, time.Unix(1700000040, 0))
	if err != nil {
		t.Fatalf("ComputeTOTP: %v", err)
	}
	if nextStep.Value == atStart.Value {
		t.Error("the next step produced the same code")
	}
}

// Administrators paste what they have: spaces from a printed sheet, lower case from a
// setup page, or the whole otpauth URI behind a QR code.
func TestComputeTOTP_AcceptsTheFormsPeopleActuallyPaste(t *testing.T) {
	t.Parallel()

	const canonical = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	at := time.Unix(1111111111, 0)

	want, err := vault.ComputeTOTP(canonical, at)
	if err != nil {
		t.Fatalf("ComputeTOTP: %v", err)
	}

	for name, variant := range map[string]string{
		"lower case":   "gezdgnbvgy3tqojqgezdgnbvgy3tqojq",
		"with spaces":  "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",
		"with hyphens": "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
		"otpauth URI":  "otpauth://totp/App:user?secret=" + canonical + "&issuer=App",
		"padded":       "  " + canonical + "  ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := vault.ComputeTOTP(variant, at)
			if err != nil {
				t.Fatalf("ComputeTOTP(%s): %v", name, err)
			}
			if got.Value != want.Value {
				t.Errorf("%s produced %q, want %q", name, got.Value, want.Value)
			}
		})
	}
}

func TestComputeTOTP_RejectsAnEmptyOrUnusableSeed(t *testing.T) {
	t.Parallel()

	for _, seed := range []string{"", "   ", "not-base32-!!"} {
		if _, err := vault.ComputeTOTP(seed, time.Now()); err == nil {
			t.Errorf("ComputeTOTP(%q) returned no error", seed)
		}
	}
}
