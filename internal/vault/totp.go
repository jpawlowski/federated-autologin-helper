package vault

import (
	"fmt"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TOTPPeriod is the standard step length.
const TOTPPeriod = 30 * time.Second

// Code is a computed one-time code and how long it remains usable.
type Code struct {
	Value string

	// ValidFor is the time left in the current step. The extension uses it to decide
	// whether to submit now or wait: sending a code with two seconds left produces a
	// failed sign-in that looks like a wrong password.
	ValidFor time.Duration
}

// ComputeTOTP derives the current code from a seed.
//
// The seed exists in memory for the duration of this call and is never sent anywhere.
// That is the one property that survives the residual risk of password vaulting: an
// attacker who reads a released password still does not hold the second factor's seed.
func ComputeTOTP(seed string, now time.Time) (Code, error) {
	seed = normaliseSeed(seed)
	if seed == "" {
		return Code{}, fmt.Errorf("vault: the TOTP seed is empty")
	}

	value, err := totp.GenerateCodeCustom(seed, now, totp.ValidateOpts{
		Period:    uint(TOTPPeriod / time.Second),
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		return Code{}, fmt.Errorf("vault: computing the one-time code: %w", err)
	}

	elapsed := time.Duration(now.Unix()%int64(TOTPPeriod/time.Second)) * time.Second
	return Code{Value: value, ValidFor: TOTPPeriod - elapsed}, nil
}

// normaliseSeed accepts what administrators actually paste: base32 with or without
// padding, in any case, with spaces, or a whole otpauth:// URI copied from a QR code.
func normaliseSeed(seed string) string {
	seed = strings.TrimSpace(seed)

	if strings.HasPrefix(strings.ToLower(seed), "otpauth://") {
		if key, err := otp.NewKeyFromURL(seed); err == nil {
			return key.Secret()
		}
	}

	seed = strings.ReplaceAll(seed, " ", "")
	seed = strings.ReplaceAll(seed, "-", "")
	return strings.ToUpper(seed)
}
