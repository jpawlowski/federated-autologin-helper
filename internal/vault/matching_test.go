package vault_test

import (
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/vault"
)

func TestMatchHost(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		pattern string
		host    string
		want    bool
	}{
		{"app.intern", "app.intern", true},
		{"app.intern", "APP.INTERN", true}, // host names are case insensitive
		{"*.intern", "app.intern", true},
		{"*.intern", "deep.app.intern", true},
		{"*.intern", "intern", false}, // the wildcard requires at least one label

		// The bypass this exists to prevent: a suffix match must not accept a host
		// that merely ends with the same characters.
		{"app.intern", "evil-app.intern", false},
		{"app.intern", "notapp.intern", false},
		{"*.intern", "evil.intern.example.com", false},
		{"app.intern", "app.intern.evil.com", false},
		{"app.intern", "app.internal", false},

		{"app.intern", "other.intern", false},
		{"", "app.intern", false},
		{"app.intern", "", false},
	} {
		t.Run(tc.pattern+"/"+tc.host, func(t *testing.T) {
			t.Parallel()
			if got := vault.MatchHost(tc.pattern, tc.host); got != tc.want {
				t.Errorf("MatchHost(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
			}
		})
	}
}

// When several patterns match, the most specific must win, or a broad wildcard would
// quietly shadow a deliberately narrow entry.
func TestSpecificity_ExactBeatsWildcardAndLongerBeatsShorter(t *testing.T) {
	t.Parallel()

	exact := vault.Specificity("app.intern")
	wildcard := vault.Specificity("*.intern")
	deeper := vault.Specificity("*.team.intern")

	if exact <= wildcard {
		t.Errorf("an exact host (%d) must outrank a wildcard (%d)", exact, wildcard)
	}
	if deeper <= wildcard {
		t.Errorf("a longer wildcard (%d) must outrank a shorter one (%d)", deeper, wildcard)
	}
}

// The extension enforces this itself rather than trusting the server: it is the user's
// agent, and a server that asked to act on every site should not be obeyed.
func TestValidatePattern_MustNot_AcceptOverlyBroadPatterns(t *testing.T) {
	t.Parallel()

	for name, pattern := range map[string]string{
		"everything":        "*",
		"bare wildcard dot": "*.",
		"public suffix":     "*.com",
		"country suffix":    "*.de",
		"two-level public":  "*.co.uk",
		"empty":             "",
		"scheme included":   "https://app.intern",
		"path included":     "app.intern/login",
		"port included":     "app.intern:8443",
		"regex attempt":     "^app\\.intern$",
		"wildcard inside":   "app.*.intern",
		"leading dot":       ".intern",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := vault.ValidatePattern(pattern); err == nil {
				t.Errorf("ValidatePattern(%q) accepted a pattern that is too broad or malformed", pattern)
			}
		})
	}
}

func TestValidatePattern_AcceptsReasonablePatterns(t *testing.T) {
	t.Parallel()

	for _, pattern := range []string{
		"app.intern",
		"*.intern",
		"*.team.example.com",
		"legacy-app.example.com",
		"host.local",
	} {
		if err := vault.ValidatePattern(pattern); err != nil {
			t.Errorf("ValidatePattern(%q) = %v, want nil", pattern, err)
		}
	}
}
