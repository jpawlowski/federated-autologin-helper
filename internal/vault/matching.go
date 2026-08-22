// Package vault decides who may have which credential, and computes one-time codes.
//
// Despite the name it stores nothing: see internal/secrets for storage. What lives here is
// the entitlement rule and the TOTP calculation, both of which run in memory only.
package vault

import (
	"fmt"
	"strings"
)

// MatchHost reports whether a host is covered by a pattern.
//
// Two forms are supported and no others: an exact host name, and a single leading
// wildcard label such as *.intern. There is deliberately no regular expression on the
// host — a mistake there is an authorization mistake, and the expressiveness buys
// nothing that a second entry would not.
//
// The comparison is label-wise rather than by string suffix. A string suffix would
// accept evil-app.intern for the pattern app.intern, which is exactly the bypass this
// has to prevent.
func MatchHost(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))

	if pattern == "" || host == "" {
		return false
	}

	if suffix, found := strings.CutPrefix(pattern, "*."); found {
		if suffix == "" {
			return false
		}
		// The wildcard stands for at least one label, so the suffix alone does not
		// match: *.intern covers app.intern but not intern itself.
		return strings.HasSuffix(host, "."+suffix) && len(host) > len(suffix)+1
	}

	return host == pattern
}

// Specificity ranks a pattern so the most specific match wins when several apply.
// Without this a broad wildcard could quietly shadow a deliberately narrow entry.
func Specificity(pattern string) int {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	labels := strings.Count(pattern, ".") + 1

	if strings.HasPrefix(pattern, "*.") {
		// A wildcard is always less specific than any exact host, however deep.
		return labels
	}
	return 1000 + labels
}

// publicSuffixes is a deliberately short list of the endings that must never be
// wildcarded. It is not the full public suffix list: FALH only needs to refuse the
// obviously catastrophic cases, and a pattern like *.co.uk is refused by the label count
// rule anyway.
var publicSuffixes = map[string]bool{
	"com": true, "org": true, "net": true, "edu": true, "gov": true, "int": true,
	"mil": true, "de": true, "uk": true, "fr": true, "nl": true, "eu": true,
	"io": true, "co": true, "ch": true, "at": true, "us": true, "info": true,
}

// ValidatePattern rejects patterns that are malformed or too broad.
//
// This runs on the server, and the extension applies the same rule to the policy it
// receives. That duplication is intentional: the extension is the user's agent, and a
// server asking it to act on every site on the internet should not be obeyed simply
// because it asked.
func ValidatePattern(pattern string) error {
	pattern = strings.ToLower(strings.TrimSpace(pattern))

	switch {
	case pattern == "":
		return fmt.Errorf("vault: the host pattern is empty")
	case pattern == "*" || pattern == "*.":
		return fmt.Errorf("vault: %q would match every site; use a specific host or a suffix from your own domain downwards", pattern)
	case strings.Contains(pattern, "/"):
		return fmt.Errorf("vault: %q contains a path; give a host name only", pattern)
	case strings.Contains(pattern, ":"):
		return fmt.Errorf("vault: %q contains a port or scheme; give a host name only", pattern)
	case strings.HasPrefix(pattern, "."):
		return fmt.Errorf("vault: %q starts with a dot; write *.example.com to match subdomains", pattern)
	case strings.ContainsAny(pattern, "^$\\[]()+?|"):
		return fmt.Errorf("vault: %q looks like a regular expression; only exact hosts and a leading *. are supported", pattern)
	}

	body := pattern
	wildcard := false
	if suffix, found := strings.CutPrefix(pattern, "*."); found {
		body, wildcard = suffix, true
	}
	if strings.Contains(body, "*") {
		return fmt.Errorf("vault: %q has a wildcard somewhere other than the leading label", pattern)
	}

	labels := strings.Split(body, ".")
	for _, label := range labels {
		if label == "" {
			return fmt.Errorf("vault: %q has an empty label", pattern)
		}
	}

	if wildcard {
		// The rule is not "how many labels" but "is this a public suffix". A single
		// internal label such as *.intern or *.local is entirely normal in a private
		// network; *.com would hand the extension most of the internet.
		//
		// Every label being a public suffix catches *.co.uk as well.
		allPublic := true
		for _, label := range labels {
			if !publicSuffixes[label] {
				allPublic = false
				break
			}
		}
		if allPublic {
			return fmt.Errorf(
				"vault: %q covers a whole public suffix; use a pattern within your own domain, such as *.example.com or *.intern",
				pattern)
		}
	} else if len(labels) < 2 {
		return fmt.Errorf("vault: %q is not a host name", pattern)
	}

	return nil
}
