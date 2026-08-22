package i18n_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/i18n"
)

func TestLoad_HasTheSourceLanguage(t *testing.T) {
	t.Parallel()

	c, err := i18n.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.Keys()) == 0 {
		t.Fatal("the source language has no strings")
	}
}

// A missing translation must be visible, not silently blank. A blank label in a
// production interface is worse than an obviously untranslated key.
func TestT_FallsBackVisibly(t *testing.T) {
	t.Parallel()

	c, err := i18n.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got := c.T("en", "nav.dashboard"); got == "" || got == "nav.dashboard" {
		t.Errorf("a defined key resolved to %q", got)
	}
	if got := c.T("en", "no.such.key"); got != "no.such.key" {
		t.Errorf("an undefined key resolved to %q, want the key itself", got)
	}
	if got := c.T("xx", "nav.dashboard"); got != c.T("en", "nav.dashboard") {
		t.Errorf("an unknown language did not fall back to the source language")
	}
}

func TestNegotiate(t *testing.T) {
	t.Parallel()

	c, err := i18n.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	for header, want := range map[string]string{
		"en":                      "en",
		"en-GB,en;q=0.9":          "en",
		"de-DE,de;q=0.9,en;q=0.8": "en", // German is not shipped yet
		"":                        "en",
		"xx":                      "en",
	} {
		if got := c.Negotiate(header); got != want {
			t.Errorf("Negotiate(%q) = %q, want %q", header, got, want)
		}
	}
}

// With only one language shipped, pseudo-localisation is the only way to see whether the
// interface is genuinely translatable: leftovers stand out, and labels that a longer
// translation would clip become visible before any real translation exists.
func TestPseudo_LengthensAndMarksTheString(t *testing.T) {
	t.Parallel()

	c, err := i18n.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	source := c.T("en", "nav.credentials")
	pseudo := c.Pseudo("nav.credentials")

	if !strings.Contains(pseudo, source) {
		t.Errorf("the pseudo string %q does not contain the source %q", pseudo, source)
	}
	if len([]rune(pseudo)) <= len([]rune(source)) {
		t.Error("the pseudo string is not longer than the source; clipping would not show up")
	}
}

// A literal in a template is a string that will never be translated, and it is invisible
// until someone tries to add a language.
func TestTemplates_MustNot_ContainUntranslatedText(t *testing.T) {
	t.Parallel()

	c, err := i18n.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	known := make(map[string]bool)
	for _, k := range c.Keys() {
		known[k] = true
	}

	dir := filepath.Join("..", "..", "web", "templates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading templates: %v", err)
	}

	keyPattern := regexp.MustCompile(`\{\{T \$?\.Lang "([^"]+)"\}\}`)
	var unknown []string

	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".html") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("reading %s: %v", entry.Name(), err)
		}
		for _, match := range keyPattern.FindAllStringSubmatch(string(raw), -1) {
			if !known[match[1]] {
				unknown = append(unknown, entry.Name()+": "+match[1])
			}
		}
	}

	if len(unknown) > 0 {
		sort.Strings(unknown)
		t.Errorf("templates reference keys that are not defined:\n  %s", strings.Join(unknown, "\n  "))
	}
}
