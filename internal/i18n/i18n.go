// Package i18n resolves user-facing strings.
//
// English is the source language and the only one shipped today. The machinery exists
// from the start because retrofitting it means finding every hard-coded string in every
// template, which is far more work than doing it now. A test verifies that no template
// contains a literal that should have been a key.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed locales/*.json
var localeFS embed.FS

// DefaultLang is the source language.
const DefaultLang = "en"

// Catalogue holds the loaded translations.
type Catalogue struct {
	mu      sync.RWMutex
	strings map[string]map[string]string
}

// Load reads every embedded locale.
func Load() (*Catalogue, error) {
	entries, err := localeFS.ReadDir("locales")
	if err != nil {
		return nil, fmt.Errorf("i18n: reading locales: %w", err)
	}

	c := &Catalogue{strings: make(map[string]map[string]string)}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := localeFS.ReadFile("locales/" + entry.Name())
		if err != nil {
			return nil, fmt.Errorf("i18n: reading %s: %w", entry.Name(), err)
		}
		var table map[string]string
		if err := json.Unmarshal(raw, &table); err != nil {
			return nil, fmt.Errorf("i18n: parsing %s: %w", entry.Name(), err)
		}
		c.strings[strings.TrimSuffix(entry.Name(), ".json")] = table
	}

	if _, ok := c.strings[DefaultLang]; !ok {
		return nil, fmt.Errorf("i18n: the source language %q is missing", DefaultLang)
	}
	return c, nil
}

// T resolves a key, falling back to the source language and finally to the key itself.
//
// Returning the key rather than an empty string is deliberate: a missing translation
// should be visible in the interface, not silently blank.
func (c *Catalogue) T(lang, key string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if table, ok := c.strings[lang]; ok {
		if v, ok := table[key]; ok {
			return v
		}
	}
	if v, ok := c.strings[DefaultLang][key]; ok {
		return v
	}
	return key
}

// Languages reports the available locales, in a stable order.
func (c *Catalogue) Languages() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]string, 0, len(c.strings))
	for lang := range c.strings {
		out = append(out, lang)
	}
	sort.Strings(out)
	return out
}

// Keys reports every key defined in the source language.
func (c *Catalogue) Keys() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]string, 0, len(c.strings[DefaultLang]))
	for k := range c.strings[DefaultLang] {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Negotiate picks a language from an Accept-Language header, falling back to the source
// language.
func (c *Catalogue) Negotiate(header string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if tag == "" {
			continue
		}
		if _, ok := c.strings[tag]; ok {
			return tag
		}
		if base, _, found := strings.Cut(tag, "-"); found {
			if _, ok := c.strings[base]; ok {
				return base
			}
		}
	}
	return DefaultLang
}

// Pseudo renders a key in a pseudo-language: the source text, lengthened and bracketed.
//
// With only one language shipped this is the only way to test that the interface is
// actually translatable — untranslated leftovers and labels that would be clipped by a
// longer translation both become visible before any real translation exists.
func (c *Catalogue) Pseudo(key string) string {
	source := c.T(DefaultLang, key)
	return "⟦" + source + strings.Repeat("·", len(source)/3) + "⟧"
}
