package main

import "testing"

func TestParseProfile_SumsStatementsPerPackage(t *testing.T) {
	t.Parallel()

	profile := `mode: atomic
example.com/m/internal/crypto/aead.go:10.2,12.5 3 1
example.com/m/internal/crypto/aead.go:14.2,15.5 1 0
example.com/m/internal/crypto/keys.go:5.2,6.9 2 4
example.com/m/internal/api/handler.go:8.2,9.3 4 0
`

	got, err := parseProfile([]byte(profile))
	if err != nil {
		t.Fatalf("parseProfile: %v", err)
	}

	// crypto: 3+2 of 6 statements covered.
	assertPercent(t, got, "example.com/m/internal/crypto", 5, 6)
	// api: nothing covered.
	assertPercent(t, got, "example.com/m/internal/api", 0, 4)
}

func TestParseProfile_RejectsMalformedLine(t *testing.T) {
	t.Parallel()

	if _, err := parseProfile([]byte("mode: set\nnot-a-coverage-line\n")); err == nil {
		t.Fatal("expected an error for a malformed profile line, got nil")
	}
}

func TestParseProfile_MustNot_CountRepeatedBlockTwice(t *testing.T) {
	t.Parallel()

	// The same block appears twice, as -covermode=atomic legitimately emits when a
	// package is exercised from several test binaries. Statements must not be
	// double counted, or a package can exceed 100% and mask a real gap.
	profile := `mode: atomic
example.com/m/internal/crypto/aead.go:10.2,12.5 3 1
example.com/m/internal/crypto/aead.go:10.2,12.5 3 2
`
	got, err := parseProfile([]byte(profile))
	if err != nil {
		t.Fatalf("parseProfile: %v", err)
	}
	assertPercent(t, got, "example.com/m/internal/crypto", 3, 3)
}

func TestBelowThreshold_ReportsOnlyMatchingPackages(t *testing.T) {
	t.Parallel()

	stats := map[string]*stat{
		"example.com/m/internal/crypto": {covered: 5, total: 10}, // 50%, matches, fails
		"example.com/m/internal/api":    {covered: 1, total: 10}, // 10%, does not match
	}

	failures := belowThreshold(stats, []string{"example.com/m/internal/crypto/..."}, 90)

	if len(failures) != 1 {
		t.Fatalf("want exactly one failure, got %d: %v", len(failures), failures)
	}
	if failures[0].pkg != "example.com/m/internal/crypto" {
		t.Errorf("want the crypto package reported, got %q", failures[0].pkg)
	}
}

func TestBelowThreshold_MustNot_PassSilentlyWhenPatternMatchesNothing(t *testing.T) {
	t.Parallel()

	// A typo in a Makefile pattern must not read as "threshold met". Silence here
	// would mean the gate quietly stops guarding anything.
	failures := belowThreshold(map[string]*stat{}, []string{"example.com/m/internal/crypto/..."}, 90)

	if len(failures) != 1 {
		t.Fatalf("want a failure for a pattern matching no package, got %d", len(failures))
	}
	if failures[0].total != 0 {
		t.Errorf("want the unmatched pattern reported with no statements, got total=%d", failures[0].total)
	}
}

func assertPercent(t *testing.T, stats map[string]*stat, pkg string, wantCovered, wantTotal int) {
	t.Helper()
	s, ok := stats[pkg]
	if !ok {
		t.Fatalf("package %q missing from profile stats", pkg)
	}
	if s.covered != wantCovered || s.total != wantTotal {
		t.Errorf("%s: got %d/%d statements, want %d/%d", pkg, s.covered, s.total, wantCovered, wantTotal)
	}
}
