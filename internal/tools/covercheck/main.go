// Command covercheck enforces per-package coverage thresholds.
//
// A single global coverage number invites padding with meaningless tests. This
// applies a raised threshold to named packages only — the ones where a gap is a
// security gap. A pattern that matches no package is reported as a failure, so a
// typo in the Makefile cannot silently disable the gate.
//
// Usage:
//
//	covercheck -profile coverage.out -min 90 ./internal/crypto/... ./internal/oidc/...
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
)

type stat struct {
	covered int
	total   int
}

func (s *stat) percent() float64 {
	if s.total == 0 {
		return 0
	}
	return float64(s.covered) / float64(s.total) * 100
}

type failure struct {
	pkg     string
	percent float64
	total   int
}

func main() {
	profilePath := flag.String("profile", "coverage.out", "coverage profile to read")
	minimum := flag.Float64("min", 90, "minimum percentage of covered statements")
	flag.Parse()

	patterns := flag.Args()
	if len(patterns) == 0 {
		fmt.Fprintln(os.Stderr, "covercheck: no package patterns given")
		os.Exit(2)
	}

	raw, err := os.ReadFile(*profilePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "covercheck: %v\n", err)
		os.Exit(2)
	}

	stats, err := parseProfile(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "covercheck: %v\n", err)
		os.Exit(2)
	}

	failures := belowThreshold(stats, patterns, *minimum)
	if len(failures) == 0 {
		fmt.Printf("covercheck: all matched packages at or above %.0f%%\n", *minimum)
		return
	}

	fmt.Fprintf(os.Stderr, "covercheck: %d package(s) below %.0f%%\n", len(failures), *minimum)
	for _, f := range failures {
		if f.total == 0 {
			fmt.Fprintf(os.Stderr, "  %-60s no statements found — does this pattern still match?\n", f.pkg)
			continue
		}
		fmt.Fprintf(os.Stderr, "  %-60s %5.1f%%\n", f.pkg, f.percent)
	}
	os.Exit(1)
}

// parseProfile aggregates a Go coverage profile into per-package statement counts.
// Repeated blocks are counted once: -covermode=atomic emits the same block from every
// test binary that exercises it, and double counting would let a package report more
// than 100% and hide a real gap.
func parseProfile(raw []byte) (map[string]*stat, error) {
	stats := make(map[string]*stat)
	seen := make(map[string]bool)

	sc := bufio.NewScanner(bytes.NewReader(raw))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "mode:") {
			continue
		}

		block, statements, count, err := parseLine(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if seen[block.spec] {
			continue
		}
		seen[block.spec] = true

		pkg := path.Dir(block.file)
		s, ok := stats[pkg]
		if !ok {
			s = &stat{}
			stats[pkg] = s
		}
		s.total += statements
		if count > 0 {
			s.covered += statements
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return stats, nil
}

// blockRef identifies one coverage block: the file it belongs to, and the full
// "file:start,end" spec used to recognise the same block reported twice.
type blockRef struct {
	file string
	spec string
}

// parseLine splits one profile line: "path/file.go:10.2,12.5 3 1".
func parseLine(text string) (block blockRef, statements, count int, err error) {
	fields := strings.Fields(text)
	if len(fields) != 3 {
		return blockRef{}, 0, 0, fmt.Errorf("expected 3 fields, got %d: %q", len(fields), text)
	}

	position := strings.LastIndex(fields[0], ":")
	if position < 0 {
		return blockRef{}, 0, 0, fmt.Errorf("missing position in %q", fields[0])
	}
	block = blockRef{file: fields[0][:position], spec: fields[0]}

	if statements, err = strconv.Atoi(fields[1]); err != nil {
		return blockRef{}, 0, 0, fmt.Errorf("statement count: %w", err)
	}
	if count, err = strconv.Atoi(fields[2]); err != nil {
		return blockRef{}, 0, 0, fmt.Errorf("hit count: %w", err)
	}
	return block, statements, count, nil
}

// belowThreshold returns the packages matching any pattern whose coverage is under the
// minimum. A pattern matching nothing yields a failure with no statements, because a
// gate that guards nothing must not report success.
func belowThreshold(stats map[string]*stat, patterns []string, minimum float64) []failure {
	var failures []failure

	for _, pattern := range patterns {
		matched := false
		for pkg, s := range stats {
			if !matchPattern(pattern, pkg) {
				continue
			}
			matched = true
			if s.percent() < minimum {
				failures = append(failures, failure{pkg: pkg, percent: s.percent(), total: s.total})
			}
		}
		if !matched {
			failures = append(failures, failure{pkg: pattern})
		}
	}

	sort.Slice(failures, func(i, j int) bool { return failures[i].pkg < failures[j].pkg })
	return failures
}

// matchPattern compares a Go package pattern against an import path. It understands the
// "/..." suffix and a leading "./" relative form.
func matchPattern(pattern, pkg string) bool {
	pattern = strings.TrimPrefix(pattern, "./")

	if recursive := strings.TrimSuffix(pattern, "/..."); recursive != pattern {
		return pkg == recursive ||
			strings.HasSuffix(pkg, "/"+recursive) ||
			strings.Contains(pkg, "/"+recursive+"/")
	}
	return pkg == pattern || strings.HasSuffix(pkg, "/"+pattern)
}
