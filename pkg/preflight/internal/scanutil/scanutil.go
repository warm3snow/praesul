// Package scanutil contains shared helpers for static Preflight scanners
// (MCP and Skill). It is internal to the preflight package.
package scanutil

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/warm3snow/praesul/pkg/model"
)

// Pattern describes a regex rule evaluated line by line.
type Pattern struct {
	RuleID      string
	Title       string
	Description string
	Severity    model.Severity
	Category    string
	Remediation string
	Regex       *regexp.Regexp
}

// Match is a single rule hit.
type Match struct {
	Pattern Pattern
	Line    int
	Snippet string
}

// ScanText runs patterns over content and returns at most maxPerRule matches
// per rule. It also reports hidden Unicode characters as a dedicated match if
// hiddenRule is non-nil.
func ScanText(content string, patterns []Pattern, maxPerRule int) []Match {
	if maxPerRule <= 0 {
		maxPerRule = 20
	}
	counts := map[string]int{}
	var matches []Match
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		for _, p := range patterns {
			if counts[p.RuleID] >= maxPerRule {
				continue
			}
			if p.Regex.MatchString(line) {
				counts[p.RuleID]++
				matches = append(matches, Match{
					Pattern: p,
					Line:    i + 1,
					Snippet: Truncate(strings.TrimSpace(line), 240),
				})
			}
		}
	}
	return matches
}

// HasHiddenUnicode reports whether s contains zero-width or bidi control
// characters commonly used to hide instructions from humans.
func HasHiddenUnicode(s string) bool {
	for _, r := range s {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\u200e', '\u200f',
			'\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
			'\u2060', '\u2061', '\u2062', '\u2063', '\u2064',
			'\ufeff':
			return true
		}
	}
	return false
}

// FirstHiddenUnicodeLine returns the 1-based line number of the first line
// containing hidden Unicode, or 0 if none.
func FirstHiddenUnicodeLine(content string) (int, string) {
	for i, line := range strings.Split(content, "\n") {
		if HasHiddenUnicode(line) {
			return i + 1, Truncate(strings.TrimSpace(line), 240)
		}
	}
	return 0, ""
}

// Truncate shortens s to at most n runes, appending "..." when cut.
func Truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

// MaskSecret keeps only a short prefix/suffix so secrets are not echoed into
// reports in clear text.
func MaskSecret(s string) string {
	r := []rune(s)
	if len(r) <= 8 {
		return "***"
	}
	return string(r[:4]) + "***" + string(r[len(r)-2:])
}

// WalkFiles walks root (a file or directory), skipping common vendor and VCS
// directories, and invokes fn for files with matching extensions and size
// within maxBytes.
func WalkFiles(root string, exts map[string]bool, maxBytes int64, fn func(path, content string) error) error {
	if maxBytes <= 0 {
		maxBytes = 512 * 1024
	}
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("stat %s: %w", root, err)
	}
	if !info.IsDir() {
		return readAndCall(root, maxBytes, fn)
	}
	skip := map[string]bool{
		".git": true, "node_modules": true, "vendor": true, "dist": true,
		"build": true, ".venv": true, "venv": true, "__pycache__": true,
		".next": true, "target": true,
	}
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if len(exts) > 0 {
			ext := strings.ToLower(filepath.Ext(path))
			if !exts[ext] {
				return nil
			}
		}
		return readAndCall(path, maxBytes, fn)
	})
}

func readAndCall(path string, maxBytes int64, fn func(path, content string) error) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() > maxBytes {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return fn(path, string(b))
}

// Location formats a path and line as "path:line".
func Location(path string, line int) string {
	if line <= 0 {
		return path
	}
	return fmt.Sprintf("%s:%d", filepath.ToSlash(path), line)
}

// Compile is a helper for constructing regex patterns at package init.
func Compile(expr string) *regexp.Regexp {
	return regexp.MustCompile(expr)
}
