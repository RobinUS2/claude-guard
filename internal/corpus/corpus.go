// Package corpus exposes the embedded bash_* test corpora so both the
// Go test harness (internal/engine/golden_test.go) and the `lint`
// CLI subcommand can run the same 275-case check without reading the
// filesystem. Shipping the corpus inside the binary also makes `lint`
// work correctly regardless of cwd or install location.
package corpus

import (
	"bufio"
	_ "embed"
	"strings"
)

// Case is one corpus line.
type Case struct {
	// Command is the shell command. A "⏎" (U+23CE) in the file stands for
	// a newline, so heredocs and multi-line scripts fit on one line.
	Command string
	// NotAllow is set by a leading "!allow " on the line: the command must
	// end in any verdict except Allow, instead of the file's own verdict.
	// Used in bash_adversarial.txt for bypass shapes whose correct outcome
	// is a prompt rather than a block.
	NotAllow bool
}

// Newline is the corpus stand-in for a newline inside a command.
const Newline = "⏎"

// Cases parses an embedded corpus: one command per line, blank lines and
// lines starting with '#' skipped.
func Cases(content string) []Case {
	var out []Case
	sc := bufio.NewScanner(strings.NewReader(content))
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		c := Case{}
		if rest, ok := strings.CutPrefix(line, "!allow "); ok {
			c.NotAllow = true
			line = strings.TrimSpace(rest)
		}
		c.Command = strings.ReplaceAll(line, Newline, "\n")
		out = append(out, c)
	}
	return out
}

//go:embed testdata/bash_allow.txt
var Allow string

//go:embed testdata/bash_deny.txt
var Deny string

//go:embed testdata/bash_continue.txt
var Continue string

//go:embed testdata/bash_adversarial.txt
var Adversarial string

//go:embed testdata/bash_ask.txt
var Ask string

// LegacyPatterns is the fixture tier-5 allow list (settings.json
// `Bash(...)` entries, one per line) used with LegacyAllow and
// LegacyNotAllow. The main corpora above run without any legacy list.
//
//go:embed testdata/legacy_patterns.txt
var LegacyPatterns string

// LegacyAllow must reach Allow via tier 5 with LegacyPatterns loaded.
//
//go:embed testdata/bash_legacy_allow.txt
var LegacyAllow string

// LegacyNotAllow must reach any verdict except Allow with LegacyPatterns
// loaded: each line starts with a listed prefix but carries more.
//
//go:embed testdata/bash_legacy_notallow.txt
var LegacyNotAllow string
