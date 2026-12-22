package rules

import (
	"strings"

	"github.com/RobinUS2/claude-guard/internal/shellparse"
)

// ScratchCopy allows `cp [-rRpvnf] <source>... <dest>` when the destination
// is inside Claude Code's own scratch tree (shellparse.ScratchRoots).
//
// Copying a file into the scratch tree, for example a dev database snapshot
// to query read-only, changes nothing outside a directory that only this
// session writes to, and is the same exposure as the heredoc write that is
// already allowed there. Reading the source is still judged by tier 1, which
// runs first and blocks sensitive paths (keys, credentials, shell history).
//
// Refused, so they prompt as before: any other flag (including -r and -R,
// -t, which moves the destination, and -a, which preserves symlinks), a destination
// outside the scratch roots or with `..` or a symlink leading out, an
// unresolved word, a single argument, and any shell construct around the
// call (pipe, redirect, chaining, substitution).
type ScratchCopy struct {
	RuleName string
	Roots    []string // clean absolute scratch directories
}

func (r *ScratchCopy) Name() string { return r.RuleName }
func (r *ScratchCopy) Kind() string { return "scratch_copy" }

// No -r/-R: a recursive copy of a large tree could fill the disk, and the
// use case is a single file such as a database snapshot.
var scratchCopyFlags = map[string]bool{
	"-p": true, "-v": true, "-n": true, "-f": true,
	"-pv": true, "-vp": true, "-pf": true, "-fp": true,
}

func (r *ScratchCopy) Eval(p *shellparse.Parsed) (Verdict, string) {
	f := p.Features
	if f.HasRedirect || f.HasPipe || f.HasSubshell || f.HasCmdSub || f.HasProcSub ||
		f.HasBackground || f.HasBinaryOp || f.HasMultiStmt || f.HasUnsafeEnv {
		return NoMatch, ""
	}
	if len(p.Calls) != 1 || !plainCallStmt(p) {
		return NoMatch, ""
	}
	c := p.Calls[0]
	if c.Nesting != shellparse.NestTopLevel || c.HasUnresolved || baseProgram(c.Program) != "cp" {
		return NoMatch, ""
	}
	for _, fl := range c.Flags {
		if !scratchCopyFlags[fl] {
			return NoMatch, ""
		}
	}
	if len(c.Positional) < 2 || len(c.Positional)+len(c.Flags) != len(c.Args) {
		return NoMatch, ""
	}
	for _, a := range c.Positional {
		if a == "" || strings.ContainsAny(a, "*?[") {
			return NoMatch, ""
		}
	}
	// A trailing slash only says the destination is a directory.
	dest := strings.TrimSuffix(c.Positional[len(c.Positional)-1], "/")
	if !pathInScratchRoots(dest, r.Roots) {
		return NoMatch, ""
	}
	return Match, "copy into the session scratch directory"
}
