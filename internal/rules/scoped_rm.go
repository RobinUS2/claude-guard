package rules

import (
	"path/filepath"
	"strings"

	"github.com/RobinUS2/claude-guard/internal/shellparse"
)

// ScopedRemove allows `rm` only where the blast radius is bounded and
// disposable:
//
//   - any literal absolute path strictly inside Roots (Claude Code's
//     per-session scratch tree), with -f/-r/-R/-v style flags;
//   - the git lock file `.git/index.lock` (relative, or absolute under
//     LockRoots), with -f only. A stale lock after a crashed git process
//     is the one rm Claude needs routinely, and removing it loses nothing.
//
// Everything else (globs, variables, `..`, symlinks, the root itself, any
// other repo file) is NoMatch and falls through to the later tiers.
type ScopedRemove struct {
	RuleName  string
	Roots     []string // scratch roots; targets must sit strictly inside
	LockRoots []string // clean absolute dirs under which <repo>/.git/index.lock may be removed
}

func (r *ScopedRemove) Name() string { return r.RuleName }
func (r *ScopedRemove) Kind() string { return "scoped_remove" }

// safeRmFlags are the flags that cannot widen the target set.
var safeRmFlags = map[string]bool{
	"-f": true, "-r": true, "-R": true, "-v": true,
	"-rf": true, "-fr": true, "-Rf": true, "-fR": true,
	"-rv": true, "-fv": true, "-rfv": true, "-rvf": true,
	"--force": true, "--recursive": true, "--verbose": true,
}

func (r *ScopedRemove) Eval(p *shellparse.Parsed) (Verdict, string) {
	f := p.Features
	if f.HasRedirect || f.HasPipe || f.HasSubshell || f.HasCmdSub ||
		f.HasProcSub || f.HasBackground || f.HasBinaryOp || f.HasMultiStmt || f.HasUnsafeEnv {
		return NoMatch, ""
	}
	if len(p.Calls) != 1 || !plainCallStmt(p) {
		return NoMatch, ""
	}
	c := p.Calls[0]
	if c.Nesting != shellparse.NestTopLevel || c.HasUnresolved || baseProgram(c.Program) != "rm" || c.Program != "rm" {
		return NoMatch, ""
	}
	if len(c.Positional) == 0 || len(c.Flags)+len(c.Positional) != len(c.Args) {
		return NoMatch, ""
	}
	onlyForce := true
	for _, fl := range c.Flags {
		if !safeRmFlags[fl] {
			return NoMatch, ""
		}
		if fl != "-f" && fl != "--force" {
			onlyForce = false
		}
	}
	for _, t := range c.Positional {
		if strings.ContainsAny(t, "*?[]{}~$`\\\"' \t\n") || t == "" {
			return NoMatch, ""
		}
		if isIndexLock(t, r.LockRoots) && onlyForce {
			continue
		}
		if filepath.IsAbs(t) && (&HeredocWrite{Roots: r.Roots}).targetInRoots(t) {
			continue
		}
		return NoMatch, ""
	}
	return Match, r.RuleName
}

// isIndexLock reports whether t names exactly <repo>/.git/index.lock, with
// no traversal, where <repo> is "" (relative to cwd) or sits under a lock root.
func isIndexLock(t string, lockRoots []string) bool {
	if strings.Contains(t, "..") || filepath.Clean(t) != t {
		return false
	}
	if t == ".git/index.lock" {
		return true
	}
	if !filepath.IsAbs(t) || filepath.Base(t) != "index.lock" || filepath.Base(filepath.Dir(t)) != ".git" {
		return false
	}
	return shellparse.PathWithin(t, lockRoots)
}
