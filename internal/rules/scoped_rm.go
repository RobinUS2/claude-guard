package rules

import (
	"path/filepath"
	"regexp"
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

// ScopedMkdir allows `mkdir [-p] <dir>...` for literal absolute paths
// strictly inside Roots (the session scratch tree).
type ScopedMkdir struct {
	RuleName string
	Roots    []string
}

func (r *ScopedMkdir) Name() string { return r.RuleName }
func (r *ScopedMkdir) Kind() string { return "scoped_mkdir" }

func (r *ScopedMkdir) Eval(p *shellparse.Parsed) (Verdict, string) {
	c, ok := simpleSingleCall(p, "mkdir")
	if !ok || len(c.Positional) == 0 || len(c.Flags)+len(c.Positional) != len(c.Args) {
		return NoMatch, ""
	}
	for _, fl := range c.Flags {
		if fl != "-p" {
			return NoMatch, ""
		}
	}
	for _, t := range c.Positional {
		if !literalPathOK(t) || !filepath.IsAbs(t) || !(&HeredocWrite{Roots: r.Roots}).targetInRoots(t) {
			return NoMatch, ""
		}
	}
	return Match, r.RuleName
}

// PkillSleep allows `pkill -f "sleep N"`: cleaning up the polling sleeps
// Claude itself starts. Any other pattern could hit unrelated processes.
type PkillSleep struct{ RuleName string }

func (r *PkillSleep) Name() string { return r.RuleName }
func (r *PkillSleep) Kind() string { return "pkill_sleep" }

var pkillSleepRe = regexp.MustCompile(`^sleep [0-9]+$`)

func (r *PkillSleep) Eval(p *shellparse.Parsed) (Verdict, string) {
	c, ok := simpleSingleCall(p, "pkill")
	if !ok || len(c.Flags) != 1 || c.Flags[0] != "-f" || len(c.Positional) != 1 ||
		len(c.Args) != 2 || !pkillSleepRe.MatchString(c.Positional[0]) {
		return NoMatch, ""
	}
	return Match, r.RuleName
}

// ScopedSedInPlace allows `sed -i [”] 'SCRIPT' file...` where SCRIPT is a
// single address+d/p or one s/a/b/flags substitution (no w/e flags, no
// `/` or `\` inside the parts, so nothing can smuggle in a w or e command),
// and every file is a literal path that is relative or under CodeRoots/
// Roots and is not inside .git or a hook/envrc file that later commands
// execute.
type ScopedSedInPlace struct {
	RuleName  string
	Roots     []string
	CodeRoots []string
}

func (r *ScopedSedInPlace) Name() string { return r.RuleName }
func (r *ScopedSedInPlace) Kind() string { return "scoped_sed_inplace" }

var (
	sedAddrCmdRe = regexp.MustCompile(`^[0-9]+(,[0-9$]+)?[dp]$`)
	sedSubstRe   = regexp.MustCompile(`^s/[^/\;\n]*/[^/\\\n]*/[gI0-9]*$`)
)

func (r *ScopedSedInPlace) Eval(p *shellparse.Parsed) (Verdict, string) {
	c, ok := simpleSingleCall(p, "sed")
	if !ok || len(c.Args) < 3 || c.Args[0] != "-i" {
		return NoMatch, ""
	}
	rest := c.Args[1:]
	if rest[0] == "" { // BSD sed: -i '' (empty backup suffix)
		rest = rest[1:]
	}
	if len(rest) < 2 {
		return NoMatch, ""
	}
	script, files := rest[0], rest[1:]
	if !sedAddrCmdRe.MatchString(script) && !sedSubstRe.MatchString(script) {
		return NoMatch, ""
	}
	for _, t := range files {
		if !literalPathOK(t) || strings.HasPrefix(t, "-") {
			return NoMatch, ""
		}
		if filepath.IsAbs(t) {
			if !shellparse.PathWithin(t, r.CodeRoots) && !shellparse.PathWithin(t, r.Roots) {
				return NoMatch, ""
			}
		}
		for _, seg := range strings.Split(t, "/") {
			if seg == ".git" || seg == ".envrc" || seg == ".githooks" || seg == "hooks" {
				return NoMatch, ""
			}
		}
	}
	return Match, r.RuleName
}

func literalPathOK(t string) bool {
	return t != "" && !strings.Contains(t, "..") && !strings.ContainsAny(t, "*?[]{}~$`\\\"' \t\n") &&
		filepath.Clean(t) == t
}

// simpleSingleCall returns the lone, plain, fully literal top-level call of
// the given program, or false.
func simpleSingleCall(p *shellparse.Parsed, prog string) (shellparse.Call, bool) {
	f := p.Features
	if f.HasRedirect || f.HasPipe || f.HasSubshell || f.HasCmdSub ||
		f.HasProcSub || f.HasBackground || f.HasBinaryOp || f.HasMultiStmt || f.HasUnsafeEnv {
		return shellparse.Call{}, false
	}
	if len(p.Calls) != 1 || !plainCallStmt(p) {
		return shellparse.Call{}, false
	}
	c := p.Calls[0]
	if c.Nesting != shellparse.NestTopLevel || c.HasUnresolved || c.Program != prog {
		return shellparse.Call{}, false
	}
	return c, true
}
