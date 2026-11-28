package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RobinUS2/claude-guard/internal/rules"
	"github.com/RobinUS2/claude-guard/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// Tier 2 compound allow.
//
// A command made only of segments joined by `&&`, `||`, `;` or a newline is
// allowed when every segment, judged on its own, is one of:
//
//   - `cd <literal path>` resolving inside cfg.CdRoots (symlinks followed);
//   - a literal assignment, `NAME=value` or `export NAME=value`, that the
//     env policy (shellparse/envassign.go) accepts;
//   - a command a tier 2 rule allows as a standalone command, with the
//     heredoc-write rule excluded (it must be the whole command).
//
// Before any of that, tiers 1 to 1.6 run on every segment, with the
// directory the preceding `cd` segments moved to as cwd. A segment that
// would be denied or asked on its own decides the whole command.
//
// Literal assignments are remembered and substituted for `$NAME` in later
// segments, because nearly every real assignment-led command uses the
// variable straight away (`S=/private/tmp/...; cd $S && ls`). Only values
// whose unquoted expansion equals their literal text are substituted (see
// shellparse.SubstitutableValue), and a segment that calls a builtin able
// to change a variable (printf -v, read, ...) wipes what is remembered.
//
// Per-project tier 2 rules (.claude-guard.yml) apply only to segments
// that run before any `cd`: after one, the project config of the hook's
// cwd says nothing about the directory the segment runs in.

const compoundRuleName = "compound-safe"

type compoundResult struct {
	decided bool   // a segment hit tiers 1-1.6; out is the verdict
	out     Output // valid when decided
	allowed bool   // every segment is safe on its own
	reason  string // when allowed: the per-segment verdicts
	why     string // when neither: the first segment that is not safe, and why
}

// varMutators are builtins that can assign a shell variable (or the
// directory stack) as a side effect. printf/print only with -v.
var varMutators = map[string]bool{
	"read": true, "getopts": true, "mapfile": true, "readarray": true,
	"declare": true, "typeset": true, "local": true, "export": true, "readonly": true,
	"unset": true, "set": true, "shift": true, "eval": true, "source": true, ".": true,
	"let": true, "vared": true, "zparseopts": true, "builtin": true, "command": true,
	"exec": true, "trap": true, "alias": true, "pushd": true, "popd": true,
	"integer": true, "float": true,
}

// maxLoopItems caps how many iterations of a literal for-loop are
// unrolled, as LoopReadonly does.
const maxLoopItems = 50

// compoundWalk carries the simulated shell state across segments: the
// directory the cd segments moved to, the remembered literal variables,
// and the first reason the chain is not safe.
type compoundWalk struct {
	e         *Engine
	projRules []rules.Rule
	start     time.Time
	home      string
	roots     []cdRoot
	cur       string
	moved     bool
	vars      map[string]string
	why       string
	verdicts  []string
	decided   *Output
}

func (w *compoundWalk) fail(text, reason string) {
	if w.why == "" {
		w.why = fmt.Sprintf("segment `%s`: %s", previewSegment(text), reason)
	}
}

func (e *Engine) evalCompound(in Input, parsed *shellparse.Parsed, projRules []rules.Rule, start time.Time) compoundResult {
	segs, ok := shellparse.Segments(parsed)
	if !ok {
		return compoundResult{why: "not an && / || / ; chain"}
	}
	// A lone statement is a chain only when it is a literal for-loop,
	// whose body is then judged segment by segment.
	if len(segs) < 2 {
		if _, _, _, isLoop := shellparse.LiteralForLoop(segs[0], maxLoopItems); !isLoop {
			return compoundResult{why: "not an && / || / ; chain"}
		}
	}
	home, _ := os.UserHomeDir()
	w := &compoundWalk{
		e: e, projRules: projRules, start: start, home: home,
		roots: cdRoots(e.cfg.CdRoots, home), cur: in.CWD, vars: map[string]string{},
	}
	w.segments(segs)
	switch {
	case w.decided != nil:
		return compoundResult{decided: true, out: *w.decided}
	case w.why != "":
		return compoundResult{why: w.why}
	}
	return compoundResult{
		allowed: true,
		reason:  "every segment is safe on its own: " + strings.Join(w.verdicts, ", "),
	}
}

// segments judges a chain in order, stopping only when a gate decides.
func (w *compoundWalk) segments(segs []*syntax.Stmt) {
	for _, seg := range segs {
		if w.decided != nil {
			return
		}
		w.segment(seg)
	}
}

func (w *compoundWalk) segment(seg *syntax.Stmt) {
	e := w.e
	// The deciding gate runs on the segment as written, like the
	// whole-command gate: tier 1 cannot see through `$S` there either,
	// so substitution never turns a prompt into a deny.
	raw, err := shellparse.ParseStmt(seg, nil)
	if err != nil {
		w.fail("", "does not render: "+err.Error())
		return
	}
	segOut := Output{Verdict: Continue, Tier: "default"}
	if e.preAllowGate(raw, w.cur, w.start, &segOut) {
		segOut.Reason = "compound segment `" + previewSegment(raw.Raw) + "`: " + segOut.Reason
		w.decided = &segOut
		return
	}

	// A literal for-loop: unroll it, binding the variable per iteration.
	// Iterations share the shell state, as they do when the loop runs.
	if name, items, body, ok := shellparse.LiteralForLoop(seg, maxLoopItems); ok {
		bodySegs, ok := shellparse.SegmentsOf(body)
		if !ok {
			w.fail(raw.Raw, "loop body is not an && / || / ; chain")
			return
		}
		if !shellparse.EnvNameSafe(name) {
			w.fail(raw.Raw, "loop variable "+name+" is not a safe name")
			return
		}
		for _, item := range items {
			w.vars[name] = item
			w.segments(bodySegs)
			if w.decided != nil || w.why != "" {
				return
			}
		}
		w.verdicts = append(w.verdicts, fmt.Sprintf("for×%d", len(items)))
		return
	}

	sp := raw
	if len(w.vars) > 0 {
		if sp, err = shellparse.ParseStmt(seg, w.vars); err != nil || sp.File == nil || len(sp.File.Stmts) != 1 {
			w.fail(raw.Raw, "does not render after substitution")
			return
		}
		// With the remembered values filled in, the gate may see what
		// the segment really touches (`cat $S/shadow`, S=/etc). That
		// vetoes the allow; it does not deny.
		subOut := Output{Verdict: Continue, Tier: "default"}
		if e.preAllowGate(sp, w.cur, w.start, &subOut) {
			w.fail(sp.Raw, "after substitution hits "+subOut.Tier+" "+subOut.Rule)
			return
		}
	}
	if len(sp.File.Stmts) != 1 {
		w.fail(sp.Raw, "not a single statement")
		return
	}
	stmt := sp.File.Stmts[0]

	if assigns, ok := assignmentSegment(stmt); ok {
		for _, a := range assigns {
			name := a.Name.Value
			if !shellparse.AssignSafe(a) {
				w.fail(sp.Raw, "assignment to "+name+" is not a safe literal")
				delete(w.vars, name)
				continue
			}
			if v, lit := shellparse.LiteralAssignValue(a.Value); lit && shellparse.SubstitutableValue(v) {
				w.vars[name] = v
			} else {
				delete(w.vars, name)
			}
		}
		w.verdicts = append(w.verdicts, "assign")
		return
	}

	if target, ok := shellparse.CdTarget(stmt); ok {
		if dir, ok := resolveCd(target, w.cur, w.home, w.roots); ok {
			w.cur, w.moved = dir, true
			w.verdicts = append(w.verdicts, "cd")
		} else {
			w.fail(sp.Raw, "cd target is not inside an allowed root")
			w.cur, w.moved = "", true
		}
		return
	}

	for _, c := range sp.AllCalls() {
		if mutatesVars(c) {
			w.vars = map[string]string{}
			if c.Program == "pushd" || c.Program == "popd" {
				w.cur, w.moved = "", true
			}
		}
	}

	if w.why != "" {
		return // already refused; keep running the gates only
	}
	if sp.Features.HasUnsafeEnv {
		w.fail(sp.Raw, "unsafe environment assignment")
		return
	}
	name, ok := e.segmentAllowRule(sp, w.projRules, w.moved)
	if !ok {
		w.fail(sp.Raw, "no tier 2 rule allows it")
		return
	}
	w.verdicts = append(w.verdicts, name)
}

// CompoundWhy explains how tier 2 compound evaluation sees a Bash
// command: "" when it is not an && / || / ; chain, otherwise the verdict or
// the first segment that keeps it from being allowed. Diagnostic only:
// it runs the same evaluation as Decide but records nothing.
func (e *Engine) CompoundWhy(in Input) string {
	parsed, err := shellparse.Parse(in.Command)
	if err != nil {
		return "parse error: " + err.Error()
	}
	if segs, ok := shellparse.Segments(parsed); !ok || len(segs) < 2 {
		return ""
	}
	projRules, _ := e.loadProjectConfig(in.CWD)
	r := e.evalCompound(in, parsed, projRules, time.Now())
	switch {
	case r.decided:
		return "decided " + string(r.out.Verdict) + " by " + r.out.Rule + ": " + r.out.Reason
	case r.allowed:
		return "allowed: " + r.reason
	default:
		return r.why
	}
}

// segmentAllowRule returns the first tier 2 rule that allows a segment
// on its own. The heredoc-write rule is skipped: a heredoc write must be
// the whole command.
func (e *Engine) segmentAllowRule(sp *shellparse.Parsed, projRules []rules.Rule, moved bool) (string, bool) {
	candidates := e.cfg.InstantAllow
	if !moved {
		candidates = append(append([]rules.Rule(nil), e.cfg.InstantAllow...), projRules...)
	}
	for _, r := range candidates {
		if r.Kind() == "heredoc_write" {
			continue
		}
		if v, _ := r.Eval(sp); v == rules.Match {
			return r.Name(), true
		}
	}
	return "", false
}

// assignmentSegment returns the assignments of `A=1 B=2` or
// `export A=1 B=2`.
func assignmentSegment(stmt *syntax.Stmt) ([]*syntax.Assign, bool) {
	if a, ok := shellparse.AssignOnly(stmt); ok {
		return a, true
	}
	return shellparse.ExportOnly(stmt)
}

// mutatesVars reports whether a call is a builtin that can change a
// shell variable or the working directory behind our back.
func mutatesVars(c shellparse.Call) bool {
	prog := c.Program
	if c.HasUnresolved && prog == "" {
		return true // unknown program: assume the worst
	}
	if prog == "printf" || prog == "print" {
		for _, a := range c.Args {
			if strings.HasPrefix(a, "-v") {
				return true
			}
		}
		return false
	}
	return varMutators[prog]
}

// cdRoot is one allowed cd root in its lexical and resolved forms.
type cdRoot struct{ lexical, real string }

func cdRoots(roots []string, home string) []cdRoot {
	out := make([]cdRoot, 0, len(roots))
	for _, r := range roots {
		if r == "~" || strings.HasPrefix(r, "~/") {
			if home == "" {
				continue
			}
			r = home + r[1:]
		}
		r = filepath.Clean(r)
		real := r
		if rr, err := filepath.EvalSymlinks(r); err == nil {
			real = rr
		}
		out = append(out, cdRoot{lexical: r, real: real})
	}
	return out
}

// resolveCd returns the directory `cd target` moves to when that is
// inside an allowed root, or ok=false.
//
//   - `~` and `~/x` expand to the home directory; `~user`, `~+` refuse.
//   - A relative target needs a known cwd, and when CDPATH is set it must
//     start with ./ or ../ (otherwise the shell may pick a CDPATH entry).
//   - `..` is resolved lexically, as cd does by default, so
//     `~/Documents/code/../../.ssh` is ~/.ssh and refused.
//   - When the directory exists its symlinks are followed and the real
//     path must be inside a root; a missing directory makes cd fail, and
//     then the lexical path must still be inside a root.
func resolveCd(target, cur, home string, roots []cdRoot) (string, bool) {
	switch {
	case target == "~" || strings.HasPrefix(target, "~/"):
		if home == "" {
			return "", false
		}
		target = home + target[1:]
	case strings.HasPrefix(target, "~"):
		return "", false
	}
	p := target
	if !filepath.IsAbs(p) {
		if cur == "" || !filepath.IsAbs(cur) {
			return "", false
		}
		explicit := p == "." || p == ".." || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../")
		if os.Getenv("CDPATH") != "" && !explicit {
			return "", false
		}
		p = filepath.Join(cur, p)
	}
	p = filepath.Clean(p)

	lexical := make([]string, 0, 2*len(roots))
	real := make([]string, 0, len(roots))
	for _, r := range roots {
		lexical = append(lexical, r.lexical, r.real)
		real = append(real, r.real)
	}
	if rp, err := filepath.EvalSymlinks(p); err == nil {
		if !shellparse.PathWithin(rp, real) {
			return "", false
		}
		return p, true
	}
	if !shellparse.PathWithin(p, lexical) {
		return "", false
	}
	return p, true
}

// previewSegment shortens a segment for a decision reason.
func previewSegment(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 60 {
		return s[:57] + "..."
	}
	return s
}
