// Package rules implements AST-based matchers for the instant_block (tier 1)
// and instant_allow (tier 2) evaluators.
//
// All matchers operate on a *shellparse.Parsed, never on the raw command
// string. This is the whole point of the guard: `rm -rf /` and `R=rm; $R -rf /`
// and `/bin/rm -r -f /` must behave the same way (the first two fall through
// to the LLM / user prompt because their target resolves to $R or their
// program is unresolvable; the third is matched). Regex on the raw string
// would be trivially bypassable.
//
// Matchers are stateless and safe for concurrent use.
package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/RobinUS2/claude-guard/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// userHome is the current user's home directory, resolved at package
// init. Used by normalizePath to fold literal expansions like
// `/Users/robin/.ssh/id_rsa` back into the symbolic `$HOME/...` form
// so PathAccess rules written with `~` match both spellings.
// Empty when the lookup fails (rare; harmless — just means we skip
// the expanded-form fold-in).
var userHome = func() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return ""
}()

// Verdict is the result of evaluating a single rule against a parsed script.
type Verdict int

const (
	// NoMatch means the rule did not apply. Evaluation continues.
	NoMatch Verdict = iota
	// Match means the rule applied. For block rules this is a BLOCK; for
	// allow rules this is an ALLOW. Callers know which list they evaluated.
	Match
)

// Rule is the interface every matcher implements.
type Rule interface {
	// Name is a stable identifier for logs, explain output, and tests.
	Name() string
	// Kind is the matcher family, used for config-driven instantiation.
	Kind() string
	// Eval returns (Match, reason) or (NoMatch, "").
	Eval(p *shellparse.Parsed) (Verdict, string)
}

// --- AnchoredCommand: an allow rule that matches a single, simple command
// with no shell features that change its semantics.
//
// Matches when:
//   - exactly one top-level call
//   - call is at NestTopLevel
//   - no redirections, pipes, subshells, command substitution, process
//     substitution, background, or binary operators in the script
//   - call.Program is in Programs (literal match, no regex)
//   - call is fully resolved (no variable expansion)
//   - optionally: a subcommand argument is in RequireSubcommands
//   - optionally: no flag in ForbidFlags is present
//
// This is the only matcher that AUTO-APPROVES based on command shape.
// Everything else is belt-and-suspenders or BLOCK.

// AnchoredCommand matches read-only commands with no shell trickery.
type AnchoredCommand struct {
	RuleName         string
	Programs         []string
	RequireSubcmdAny []string // if non-empty, first positional arg must be in this list
	// RequireSubcmd2Any, if non-empty, constrains positional[1]:
	//   - positional[1] absent (bare-noun help): match (UX)
	//   - positional[1] present and in list: match
	//   - positional[1] present and not in list: NoMatch
	// Used for noun-verb CLIs (e.g. gh) where positional[0] is a
	// noun group and positional[1] is the action to allow-list
	// independently of trailing ID/path args.
	RequireSubcmd2Any []string
	ForbidFlags       []string // reject if any of these flags appear
	RequireFlags      []string // if non-empty, ALL of these flags must be present
	// RequireFlagsAny is a list of flag *groups*. Each group is a list of
	// synonymous flags (e.g. long + short form). The rule matches only if
	// at least one flag from EVERY group is present in the call. Example
	// for `gh pr review --approve`:
	//   [[--approve, -a]]
	// Mirrors BlockedCommand.RequireFlagsAny so allow rules can express
	// "either --flag or its short form".
	RequireFlagsAny [][]string
	// RequireFirstPositionalPrefix, if non-empty, requires that the first
	// positional argument starts with one of the listed prefixes. Used to
	// restrict interpreter programs (python3, node) to trusted paths such as
	// Claude's session-isolated scratchpad without needing the LLM tier.
	RequireFirstPositionalPrefix []string
}

func (r *AnchoredCommand) Name() string { return r.RuleName }
func (r *AnchoredCommand) Kind() string { return "anchored_command" }

func (r *AnchoredCommand) Eval(p *shellparse.Parsed) (Verdict, string) {
	f := p.Features
	// Reject anything with shell trickery.
	if f.HasRedirect || f.HasPipe || f.HasSubshell || f.HasCmdSub ||
		f.HasProcSub || f.HasBackground || f.HasBinaryOp || f.HasMultiStmt {
		return NoMatch, ""
	}
	if len(p.Calls) != 1 || !plainCallStmt(p) {
		return NoMatch, ""
	}
	c := p.Calls[0]
	if c.Nesting != shellparse.NestTopLevel || c.HasUnresolved {
		return NoMatch, ""
	}
	if !stringIn(c.Program, r.Programs) && !stringIn(baseProgram(c.Program), r.Programs) {
		return NoMatch, ""
	}
	if len(r.RequireSubcmdAny) > 0 {
		if len(c.Positional) == 0 || !stringIn(c.Positional[0], r.RequireSubcmdAny) {
			return NoMatch, ""
		}
	}
	if len(r.RequireSubcmd2Any) > 0 && len(c.Positional) >= 2 {
		if !stringIn(c.Positional[1], r.RequireSubcmd2Any) {
			return NoMatch, ""
		}
	}
	for _, forbidden := range r.ForbidFlags {
		if anchoredFlagForbidden(c.Flags, forbidden) {
			return NoMatch, ""
		}
	}
	for _, required := range r.RequireFlags {
		if !anchoredFlagPresent(c.Flags, required) {
			return NoMatch, ""
		}
	}
	if len(r.RequireFlagsAny) > 0 && !flagsMatchAllGroups(c.Flags, r.RequireFlagsAny) {
		return NoMatch, ""
	}
	if len(r.RequireFirstPositionalPrefix) > 0 {
		if len(c.Positional) == 0 {
			return NoMatch, ""
		}
		// Reject paths with .. traversal before prefix check — prevents
		// /private/tmp/claude-501/../../../etc/evil.py bypass.
		if strings.Contains(c.Positional[0], "..") {
			return NoMatch, ""
		}
		matched := false
		for _, pfx := range r.RequireFirstPositionalPrefix {
			if strings.HasPrefix(c.Positional[0], pfx) {
				matched = true
				break
			}
		}
		if !matched {
			return NoMatch, ""
		}
	}
	return Match, r.RuleName
}

// anchoredFlagForbidden returns true when a ForbidFlags entry matches
// one of the call's flag tokens. Matching rules:
//
//   - Exact string match (`--force` matches `--force`).
//   - Key=value form: `--force` matches `--force=value`.
//   - Prefix form for long flags: `--force` ALSO matches any flag
//     starting with `--force-` (catches `--force-with-lease` when the
//     user wrote `--force`). This widens the config author's reach
//     without requiring them to enumerate every derivative flag.
//   - Short-flag unpacking: `-f` matches `-fR`, `-Rf`, `-rfu`, etc.
//     Required because shellparse stores combined short flags as one
//     token.
//
// The prior implementation missed points 3 and 4 — a project config
// saying `forbid_flags: ["-f"]` would silently fail for a command
// like `cmd -rf foo`, and `forbid_flags: ["--force"]` would miss
// `--force-with-lease`. Both were live security bugs.
func anchoredFlagForbidden(callFlags []string, forbidden string) bool {
	// Long flag
	if strings.HasPrefix(forbidden, "--") {
		for _, f := range callFlags {
			if f == forbidden {
				return true
			}
			if strings.HasPrefix(f, forbidden+"=") {
				return true
			}
			if strings.HasPrefix(f, forbidden+"-") {
				return true
			}
		}
		return false
	}
	// Short flag (length 2: `-x`). Check combined short flags too.
	if strings.HasPrefix(forbidden, "-") && len(forbidden) == 2 {
		want := rune(forbidden[1])
		for _, f := range callFlags {
			if f == forbidden {
				return true
			}
			if strings.HasPrefix(f, forbidden+"=") {
				return true
			}
			// Combined short flags like `-rf` or `-fR`: look at each
			// letter in the token's short-flag portion.
			if strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && len(f) > 2 {
				for _, ch := range f[1:] {
					if ch == want {
						return true
					}
				}
			}
		}
		return false
	}
	// Other shapes (not starting with -) — treat as exact/prefix only.
	for _, f := range callFlags {
		if f == forbidden || strings.HasPrefix(f, forbidden+"=") {
			return true
		}
	}
	return false
}

// anchoredFlagPresent returns true when the required flag is present in the
// call's flag list. Uses the same exact-match logic as anchoredFlagForbidden
// for long flags (`--flag` or `--flag=value`). Short flags are matched exactly.
func anchoredFlagPresent(callFlags []string, required string) bool {
	for _, f := range callFlags {
		if f == required {
			return true
		}
		if strings.HasPrefix(required, "--") && strings.HasPrefix(f, required+"=") {
			return true
		}
	}
	return false
}

// --- ProgramIs: a block rule that fires when any top-level call's program
// matches (literal). Used for `sudo` — if sudo appears anywhere at top level,
// the command needs user approval.

// ProgramIs blocks if any top-level call's program is in Programs.
type ProgramIs struct {
	RuleName string
	Programs []string
	Reason   string
	// Exempt, when set, skips a call it returns true for. Used by the
	// ask-reminder tier to let a provably read-only shape through.
	Exempt func(c *shellparse.Call) bool
}

func (r *ProgramIs) Name() string { return r.RuleName }
func (r *ProgramIs) Kind() string { return "program_is" }

func (r *ProgramIs) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if stringIn(c.Program, r.Programs) {
			if r.Exempt != nil && r.Exempt(&c) {
				continue
			}
			return Match, r.Reason
		}
	}
	return NoMatch, ""
}

// --- ProgramArgContains: matches when a top-level call's program is in
// Programs AND at least one of its args contains any substring in Substrs.
// Used for wrapper commands whose subject lives in an argument rather than
// the program name — e.g. `make staging-pg-proxy-bg` (program `make`, target
// arg contains `-pg-`). Substring (not exact) match keeps it robust to target
// prefixes/suffixes.
type ProgramArgContains struct {
	RuleName string
	Programs []string
	Substrs  []string
	Reason   string
}

func (r *ProgramArgContains) Name() string { return r.RuleName }
func (r *ProgramArgContains) Kind() string { return "program_arg_contains" }

func (r *ProgramArgContains) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if !stringIn(c.Program, r.Programs) {
			continue
		}
		for _, a := range c.Args {
			for _, sub := range r.Substrs {
				if sub != "" && strings.Contains(a, sub) {
					return Match, r.Reason
				}
			}
		}
	}
	return NoMatch, ""
}

// --- BlockedCommand: a block rule for destructive commands like `rm -rf /`.
// Matches when a call has:
//   - program in Programs
//   - ALL flag sets in RequireFlagsAll are present (e.g. [-r OR -R OR --recursive]
//     AND [-f OR --force])
//   - any positional arg resolves to a prefix of a blocked path

// BlockedCommand blocks destructive commands against protected targets.
type BlockedCommand struct {
	RuleName string
	Programs []string
	// RequireFlagsAny is a list of flag *groups*. Each group is a list of
	// synonymous flags. The rule matches only if at least one flag from
	// EVERY group is present in the call. Example for rm -rf /:
	//   [[-r, -R, -rf, --recursive], [-f, -rf, --force]]
	RequireFlagsAny [][]string
	// TargetPaths: positional args that start with any of these paths trigger
	// the match. Supports ~, $HOME, and filesystem prefixes.
	TargetPaths []string
	Reason      string
}

func (r *BlockedCommand) Name() string { return r.RuleName }
func (r *BlockedCommand) Kind() string { return "blocked_command" }

func (r *BlockedCommand) Eval(p *shellparse.Parsed) (Verdict, string) {
	// Does this rule's TargetPaths include a home-like token? If so,
	// we must also check for ParamExp args targeting $HOME / $PWD —
	// the positional slot is empty for unresolvable expansions and
	// would otherwise bypass the check.
	watchesHome := false
	for _, tp := range r.TargetPaths {
		n := normalizePath(tp)
		if n == "$HOME" || strings.HasPrefix(n, "$HOME/") {
			watchesHome = true
			break
		}
	}

	for _, c := range p.Calls {
		if !stringIn(baseProgram(c.Program), r.Programs) && !stringIn(c.Program, r.Programs) {
			continue
		}
		if !flagsMatchAllGroups(c.Flags, r.RequireFlagsAny) {
			continue
		}
		for _, pos := range c.Positional {
			if pos == "" {
				continue
			}
			if PathMatchesAny(pos, r.TargetPaths) {
				return Match, r.Reason
			}
		}
		// ParamExp catch: `rm -rf "$HOME"`, `rm -rf $HOME`, `rm -rf $PWD`.
		// Only consulted when the rule is actually watching a home path;
		// avoids spurious matches on unrelated rules.
		if watchesHome && c.HasEnvVarArg("HOME", "PWD") {
			return Match, r.Reason
		}
	}
	return NoMatch, ""
}

// --- PipeToShell: block rule for remote-code-execution patterns.
// Matches when a pipeline contains a source program (curl, wget, ...) followed
// by a sink program (sh, bash, zsh, ...) later in the same pipeline.

// PipeToShell blocks `curl URL | sh` and variants.
type PipeToShell struct {
	RuleName       string
	SourcePrograms []string // curl, wget, fetch, ...
	SinkPrograms   []string // sh, bash, zsh, fish, dash, /bin/sh, /bin/bash
	Reason         string
}

func (r *PipeToShell) Name() string { return r.RuleName }
func (r *PipeToShell) Kind() string { return "pipe_to_shell" }

func (r *PipeToShell) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, pipeline := range p.Pipelines {
		if len(pipeline) < 2 {
			continue
		}
		hasSource := false
		for i, call := range pipeline {
			prog := baseProgram(call.Program)
			if !hasSource && stringIn(prog, r.SourcePrograms) {
				hasSource = true
				continue
			}
			if hasSource && i > 0 && stringIn(prog, r.SinkPrograms) {
				return Match, r.Reason
			}
		}
	}
	return NoMatch, ""
}

// --- ProcSubToShell: blocks bash <(curl URL) and variants.

// ProcSubToShell blocks `bash <(curl URL)` and variants.
type ProcSubToShell struct {
	RuleName     string
	SinkPrograms []string // sh, bash, zsh, ...
	Reason       string
}

func (r *ProcSubToShell) Name() string { return r.RuleName }
func (r *ProcSubToShell) Kind() string { return "proc_sub_to_shell" }

func (r *ProcSubToShell) Eval(p *shellparse.Parsed) (Verdict, string) {
	// Fire if the script has process substitution AND any top-level call is
	// one of the shell sinks. (An arg of the sink that is a process sub is
	// how `bash <(curl ...)` is parsed by mvdan — the <(...) shows up as a
	// Word part containing a ProcSubst.)
	if !p.Features.HasProcSub {
		return NoMatch, ""
	}
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if stringIn(baseProgram(c.Program), r.SinkPrograms) {
			return Match, r.Reason
		}
	}
	return NoMatch, ""
}

// --- ShellDashC: block rule for `<shell> -c '…'` — the inner script
// string is not AST-analyzable by the outer parser, so every tier-1
// matcher looking at the wrapper sees `bash`, not the wrapped command.
// `sudo-anything` blocks sudo but not `bash -c 'sudo rm …'`; ProcSubToShell
// blocks `bash <(curl)` but not `bash -c '$(curl)'`. This rule fills
// the gap by denying `<shell> -c` with any positional script.

// ShellDashC blocks `<shell> -c '<script>'` shapes.
type ShellDashC struct {
	RuleName string
	Shells   []string
	Reason   string
}

func (r *ShellDashC) Name() string { return r.RuleName }
func (r *ShellDashC) Kind() string { return "shell_dash_c" }

func (r *ShellDashC) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if !stringIn(baseProgram(c.Program), r.Shells) && !stringIn(c.Program, r.Shells) {
			continue
		}
		hasC := false
		for _, f := range c.Flags {
			if f == "-c" {
				hasC = true
				break
			}
		}
		if hasC && len(c.Positional) > 0 {
			return Match, r.Reason
		}
	}
	return NoMatch, ""
}

// --- ScriptInterpreterExec: block rule for script interpreters
// invoked with an inline-code flag. Semantically identical to
// `bash -c '…'` but with different flag conventions: Python uses
// `-c`, Perl/Ruby/Node use `-e`. The inline string is arbitrary code
// the AST can't analyze, so we treat it like ShellDashC.

// ScriptInterpreterExec blocks `<interp> <exec-flag> '<code>'` shapes.
type ScriptInterpreterExec struct {
	RuleName     string
	Interpreters []string // python, python3, perl, ruby, node, etc.
	// ExecFlags trigger the deny when present alongside a positional.
	// Common values: "-c" (python), "-e" (perl/ruby/node).
	ExecFlags []string
	Reason    string
}

func (r *ScriptInterpreterExec) Name() string { return r.RuleName }
func (r *ScriptInterpreterExec) Kind() string { return "script_interpreter_exec" }

func (r *ScriptInterpreterExec) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if !stringIn(baseProgram(c.Program), r.Interpreters) && !stringIn(c.Program, r.Interpreters) {
			continue
		}
		hasExecFlag := false
		for _, f := range c.Flags {
			for _, want := range r.ExecFlags {
				if f == want {
					hasExecFlag = true
					break
				}
			}
			if hasExecFlag {
				break
			}
		}
		if hasExecFlag && len(c.Positional) > 0 {
			return Match, r.Reason
		}
	}
	return NoMatch, ""
}

// --- ScriptInterpreterPathTraversal: block rule that denies script interpreter
// invocations where the script file path contains `..` components. Prevents
// escaping a trusted directory prefix (e.g. scratchpad) via path traversal.

// ScriptInterpreterPathTraversal blocks `python3 /trusted/path/../../../evil.py` shapes.
type ScriptInterpreterPathTraversal struct {
	RuleName     string
	Interpreters []string // python, python3, node, ruby, etc.
	Reason       string
}

func (r *ScriptInterpreterPathTraversal) Name() string { return r.RuleName }
func (r *ScriptInterpreterPathTraversal) Kind() string {
	return "script_interpreter_path_traversal"
}

func (r *ScriptInterpreterPathTraversal) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if !stringIn(baseProgram(c.Program), r.Interpreters) && !stringIn(c.Program, r.Interpreters) {
			continue
		}
		for _, pos := range c.Positional {
			if strings.Contains(pos, "..") {
				return Match, r.Reason
			}
		}
	}
	return NoMatch, ""
}

// --- NestedSubcommand: a block rule for tools with a two-level
// subcommand tree (e.g. `gh pr merge`, `terraform state rm`,
// `git remote add`) where the outer noun is tier-2 allowed but
// specific (noun, verb) pairs need tier-1 denies.
//
// Matches when the call's program is Program AND the first positional
// matches a known noun/verb pair in Destructive. Pair formats:
//   - "noun/verb"  — exact pair; both positionals must match
//   - "noun/*"     — any verb under this noun triggers the match
//   - "noun"       — noun alone; matches when positional[0] == noun
//                    regardless of subsequent positionals (used for
//                    "terraform import <anything>")
//
// Only runs against top-level calls — a nested `$(gh pr merge)` is
// handled by the outer call's shell mechanics, not by this rule.

// NestedSubcommand matches (program, noun[, verb]) destructive triples.
type NestedSubcommand struct {
	RuleName    string
	Program     string
	Destructive []string
	// RequireFlagsAny, if non-empty, gates the match on top of the
	// positional-path check: at least one flag from EVERY group must be
	// present (same semantics as BlockedCommand/AnchoredCommand). Used for
	// verb-first CLIs (gsutil, docker compose) where the destructive
	// signal is a flag rather than an extra subcommand level, e.g.
	// `gsutil rm -r gs://bucket` (Destructive: ["rm"], RequireFlagsAny:
	// [["-r","-R"]]). Optional — nil/empty leaves existing rules
	// untouched.
	RequireFlagsAny [][]string
	Reason          string
}

func (r *NestedSubcommand) Name() string { return r.RuleName }
func (r *NestedSubcommand) Kind() string { return "nested_subcommand" }

func (r *NestedSubcommand) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if baseProgram(c.Program) != r.Program && c.Program != r.Program {
			continue
		}
		if len(c.Positional) == 0 {
			continue
		}
		if len(r.RequireFlagsAny) > 0 && !flagsMatchAllGroups(c.Flags, r.RequireFlagsAny) {
			continue
		}
		for _, spec := range r.Destructive {
			if nestedSpecMatchesAnywhere(c.Positional, spec) {
				return Match, r.Reason
			}
		}
	}
	return NoMatch, ""
}

// nestedSpecMatchesAnywhere reports whether a "/"-delimited spec path of
// arbitrary depth (e.g. "auth/login" or "sql/instances/delete") appears as
// an in-order (not necessarily contiguous) subsequence of positional.
//
// Subsequence rather than a contiguous/anchored run defends against flags
// that consume a separate value token without "=" (e.g. `docker compose -f
// docker-compose.yml down -v`, where the file path lands in Positional
// because it has no leading dash), which inserts a stray token between the
// intended subcommand words and would otherwise slip past an anchored
// match. Since NestedSubcommand is only ever used for tier-1 BLOCK rules,
// widening the match surface this way can only ever prompt the user MORE
// often — it can never silently auto-allow something. This mirrors the
// existing gcloudReadonly ForbidVerbs philosophy ("reject if any
// positional matches a destructive verb, regardless of where") already
// used for the tier-2 allow list in this same package.
//
// A "*" part matches immediately once reached, regardless of whether
// further positionals exist — mirrors the old "noun/*" behavior where a
// bare noun invocation with no verb still matched.
func nestedSpecMatchesAnywhere(positional []string, spec string) bool {
	parts := strings.Split(spec, "/")
	pos := 0
	for _, part := range parts {
		if part == "*" {
			return true
		}
		found := false
		for ; pos < len(positional); pos++ {
			if positional[pos] == part {
				found = true
				pos++
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// --- NestedSubcommandAllow: a tier-2 allow rule for CLIs with a
// (noun, verb) shape where only read verbs should auto-allow.
//
// Fires when:
//   - exactly one top-level call
//   - no pipes, subshells, command-subst, proc-subst, background,
//     binary ops, or multi-statement scripts
//   - any redirect in the script is exactly `2>&1` (see
//     shellparse.OnlyStderrMergeRedirect)
//   - call is fully resolved
//   - program is in Programs (literal OR basename match)
//   - every positional is a "safe identifier" (letters, digits,
//     `-`, `_`, `.`) — no `:`, no `/`, no `gs://…`, no path traversal
//   - VerbPosition identifies which positional carries the action:
//   - VerbLast (gcloud, gsutil, bq, terraform): noun-verb shape —
//     `gcloud projects list` has verb `list` at the tail.
//   - VerbFirst (kubectl, docker, firebase): verb-noun shape —
//     `kubectl get pods` has verb `get` at the head.
//     Exactly one position is checked per rule (no "first or last"
//     fallback) because that fallback is a bypass: a user can pad
//     any destructive noun-verb command with a trailing SafeVerb
//     (`kubectl delete pod get`) and vice versa.
//   - no ForbidFlags present (impersonation, credential override,
//     account override, etc.)
//
// Distinct from AnchoredCommand (which checks the FIRST positional
// and refuses all redirects) because gcloud/gsutil/bq/kubectl read
// shapes put the verb last and frequently stream via `2>&1`.
//
// The safe-identifier gate is deliberately strict: `gsutil ls
// gs://my-bucket` has `gs://my-bucket` as its tail positional and
// fails the check. Users wanting bucket-specific ops get the LLM
// tier (or the user-prompt default). This avoids building a
// per-CLI argument parser just to auto-allow reads.
type NestedSubcommandAllow struct {
	RuleName     string
	Programs     []string
	SafeVerbs    []string
	VerbPosition VerbPosition
	// ForbidVerbs rejects the rule if ANY positional matches one of
	// these. Defense-in-depth against the "SafeVerb padding" bypass
	// in noun-verb CLIs: `gcloud projects create list` has `list`
	// at the tail (a SafeVerb) but `create` in the middle, so
	// ForbidVerbs=[create, delete, deploy, …] rejects. Keeps the
	// rule type independent of per-CLI argument parsers.
	ForbidVerbs []string
	ForbidFlags []string
}

// VerbPosition selects which positional in a command is the verb
// anchor. Zero-value is VerbLast (matches gcloud/terraform/bq
// noun-verb shape).
type VerbPosition int

const (
	// VerbLast — verb is the last positional (noun-verb CLIs).
	// Default because it's how gcloud/gsutil/bq/terraform work.
	VerbLast VerbPosition = iota
	// VerbFirst — verb is the first positional (verb-noun CLIs:
	// kubectl, oc, docker, firebase).
	VerbFirst
)

func (r *NestedSubcommandAllow) Name() string { return r.RuleName }
func (r *NestedSubcommandAllow) Kind() string { return "nested_subcommand_allow" }

func (r *NestedSubcommandAllow) Eval(p *shellparse.Parsed) (Verdict, string) {
	f := p.Features
	if f.HasPipe || f.HasSubshell || f.HasCmdSub || f.HasProcSub ||
		f.HasBackground || f.HasBinaryOp || f.HasMultiStmt {
		return NoMatch, ""
	}
	if f.HasRedirect && !p.OnlyStderrMergeRedirect() {
		return NoMatch, ""
	}
	if len(p.Calls) != 1 || !plainCallStmt(p) {
		return NoMatch, ""
	}
	c := p.Calls[0]
	if c.Nesting != shellparse.NestTopLevel || c.HasUnresolved {
		return NoMatch, ""
	}
	if !stringIn(c.Program, r.Programs) && !stringIn(baseProgram(c.Program), r.Programs) {
		return NoMatch, ""
	}
	if len(c.Positional) == 0 {
		return NoMatch, ""
	}
	for _, pos := range c.Positional {
		if !isSafeIdentifier(pos) {
			return NoMatch, ""
		}
		// Defense-in-depth: reject if any positional looks like a
		// destructive verb, regardless of its position. Closes the
		// SafeVerb-padding bypass (`gcloud projects create list` —
		// `list` at the tail satisfies VerbLast, but `create` in
		// the middle is the real action).
		if stringIn(pos, r.ForbidVerbs) {
			return NoMatch, ""
		}
	}
	var verb string
	switch r.VerbPosition {
	case VerbFirst:
		verb = c.Positional[0]
	case VerbLast:
		verb = c.Positional[len(c.Positional)-1]
	default:
		return NoMatch, ""
	}
	if !stringIn(verb, r.SafeVerbs) {
		return NoMatch, ""
	}
	for _, forbidden := range r.ForbidFlags {
		if anchoredFlagForbidden(c.Flags, forbidden) {
			return NoMatch, ""
		}
	}
	return Match, r.RuleName
}

// isSafeIdentifier returns true when s is a bare identifier
// (letters, digits, `-`, `_`, `.`). Blocks path traversal, URLs
// (`gs://…`), resource selectors (`projects/foo`), command
// substitution remnants, etc. in positional args.
func isSafeIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

// --- GitConfigWrite: block rule for `git config` writes.
//
// `git config` writes to gitconfig files (setting core.hooksPath,
// user.signingkey, remote urls, etc.) — a supply-chain attack surface.
// Tier-2 `git-readonly` allows `git config` for the read shapes; this
// tier-1 rule carves out the write shapes:
//
//   Deny flags (always write): --add, --unset, --unset-all,
//     --replace-all, --rename-section, --remove-section, --edit, -e
//   Read flags (clear intent): --list, -l, --get, --get-all,
//     --get-regexp, --get-urlmatch, --show-origin, --show-scope
//   Else: count positionals after "config". 0-1 = read, 2+ = write.
//
// `--file <path>` / `-f <path>` is always-deny — the file-override
// shape is rare and adjacent-value parsing would need to skip the
// path token when counting positionals. Easier to refuse entirely;
// users needing it can get an LLM approval.
//
// Scope modifiers (--global, --system, --local, --worktree,
// --default) don't change the read/write classification; ignored.

// GitConfigWrite blocks write shapes of `git config`.
type GitConfigWrite struct {
	RuleName string
	Reason   string
}

func (r *GitConfigWrite) Name() string { return r.RuleName }
func (r *GitConfigWrite) Kind() string { return "git_config_write" }

var gitConfigDenyFlags = map[string]struct{}{
	"--add": {}, "--unset": {}, "--unset-all": {},
	"--replace-all":    {},
	"--rename-section": {}, "--remove-section": {},
	"--edit": {}, "-e": {},
}

var gitConfigReadFlags = map[string]struct{}{
	"--list": {}, "-l": {},
	"--get": {}, "--get-all": {}, "--get-regexp": {},
	"--get-urlmatch": {}, "--show-origin": {}, "--show-scope": {},
}

var gitConfigFileFlags = map[string]struct{}{
	"--file": {}, "-f": {},
}

func (r *GitConfigWrite) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if baseProgram(c.Program) != "git" && c.Program != "git" {
			continue
		}
		if len(c.Positional) == 0 || c.Positional[0] != "config" {
			continue
		}
		// Always-deny flags.
		for _, f := range c.Flags {
			if _, bad := gitConfigDenyFlags[f]; bad {
				return Match, r.Reason
			}
			// `--edit` / `--unset-all` etc. may appear as `--flag=…`
			// theoretically (they don't take values, but be robust).
			if idx := strings.IndexByte(f, '='); idx > 0 {
				if _, bad := gitConfigDenyFlags[f[:idx]]; bad {
					return Match, r.Reason
				}
			}
			// --file / -f — always-deny shape.
			base := f
			if idx := strings.IndexByte(f, '='); idx > 0 {
				base = f[:idx]
			}
			if _, fileForm := gitConfigFileFlags[base]; fileForm {
				return Match, r.Reason
			}
		}
		// Read-flag carve-out: if any explicit read flag is present
		// and no deny flag matched, allow tier-2 to approve.
		hasRead := false
		for _, f := range c.Flags {
			base := f
			if idx := strings.IndexByte(f, '='); idx > 0 {
				base = f[:idx]
			}
			if _, r := gitConfigReadFlags[base]; r {
				hasRead = true
				break
			}
		}
		if hasRead {
			continue
		}
		// Positional count: "config" itself is Positional[0].
		// 0 extra positionals = list intent (safe).
		// 1 extra positional = read single key (safe).
		// 2+ extra positionals = write (deny).
		if len(c.Positional) >= 3 {
			return Match, r.Reason
		}
	}
	return NoMatch, ""
}

// --- GhApiMutation: block rule for `gh api` calls with mutating HTTP
// verbs. Distinct from NestedSubcommand because `-X DELETE` is
// adjacency-based (two tokens) and the flag is also spellable in
// multiple shapes: `-X DELETE`, `-XDELETE`, `--method DELETE`,
// `--request DELETE`.
//
// Fires when:
//   - program is `gh` (top-level)
//   - positional[0] == "api"
//   - AND any of:
//     - a Flag equals `-X<METHOD>` (short-form concat) with METHOD in MutatingVerbs
//     - FlagValue(`-X`,`--method`,`--request`) resolves to a MutatingVerb
//
// MutatingVerbs is typically {DELETE, POST, PATCH, PUT}. GET/HEAD don't
// mutate; OPTIONS is metadata.

// GhApiMutation blocks `gh api` calls with mutating HTTP methods.
type GhApiMutation struct {
	RuleName      string
	MutatingVerbs []string
	// AllowPathSuffixes lists API path suffixes that are explicitly safe to
	// mutate (e.g. "/reviews" for PR review creation). Checked against
	// positional[1] (the path after "api"). Must be non-empty strings.
	AllowPathSuffixes []string
	Reason            string
}

func (r *GhApiMutation) Name() string { return r.RuleName }
func (r *GhApiMutation) Kind() string { return "gh_api_mutation" }

func (r *GhApiMutation) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if c.Nesting != shellparse.NestTopLevel {
			continue
		}
		if baseProgram(c.Program) != "gh" && c.Program != "gh" {
			continue
		}
		if len(c.Positional) == 0 || c.Positional[0] != "api" {
			continue
		}
		if r.isAllowedPost(&c) {
			continue
		}
		// Short-form concat: `-XDELETE`, `-XPOST`, etc.
		for _, f := range c.Flags {
			if !strings.HasPrefix(f, "-X") || len(f) == 2 {
				continue
			}
			verb := f[2:]
			if stringIn(strings.ToUpper(verb), r.MutatingVerbs) {
				return Match, r.Reason
			}
		}
		// Space-separated: `-X DELETE`, `--method DELETE`, `--request DELETE`.
		if v, ok := c.FlagValue("-X", "--method", "--request"); ok {
			if stringIn(strings.ToUpper(v), r.MutatingVerbs) {
				return Match, r.Reason
			}
		}
	}
	return NoMatch, ""
}

// isAllowedPost returns true if this `gh api` call is a POST to a path that
// ends with one of AllowPathSuffixes. POST-only: PATCH/PUT on collection paths
// is unusual; DELETE on a collection path is never a GitHub API pattern.
func (r *GhApiMutation) isAllowedPost(c *shellparse.Call) bool {
	if len(r.AllowPathSuffixes) == 0 || len(c.Positional) < 2 {
		return false
	}
	verb, ok := c.FlagValue("-X", "--method", "--request")
	if !ok || strings.ToUpper(verb) != "POST" {
		return false
	}
	apiPath := c.Positional[1]
	for _, suffix := range r.AllowPathSuffixes {
		if suffix != "" && strings.HasSuffix(apiPath, suffix) {
			return true
		}
	}
	return false
}

// --- GitForcePush: block rule for force pushes to protected branches.

// GitForcePush blocks `git push --force`-family commands to protected branches.
type GitForcePush struct {
	RuleName          string
	ProtectedBranches []string
	Reason            string
}

func (r *GitForcePush) Name() string { return r.RuleName }
func (r *GitForcePush) Kind() string { return "git_force_push" }

func (r *GitForcePush) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if baseProgram(c.Program) != "git" {
			continue
		}
		// must be a push
		if len(c.Positional) == 0 || c.Positional[0] != "push" {
			continue
		}
		// must have a force-like flag
		hasForce := false
		for _, f := range c.Flags {
			if f == "-f" || f == "--force" || f == "--force-with-lease" || strings.HasPrefix(f, "--force-with-lease=") {
				hasForce = true
				break
			}
		}
		// also detect refspec-force syntax: `git push origin +main` (leading +)
		refspecForce := false
		for _, pos := range c.Positional[1:] {
			if strings.HasPrefix(pos, "+") && len(pos) > 1 {
				refspecForce = true
				break
			}
		}
		if !hasForce && !refspecForce {
			continue
		}
		// must target a protected branch — look for the branch name anywhere in
		// positional args after "push".
		for _, pos := range c.Positional[1:] {
			bare := strings.TrimPrefix(pos, "+")
			// strip refspec "src:dst" down to dst
			if idx := strings.Index(bare, ":"); idx >= 0 {
				bare = bare[idx+1:]
			}
			bare = strings.TrimPrefix(bare, "refs/heads/")
			if stringIn(bare, r.ProtectedBranches) {
				return Match, r.Reason
			}
		}
	}
	return NoMatch, ""
}

// GitDestructiveCheckout blocks `git checkout`/`git restore` calls whose
// pathspec is the whole working tree (a bare "." or "./"), with or without
// an explicit source ref. That form silently overwrites uncommitted
// changes on every tracked file under the given path — either with
// <ref>'s committed content (`git checkout main -- .`) or with the index's
// content (`git checkout .` / `git restore .`) — with no "you have local
// changes, are you sure" warning, unlike an ordinary branch-switching
// `git checkout <ref>`.
//
// Real incident (2026-07-22): `git checkout main -- .`, run to isolate one
// file before creating a new branch, silently discarded uncommitted work
// on ~20 unrelated tracked files from other in-progress sessions in the
// same repo. Narrow single-path forms (`git checkout main -- path/to/file.go`)
// are intentionally NOT blocked — the risk is specifically the broad
// whole-tree pathspec, not restoring a ref for one known file.
//
// Known limitation: only catches the literal "." / "./" pathspec, not
// shell-glob forms like `git checkout main -- *` that expand to "every
// file in cwd" before git ever sees them — those would need cwd-aware
// glob evaluation, out of scope for a static AST rule.
type GitDestructiveCheckout struct {
	RuleName string
	Reason   string
}

func (r *GitDestructiveCheckout) Name() string { return r.RuleName }
func (r *GitDestructiveCheckout) Kind() string { return "git_destructive_checkout" }

func (r *GitDestructiveCheckout) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if baseProgram(c.Program) != "git" {
			continue
		}
		if len(c.Positional) == 0 {
			continue
		}
		sub := c.Positional[0]
		if sub != "checkout" && sub != "restore" {
			continue
		}
		for _, pos := range c.Positional[1:] {
			// filepath.Clean normalizes trivial disguises like "././",
			// "./.", "a/.." down to ".", so those don't slip past a
			// literal string match. Empty string guard: Clean("") is
			// "." too, but an empty positional isn't a real pathspec.
			if pos != "" && filepath.Clean(pos) == "." {
				return Match, r.Reason
			}
		}
	}
	return NoMatch, ""
}

// --- PathAccess: block rule for commands that read/write specific paths.
// Conservative: only matches fully-resolved arguments. A command with
// unresolved $HOME-style expansion doesn't match (falls through to prompt).

// PathAccess blocks any call that touches a forbidden path.
// Used for ~/.ssh/id_* and /etc/shadow-style defenses.
type PathAccess struct {
	RuleName        string
	Paths           []string // glob-like; supports ~, *, **
	ExcludePrograms []string // programs allowed to access these paths (e.g. ssh, git)
	Reason          string

	// WriteOnly restricts the rule to fire ONLY when the path appears
	// as the TARGET of a redirection (`> path`, `>> path`, or a
	// ProcSubst target). Positional args and redirect SOURCES are
	// ignored. Used for persistence-tamper-style rules where reading
	// the path (`cat ~/.bashrc`) is harmless but writing
	// (`echo evil > ~/.bashrc`) establishes attacker persistence.
	WriteOnly bool
}

func (r *PathAccess) Name() string { return r.RuleName }
func (r *PathAccess) Kind() string { return "path_access" }

func (r *PathAccess) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if stringIn(baseProgram(c.Program), r.ExcludePrograms) {
			continue
		}
		// Positional args — existing behavior. Only consulted when
		// the call's positionals are fully resolved (conservative)
		// AND the rule is not WriteOnly (positional args are often
		// read targets for cat/grep/less etc.).
		if !r.WriteOnly && !c.HasUnresolved {
			for _, arg := range c.Positional {
				if arg == "" {
					continue
				}
				if PathMatchesAny(arg, r.Paths) {
					return Match, r.Reason
				}
			}
		}
		// Redirection words (Stmt.Redirs). `cat < ~/.ssh/id_rsa`
		// puts id_rsa here, not in Positional. In WriteOnly mode,
		// only target-direction redirs (`>`, `>>`) match — source
		// redirs (`<`) are reads.
		for _, rw := range c.RedirWords {
			if !rw.Resolved {
				continue
			}
			if r.WriteOnly && rw.Direction != shellparse.RedirTarget {
				continue
			}
			if PathMatchesAny(rw.Path, r.Paths) {
				return Match, r.Reason
			}
		}
		// ProcSubst-derived redirs. `tee >(cat > /etc/shadow)` writes
		// to /etc/shadow from inside the ProcSubst — flattened here.
		for _, rw := range c.DerivedRedirs {
			if !rw.Resolved {
				continue
			}
			if r.WriteOnly && rw.Direction != shellparse.RedirTarget {
				continue
			}
			if PathMatchesAny(rw.Path, r.Paths) {
				return Match, r.Reason
			}
		}
		// ProcSubst-derived inner calls. `diff <(cat ~/.ssh/id_rsa) /tmp/a`
		// has an inner `cat ~/.ssh/id_rsa` whose positional we need
		// to inspect. In WriteOnly mode, skip — inner positional
		// args are almost always read targets.
		if !r.WriteOnly {
			for _, dc := range c.DerivedCalls {
				if dc == nil || dc.HasUnresolved {
					continue
				}
				if stringIn(baseProgram(dc.Program), r.ExcludePrograms) {
					continue
				}
				for _, arg := range dc.Positional {
					if arg == "" {
						continue
					}
					if PathMatchesAny(arg, r.Paths) {
						return Match, r.Reason
					}
				}
			}
		}
	}
	return NoMatch, ""
}

// --- PipelineReadonly: an allow rule for read-only commands composed with
// pipes (`|`) to safe sinks and/or compound operators (`&&`, `||`, `;`).
//
// Handles the common shapes Claude and subagents produce that
// AnchoredCommand refuses because they include shell trickery:
//   git log --oneline -5 | head
//   git log --oneline origin/main..HEAD 2>&1
//   ls -la | grep foo
//   find . -name '*.go' | head -20
//   git log -5 && git status
//   echo hi; git status
//   claude-guard explain --last-n 50 2>&1 | head -200
//
// Every pipeline's head command must match one of InnerRules (a read-only
// anchored rule), and any subsequent calls in the same pipeline must be in
// SafePipeTargets (also read-only, no shell escapes). Rejects subshells,
// command substitution, process substitution, background jobs, and file
// redirects (fd-only rewirings like `2>&1` are harmless and permitted).
//
// Distinct from CdPrefixed: CdPrefixed allows a `cd <path>` lead-in and
// requires a binary op. PipelineReadonly covers every other compound /
// pipe shape — the two together cover the full space of safe read-only
// compound commands.

// PipelineReadonly matches compound/pipe commands where every head is a
// read-only program and every pipe tail is a safe sink.
type PipelineReadonly struct {
	RuleName        string
	InnerRules      []Rule
	SafePipeTargets []string // read-only programs allowed in pipe tails (no arg restrictions)
	// SafePipeTargetPaths allows programs in pipe tails when ALL their
	// positional args start with one of the given path prefixes.
	// Use for interpreters (python3, node) that are safe only when the
	// script being run lives in a trusted directory (e.g. Claude's scratchpad).
	SafePipeTargetPaths map[string][]string // program basename → allowed path prefixes
}

func (r *PipelineReadonly) Name() string { return r.RuleName }
func (r *PipelineReadonly) Kind() string { return "pipeline_readonly" }

func (r *PipelineReadonly) Eval(p *shellparse.Parsed) (Verdict, string) {
	f := p.Features
	// Reject shell features that can hide side effects or change program
	// semantics. fd-to-fd redirects (2>&1) and /dev/null output suppression
	// (2>/dev/null) are harmless and allowed.
	if f.HasSubshell || f.HasCmdSub || f.HasProcSub || f.HasBackground {
		return NoMatch, ""
	}
	if f.HasRedirect && !f.HasFdOnlyRedirects && !f.HasNullDevRedirects {
		return NoMatch, ""
	}
	if len(p.Pipelines) == 0 {
		return NoMatch, ""
	}
	// A simple single-call command with no shell features at all is
	// AnchoredCommand's job. PipelineReadonly covers the
	// compound/piped/fd-redirected shapes that AnchoredCommand
	// refuses. (We don't need to explicitly reject the simple
	// shape — AnchoredCommand will match it first — but staying out
	// of its lane keeps rule responsibilities clean.)
	if !f.HasPipe && !f.HasBinaryOp && !f.HasRedirect {
		return NoMatch, ""
	}
	// Calls in a for, while, until, if, case or { } body never become
	// pipelines, so they used to go unchecked: `git status && for i in 1;
	// do make deploy; done` was allowed on the strength of `git status`
	// alone. Every call outside the pipelines must now match an inner rule
	// on its own, and calls this walk cannot see at all (function bodies,
	// `time`) refuse the whole command.
	covered := map[*syntax.CallExpr]bool{}
	for _, pl := range p.Pipelines {
		for _, c := range pl {
			covered[c.Expr] = true
		}
	}
	realCalls := 0
	for i := range p.Calls {
		c := &p.Calls[i]
		if c.Expr != nil && len(c.Expr.Args) > 0 {
			realCalls++
		}
		if covered[c.Expr] {
			continue
		}
		if !r.matchesInnerRule(c) {
			return NoMatch, ""
		}
	}
	if len(p.AllCalls()) != realCalls {
		return NoMatch, ""
	}
	for _, pipeline := range p.Pipelines {
		if len(pipeline) == 0 {
			return NoMatch, ""
		}
		headCall := pipeline[0]
		if !r.matchesInnerRule(&headCall) {
			return NoMatch, ""
		}
		for _, tailCall := range pipeline[1:] {
			if tailCall.HasUnresolved {
				return NoMatch, ""
			}
			prog := baseProgram(tailCall.Program)
			if stringIn(prog, r.SafePipeTargets) {
				continue
			}
			// Path-restricted interpreter targets (e.g. python3 in scratchpad).
			if prefixes, ok := r.SafePipeTargetPaths[prog]; ok {
				if tailPipeProgramPathOK(tailCall.Positional, prefixes) {
					continue
				}
			}
			return NoMatch, ""
		}
	}
	return Match, r.RuleName
}

// tailPipeProgramPathOK returns true when every positional arg of a pipe-tail
// call starts with at least one of the allowed path prefixes. Empty positional
// list returns false (no script = nothing to allow).
func tailPipeProgramPathOK(positionals []string, prefixes []string) bool {
	if len(positionals) == 0 {
		return false
	}
	for _, pos := range positionals {
		// Reject path traversal before prefix check.
		if strings.Contains(pos, "..") {
			return false
		}
		matched := false
		for _, pfx := range prefixes {
			if strings.HasPrefix(pos, pfx) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func (r *PipelineReadonly) matchesInnerRule(c *shellparse.Call) bool {
	if c.Nesting != shellparse.NestTopLevel || c.HasUnresolved {
		return false
	}
	miniParsed := &shellparse.Parsed{
		Calls:     []shellparse.Call{*c},
		Pipelines: [][]shellparse.Call{{*c}},
		Features:  shellparse.Features{}, // all false — single clean call
	}
	for _, rule := range r.InnerRules {
		if verdict, _ := rule.Eval(miniParsed); verdict == Match {
			return true
		}
	}
	return false
}

// --- LoopReadonly: for-loop over literal tokens whose body only
// invokes read-only programs.
//
// Motivating shape:
//
//	for id in 19 20 21 22; do taufinity datasheet get $id; done
//
// AnchoredCommand refuses this because a for-loop has shell features
// (iterator expansion, multi-iteration side effects). PipelineReadonly
// refuses it because there's no pipeline. But the security question is
// really "does the loop body invoke a read-only allowed program?" — if
// yes, and the iteration count is bounded, the whole loop is just a
// sequence of pre-approved single calls.
//
// LoopReadonly expands the loop via shellparse.ExpandForLoop (which
// enforces the strict shape: literal iterator items, no shell
// features, simple-CallExpr body, only the iterator variable may be
// unresolved in body args) and requires EVERY synthesized body call
// across ALL iterations to match one of InnerRules.
//
// MaxIterations caps the iterator size so `for i in {1..1000000}` (if
// ever parsed as literal items) or `for id in $(seq 1 50000)` (would
// be rejected earlier for command substitution) can't bypass the
// structural-cost check. Default 50 when zero.
type LoopReadonly struct {
	RuleName      string
	InnerRules    []Rule
	MaxIterations int
}

func (r *LoopReadonly) Name() string { return r.RuleName }
func (r *LoopReadonly) Kind() string { return "loop_readonly" }

func (r *LoopReadonly) Eval(p *shellparse.Parsed) (Verdict, string) {
	maxIter := r.MaxIterations
	if maxIter <= 0 {
		maxIter = 50
	}
	exp, ok := shellparse.ExpandForLoop(p, maxIter)
	if !ok {
		return NoMatch, ""
	}
	for i := range exp.Calls {
		if !r.matchesInnerRule(&exp.Calls[i]) {
			return NoMatch, ""
		}
	}
	return Match, r.RuleName
}

func (r *LoopReadonly) matchesInnerRule(c *shellparse.Call) bool {
	if c.Nesting != shellparse.NestTopLevel || c.HasUnresolved {
		return false
	}
	miniParsed := &shellparse.Parsed{
		Calls:     []shellparse.Call{*c},
		Pipelines: [][]shellparse.Call{{*c}},
		Features:  shellparse.Features{},
	}
	for _, rule := range r.InnerRules {
		if verdict, _ := rule.Eval(miniParsed); verdict == Match {
			return true
		}
	}
	return false
}

// --- SedReadonly: sed invoked in a guaranteed read-only shape.
//
// GNU sed has escape hatches that make blanket allow-listing unsafe:
//   - `w <file>` / `W <file>` write to file from inside the script
//   - `r <file>` / `R <file>` read arbitrary files
//   - `e <cmd>` executes a shell command
//   - `-i` / `--in-place` rewrites the input file
//   - `-f <scriptfile>` loads an opaque script from disk
//
// This rule allows sed only when:
//   - `-n` (quiet / suppress default output) is present — ensures the
//     output is limited to what the script explicitly prints
//   - no `-i` / `--in-place` / `-f` / `--file` flag is present
//   - no positional (including the script) contains any of the
//     side-effecting sed command letters w/W/e/r/R. Conservative: a
//     regex pattern containing those letters (e.g. `/warn/p`) will
//     be rejected and fall through to the LLM / user prompt.
//
// Covers the common read shapes: `sed -n '60,100p' file`,
// `sed -n '10p' file`, `sed -n '/pattern/p' file` (when pattern
// contains no w/e/r letters).

// SedReadonly matches sed in a side-effect-free, print-only shape.
type SedReadonly struct {
	RuleName string
}

func (r *SedReadonly) Name() string { return r.RuleName }
func (r *SedReadonly) Kind() string { return "sed_readonly" }

func (r *SedReadonly) Eval(p *shellparse.Parsed) (Verdict, string) {
	f := p.Features
	if f.HasRedirect || f.HasPipe || f.HasSubshell || f.HasCmdSub ||
		f.HasProcSub || f.HasBackground || f.HasBinaryOp || f.HasMultiStmt {
		return NoMatch, ""
	}
	if len(p.Calls) != 1 || !plainCallStmt(p) {
		return NoMatch, ""
	}
	c := p.Calls[0]
	if c.Nesting != shellparse.NestTopLevel || c.HasUnresolved {
		return NoMatch, ""
	}
	if baseProgram(c.Program) != "sed" && c.Program != "sed" {
		return NoMatch, ""
	}
	// Parse flags: require -n, forbid -i/--in-place/-f/--file (incl.
	// combined short flags like `-ni`).
	hasN := false
	for _, fl := range c.Flags {
		if fl == "-n" || fl == "--quiet" || fl == "--silent" {
			hasN = true
			continue
		}
		if fl == "-i" || fl == "--in-place" || fl == "-f" || fl == "--file" {
			return NoMatch, ""
		}
		if strings.HasPrefix(fl, "--in-place=") || strings.HasPrefix(fl, "--file=") {
			return NoMatch, ""
		}
		// Combined short flags like `-ni`, `-in`, `-nf`.
		if strings.HasPrefix(fl, "-") && !strings.HasPrefix(fl, "--") && len(fl) > 1 {
			for _, ch := range fl[1:] {
				switch ch {
				case 'n':
					hasN = true
				case 'i', 'f':
					return NoMatch, ""
				}
			}
		}
	}
	if !hasN {
		return NoMatch, ""
	}
	// The first positional is the sed script. Subsequent positionals
	// are input file paths — not scanned (a filename like `/tmp/file`
	// would false-positive on the 'e' in "file").
	if len(c.Positional) == 0 {
		return NoMatch, ""
	}
	if containsSedEscape(c.Positional[0]) {
		return NoMatch, ""
	}
	return Match, r.RuleName
}

func containsSedEscape(script string) bool {
	for _, ch := range script {
		switch ch {
		case 'w', 'W', 'e', 'E', 'r', 'R':
			return true
		}
	}
	return false
}

// --- HeredocWrite ---

// HeredocWrite matches `cat > <path> <<'MARKER' ... MARKER`: a single
// statement that writes literal text (single-quoted delimiter, so no
// expansion in the body) to one file inside Roots.
//
// Exact match conditions:
//   - the whole script is one statement: no `&&`, `;`, pipe, background,
//     negation, subshell, command or process substitution
//   - the statement is a bare call of a program in Programs (no args,
//     no assignments)
//   - exactly two redirections: one `>` or `>>` (to stdout, fd 1) and one
//     `<<'MARKER'` / `<<-'MARKER'` with a single-quoted marker
//   - the target is a literal absolute path, contains no `..`, is
//     already clean, sits strictly inside one of Roots, its existing
//     parent directory resolves (symlinks followed) inside Roots, and the
//     target itself is not a symlink
//
// Roots used to be absent: any path tier 1 PathAccess did not block was
// allowed, including `.git/hooks/pre-commit`, a Makefile or an .envrc,
// which a later auto-allowed `git commit` / `go test` would execute.
type HeredocWrite struct {
	RuleName string
	Programs []string // programs that may appear as the writer (e.g. ["cat"])
	Roots    []string // clean absolute directories the target must sit inside
}

func (r *HeredocWrite) Name() string { return r.RuleName }
func (r *HeredocWrite) Kind() string { return "heredoc_write" }

func (r *HeredocWrite) Eval(p *shellparse.Parsed) (Verdict, string) {
	f := p.Features
	if !f.HasSingleQuotedHeredoc || f.HasMultiStmt || f.HasBinaryOp || f.HasPipe ||
		f.HasSubshell || f.HasCmdSub || f.HasProcSub || f.HasBackground || f.HasUnsafeEnv {
		return NoMatch, ""
	}
	if p.File == nil || len(p.File.Stmts) != 1 {
		return NoMatch, ""
	}
	stmt := p.File.Stmts[0]
	if stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown || len(stmt.Redirs) != 2 {
		return NoMatch, ""
	}
	ce, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Assigns) != 0 || len(ce.Args) != 1 || len(p.Calls) != 1 {
		return NoMatch, ""
	}
	head := p.Calls[0]
	if head.Nesting != shellparse.NestTopLevel || head.HasUnresolved {
		return NoMatch, ""
	}
	if !stringIn(head.Program, r.Programs) && !stringIn(baseProgram(head.Program), r.Programs) {
		return NoMatch, ""
	}
	var target string
	var sawOut, sawHdoc bool
	for _, rd := range stmt.Redirs {
		switch rd.Op {
		case syntax.RdrOut, syntax.AppOut:
			if sawOut || (rd.N != nil && rd.N.Value != "1") {
				return NoMatch, ""
			}
			t, ok := literalWordStrict(rd.Word)
			if !ok {
				return NoMatch, ""
			}
			target, sawOut = t, true
		case syntax.Hdoc, syntax.DashHdoc:
			if sawHdoc || rd.N != nil || !heredocMarkerSingleQuoted(rd.Word) {
				return NoMatch, ""
			}
			sawHdoc = true
		default:
			return NoMatch, ""
		}
	}
	if !sawOut || !sawHdoc || !r.targetInRoots(target) {
		return NoMatch, ""
	}
	return Match, r.RuleName
}

// targetInRoots applies the path conditions documented on HeredocWrite.
func (r *HeredocWrite) targetInRoots(target string) bool {
	return pathInScratchRoots(target, r.Roots)
}

// pathInScratchRoots reports whether target is a clean absolute path strictly
// inside one of roots, without a symlink at the target or in its nearest
// existing ancestor that leads outside them.
func pathInScratchRoots(target string, roots []string) bool {
	if !filepath.IsAbs(target) || strings.Contains(target, "..") || filepath.Clean(target) != target {
		return false
	}
	if !shellparse.PathWithin(target, roots) || stringIn(target, roots) {
		return false
	}
	if fi, err := os.Lstat(target); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	// The nearest existing ancestor must resolve inside a root too, so a
	// symlinked directory inside the scratch tree cannot point outside it.
	dir := filepath.Dir(target)
	for {
		if _, err := os.Lstat(dir); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
	if !shellparse.PathWithin(dir, roots) {
		// Not even the root exists yet, so nothing inside it can be a
		// symlink; the lexical check above is the whole answer.
		return true
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	return shellparse.PathWithin(real, resolvedRoots(roots))
}

// resolvedRoots returns roots plus their symlink-resolved forms
// (/tmp/x and /private/tmp/x on macOS).
func resolvedRoots(roots []string) []string {
	out := append([]string(nil), roots...)
	for _, root := range roots {
		if real, err := filepath.EvalSymlinks(root); err == nil && real != root {
			out = append(out, real)
		}
	}
	return out
}

// literalWordStrict flattens a word made only of literal text and quotes.
func literalWordStrict(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch pt := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(pt.Value, "*?[~$`\\") {
				return "", false
			}
			b.WriteString(pt.Value)
		case *syntax.SglQuoted:
			if pt.Dollar {
				return "", false
			}
			b.WriteString(pt.Value)
		case *syntax.DblQuoted:
			for _, inner := range pt.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok || strings.ContainsAny(lit.Value, "$`\\") {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), b.Len() > 0
}

// heredocMarkerSingleQuoted reports whether a heredoc marker word is
// entirely 'single-quoted', which disables expansion in the body.
func heredocMarkerSingleQuoted(w *syntax.Word) bool {
	if w == nil || len(w.Parts) != 1 {
		return false
	}
	sq, ok := w.Parts[0].(*syntax.SglQuoted)
	return ok && !sq.Dollar && sq.Value != ""
}

// --- helpers ---

func stringIn(s string, list []string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// baseProgram returns the base name of a program path, so `/bin/rm` and `rm`
// are both recognised as "rm".
func baseProgram(prog string) string {
	if prog == "" {
		return ""
	}
	return filepath.Base(prog)
}

// flagsMatchAllGroups returns true when every group in `groups` has at least
// one of its members present in `flags`. An empty groups list matches vacuously.
func flagsMatchAllGroups(flags []string, groups [][]string) bool {
	if len(groups) == 0 {
		return true
	}
	for _, group := range groups {
		if !flagsMatchGroup(flags, group) {
			return false
		}
	}
	return true
}

func flagsMatchGroup(flags, group []string) bool {
	// Also handle combined short flags like `-rf` meaning `-r` and `-f`.
	combined := map[rune]bool{}
	for _, f := range flags {
		if strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && len(f) > 1 {
			for _, r := range f[1:] {
				combined[r] = true
			}
		}
	}
	for _, want := range group {
		for _, f := range flags {
			if f == want {
				return true
			}
		}
		if strings.HasPrefix(want, "-") && !strings.HasPrefix(want, "--") && len(want) == 2 {
			if combined[rune(want[1])] {
				return true
			}
		}
	}
	return false
}

// pathMatchesAny returns true if arg lexically refers to any of the paths.
// Paths may use:
//   - literal prefixes: "/etc/shadow"
//   - tilde: "~/.ssh/id_"
//   - single-star globs: "~/.ssh/id_*"
//   - double-star globs: "**/.ssh/id_*"
//
// The match is conservative — it only covers paths we can resolve statically.
// A literal string starting with ~ is expanded to $HOME if set, else to /root.
//
// Because normalizePath folds a literal home prefix (`/Users/robin`)
// into the symbolic `$HOME` form, a path like `/Users/robin` that
// should match a `/Users` parent-dir rule would miss. To preserve both
// intents — rules written with `~/` matching expanded literals AND
// rules written with `/Users` matching subpaths — we try the match
// against BOTH forms: the fully-normalized arg AND the arg with only
// lexical (filepath.Clean) normalization applied.
func PathMatchesAny(arg string, paths []string) bool {
	normArg := normalizePath(arg)
	lexArg := arg
	if strings.HasPrefix(lexArg, "/") {
		lexArg = filepath.Clean(lexArg)
	}
	for _, p := range paths {
		normP := normalizePath(p)
		if matchGlobOrPrefix(normArg, normP) {
			return true
		}
		// Fallback: match the lexically-cleaned (non-home-folded) arg.
		// Ensures `/Users/<user>` still matches a `/Users` pattern.
		if lexArg != normArg && matchGlobOrPrefix(lexArg, normP) {
			return true
		}
	}
	return false
}

// normalizePath canonicalizes a path arg or pattern for comparison:
//   - tilde expansion: `~` and `~/foo` → `$HOME` / `$HOME/foo`
//   - literal-home fold-in: `/Users/robin/foo` → `$HOME/foo` (when
//     the current process's home dir prefix matches). Catches shell-
//     expanded forms; a rule written as `~/.bashrc` also matches
//     `/Users/<user>/.bashrc`.
//   - lexical cleanup (absolute paths only): `/tmp/../etc` → `/etc`,
//     `/./etc` → `/etc`, `//etc` → `/etc`
//
// Relative paths and tilde-prefixed paths are not run through
// filepath.Clean because Clean strips leading `./` and can mangle
// glob-bearing patterns like `~/.ssh/id_*`.
func normalizePath(p string) string {
	if p == "" {
		return p
	}
	if strings.HasPrefix(p, "/") {
		p = filepath.Clean(p)
	}
	if strings.HasPrefix(p, "~/") {
		// Treat ~ as $HOME symbolically. Matchers compare symbolic forms.
		return "$HOME/" + p[2:]
	}
	if p == "~" {
		return "$HOME"
	}
	// Fold-in: `/Users/robin/.bashrc` → `$HOME/.bashrc` so rules
	// written with `~/` catch shell-expanded literal paths too. Done
	// AFTER filepath.Clean so `/Users/robin/../other` has been
	// resolved to `/Users/other` first (which won't fold in).
	if userHome != "" {
		if p == userHome {
			return "$HOME"
		}
		if strings.HasPrefix(p, userHome+"/") {
			return "$HOME" + p[len(userHome):]
		}
	}
	return p
}

func matchGlobOrPrefix(arg, pattern string) bool {
	// **/ suffix-anywhere match
	if strings.HasPrefix(pattern, "**/") {
		needle := pattern[3:]
		// Simple implementation: match against any suffix
		parts := strings.Split(arg, "/")
		for i := range parts {
			suffix := strings.Join(parts[i:], "/")
			if ok, _ := filepath.Match(needle, suffix); ok {
				return true
			}
			if strings.HasPrefix(suffix, trimStar(needle)) && !strings.ContainsAny(needle, "*?") {
				return true
			}
		}
		return false
	}
	// glob match
	if strings.ContainsAny(pattern, "*?") {
		if ok, _ := filepath.Match(pattern, arg); ok {
			return true
		}
		// Also check prefix-only (pattern ending in "*" should match all extensions)
		if strings.HasSuffix(pattern, "*") {
			if strings.HasPrefix(arg, strings.TrimSuffix(pattern, "*")) {
				return true
			}
		}
		return false
	}
	// literal prefix match. On darwin the default APFS system volume is
	// case-insensitive, so `rm -rf /Etc` and `rm -rf /ETC` resolve to
	// the same inode as `/etc` at the kernel layer — compare in lower-
	// case so our safety rules agree. On Linux, keep exact-case match
	// (ext4/xfs default to case-sensitive).
	if runtime.GOOS == "darwin" {
		la, lp := strings.ToLower(arg), strings.ToLower(pattern)
		return la == lp || strings.HasPrefix(la, lp+"/")
	}
	return arg == pattern || strings.HasPrefix(arg, pattern+"/")
}

func trimStar(s string) string {
	return strings.TrimRight(s, "*")
}

// --- Copy-onto-executable matcher ---

// CopyOntoExecutable blocks commands that rewrite a file in place at a
// path where executables live. It checks only the DESTINATION (the last
// positional), so copying *out of* a bin directory stays allowed.
//
// Why this is a tier-1 deny and not a warning: `cp` opens the
// destination with O_TRUNC and rewrites it in place, keeping the same
// inode. macOS validates code pages lazily against the vnode, and Go
// binaries are ad-hoc signed, so an in-place rewrite invalidates the
// cached page hashes and the kernel SIGKILLs every process running that
// image. When the target is claude-guard itself — which runs as a
// PreToolUse hook, so a copy of it is live during essentially every
// Bash call — this kills the hook mid-decision. It dies before writing
// its JSON response and the session deadlocks on a hook that will never
// answer. See docs/install-safety.md.
//
// `install` (mkstemp + rename) and `mv` (rename) are safe: a new inode
// means already-running processes keep their vnode and finish cleanly.
// Both are deliberately absent from Programs.
type CopyOntoExecutable struct {
	RuleName string
	Programs []string
	// DestPrefixes: normalized path prefixes that hold executables.
	DestPrefixes []string
	Reason       string
}

func (r *CopyOntoExecutable) Name() string { return r.RuleName }
func (r *CopyOntoExecutable) Kind() string { return "blocked_command" }

func (r *CopyOntoExecutable) Eval(p *shellparse.Parsed) (Verdict, string) {
	for _, c := range p.Calls {
		if !stringIn(baseProgram(c.Program), r.Programs) && !stringIn(c.Program, r.Programs) {
			continue
		}
		// Need at least a source and a destination. A single positional
		// is malformed cp; nothing to block.
		if len(c.Positional) < 2 {
			continue
		}
		dest := normalizePath(c.Positional[len(c.Positional)-1])
		if dest == "" {
			continue
		}
		for _, prefix := range r.DestPrefixes {
			np := normalizePath(prefix)
			if dest == np || strings.HasPrefix(dest, strings.TrimSuffix(np, "/")+"/") {
				return Match, fmt.Sprintf("%s (destination %s)", r.Reason, c.Positional[len(c.Positional)-1])
			}
		}
	}
	return NoMatch, ""
}

// plainCallStmt reports whether a single-call script is that call as a
// statement of its own, not the body of a loop, if or `{ }`. Without it
// `for PATH in /tmp/evil; do git status; done` matched as `git status`.
// Synthetic single-call Parsed values (File == nil), built by the
// compound rules from one call, are plain calls by construction.
func plainCallStmt(p *shellparse.Parsed) bool {
	if p.File == nil {
		return true
	}
	if len(p.File.Stmts) != 1 {
		return false
	}
	_, ok := p.File.Stmts[0].Cmd.(*syntax.CallExpr)
	return ok
}
