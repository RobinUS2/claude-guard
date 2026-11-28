package shellparse

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Environment-assignment policy.
//
// Shell assignments are invisible to the call-based allow rules: a
// prefix assignment (`GIT_SSH_COMMAND='sh -c evil' git fetch`) lives in
// CallExpr.Assigns, not Args, and `export`/`declare` are DeclClause nodes,
// not CallExprs at all. Before this policy existed, both shapes let an
// allow rule approve the visible call while the assignment changed what
// that call actually runs (PATH, GIT_SSH_COMMAND, LD_PRELOAD, ...).
//
// The policy is deliberately a denylist of names that change which code
// runs, where traffic goes, or which identity is used, on top of a strict
// "the value is a literal" requirement. A few names that real traffic
// sets every day (PATH extension with trusted dirs, GOFLAGS=-p=N, a
// scratch GOCACHE) get a value-level check instead of a blanket no.

// unsafeEnvExact are names that are never safe to assign.
var unsafeEnvExact = map[string]bool{
	"HOME": true, "SHELL": true, "IFS": true, "CDPATH": true, "FPATH": true,
	"ENV": true, "BASH_ENV": true, "ZDOTDIR": true,
	"PS1": true, "PS2": true, "PS3": true, "PS4": true,
	"PROMPT_COMMAND": true, "PROMPT": true, "RPROMPT": true,
	"SHELLOPTS": true, "BASHOPTS": true, "GLOBIGNORE": true,
	"PAGER": true, "MANPAGER": true, "EDITOR": true, "VISUAL": true, "BROWSER": true,
	"LESSOPEN": true, "LESSCLOSE": true, "LESSKEY": true,
	"TMPDIR": true, "KUBECONFIG": true, "NETRC": true, "CURL_HOME": true, "WGETRC": true,
	"CC": true, "CXX": true, "CPP": true, "LD": true, "AR": true, "AS": true,
	"MAKE": true, "MAKEFLAGS": true, "MFLAGS": true,
	"PWD": true, "OLDPWD": true, "TERMINFO": true, "HISTFILE": true, "INPUTRC": true,
	"OPENSSL_CONF": true, "SUDO_ASKPASS": true,
}

// unsafeEnvPrefixes: whole families that configure tools we auto-allow
// (git, gh, gcloud, go, node, python) or the dynamic loader.
var unsafeEnvPrefixes = []string{
	"LD_", "DYLD_", "GIT_", "SSH_", "GPG", "GNUPG", "GH_", "GITHUB_",
	"GOOGLE_", "GCLOUD", "CLOUDSDK_", "BOTO", "AWS_", "AZURE_",
	"NPM_", "YARN_", "PNPM_", "NODE_", "PYTHON", "PIP_", "PERL", "RUBY", "GEM_", "BUNDLE_",
	"JAVA", "_JAVA", "JDK_", "MAVEN", "GRADLE", "CARGO_", "RUST",
	"BASH_", "ZSH", "XDG_", "DOCKER_", "COMPOSE_", "KUBE", "HELM_", "TF_", "TERRAFORM",
	"CGO_", "GO", "CLAUDE", "ANTHROPIC", "OPENAI", "GEMINI", "VAULT_", "OP_", "CF_",
}

// credentialEnvSuffixes: names that carry a credential. Exporting or
// prefixing one hands a chosen identity to the command; a plain shell
// variable of that name (TOKEN=$(cat f) && curl -H "…$TOKEN") does not.
var credentialEnvSuffixes = []string{
	"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "_PASS", "_PW",
	"CREDENTIALS", "CREDENTIAL", "_CREDS", "_AUTH", "_COOKIE",
}

// unsafeEnvSuffixes: endpoints, config/option injection.
var unsafeEnvSuffixes = []string{
	"PROXY", "_URL", "_URI", "_HOST", "_ENDPOINT",
	"CONFIG", "_OPTIONS", "_OPTS", "FLAGS", "PATH", "_HOME",
	"_EDITOR", "_PAGER", "_COMMAND", "_CMD", "_ASKPASS", "_PRELOAD", "_LIBRARY",
}

// envValueChecks are names in a denied family whose value can be checked
// precisely. They run before the denylist.
var envValueChecks = map[string]func(w *syntax.Word) bool{
	"PATH":        pathValueSafe,
	"GOFLAGS":     goflagsValueSafe,
	"GOCACHE":     scratchDirValueSafe,
	"GOMODCACHE":  scratchDirValueSafe,
	"GOTMPDIR":    scratchDirValueSafe,
	"CGO_ENABLED": literalValue(regexp.MustCompile(`^[01]$`)),
	"GOOS":        literalValue(regexp.MustCompile(`^[a-z0-9]+$`)),
	"GOARCH":      literalValue(regexp.MustCompile(`^[a-z0-9]+$`)),
	"GOMAXPROCS":  literalValue(regexp.MustCompile(`^[0-9]+$`)),
	"GOTRACEBACK": literalValue(regexp.MustCompile(`^[a-z]+$`)),
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// EnvNameSafe reports whether assigning NAME can change which code a
// later command runs, where it connects, or as whom. Case-insensitive:
// curl honours http_proxy as well as HTTP_PROXY.
func EnvNameSafe(name string) bool {
	if !behaviourNameSafe(name) {
		return false
	}
	u := strings.ToUpper(name)
	for _, s := range credentialEnvSuffixes {
		if strings.HasSuffix(u, s) {
			return false
		}
	}
	return true
}

// behaviourNameSafe is EnvNameSafe without the credential-name check.
func behaviourNameSafe(name string) bool {
	if !envNameRe.MatchString(name) {
		return false
	}
	u := strings.ToUpper(name)
	if u == "PATH" || unsafeEnvExact[u] {
		return false
	}
	for _, p := range unsafeEnvPrefixes {
		if strings.HasPrefix(u, p) {
			return false
		}
	}
	for _, s := range unsafeEnvSuffixes {
		if strings.HasSuffix(u, s) {
			return false
		}
	}
	return true
}

// AssignSafe reports whether a single assignment (prefix, plain or
// export) is harmless: a plain NAME=value with a literal value and a
// name outside the denylist, or one of the value-checked names.
func AssignSafe(a *syntax.Assign) bool {
	if a == nil || a.Name == nil || a.Naked || a.Append || a.Index != nil || a.Array != nil {
		return false
	}
	if check, ok := envValueChecks[a.Name.Value]; ok {
		return a.Value != nil && check(a.Value)
	}
	if !EnvNameSafe(a.Name.Value) {
		return false
	}
	_, ok := LiteralAssignValue(a.Value)
	return ok
}

// plainAssignSafe judges a statement-level `NAME=value` (no command, no
// export) for the whole-command tier 2 check. Such a variable reaches a
// child only if NAME is already exported or is a shell-special name, so
// only the behaviour-changing names matter; the value may be anything
// the other rules accept (command substitution is judged by them). The
// compound evaluation's neutral segments still demand AssignSafe.
func plainAssignSafe(a *syntax.Assign) bool {
	if a == nil || a.Name == nil || a.Naked || a.Index != nil {
		return false
	}
	if check, ok := envValueChecks[a.Name.Value]; ok {
		return a.Value != nil && !a.Append && a.Array == nil && check(a.Value)
	}
	return behaviourNameSafe(a.Name.Value)
}

// LiteralAssignValue returns the value of an assignment word when it is a
// plain literal: unquoted text, '…', or "…" with no expansion inside.
// No $, no backticks, no $(…), no glob characters, no tilde. An absent
// value (`X=`) is the empty literal.
func LiteralAssignValue(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", true
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[~`$") {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok || strings.ContainsAny(lit.Value, "`$") {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

func literalValue(re *regexp.Regexp) func(w *syntax.Word) bool {
	return func(w *syntax.Word) bool {
		v, ok := LiteralAssignValue(w)
		return ok && re.MatchString(v)
	}
}

// goflagsFieldRe lists GOFLAGS fields that only tune parallelism, test
// selection or build metadata. -exec, -toolexec, -overlay, -modfile and
// friends would run or substitute code, so they are absent.
var goflagsFieldRe = regexp.MustCompile(`^-(p=[0-9]+|count=[0-9]+|race|short|v|trimpath|mod=(mod|readonly|vendor)|buildvcs=(true|false)|tags=[A-Za-z0-9_,.]+|timeout=[0-9]+[smh])$`)

func goflagsValueSafe(w *syntax.Word) bool {
	v, ok := LiteralAssignValue(w)
	if !ok {
		return false
	}
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if !goflagsFieldRe.MatchString(f) {
			return false
		}
	}
	return true
}

// ScratchRoots are the session-isolated scratch trees Claude Code writes
// to. Both spellings: /tmp is a symlink to /private/tmp on macOS.
var ScratchRoots = []string{"/private/tmp/claude-501", "/tmp/claude-501"}

// scratchDirValueSafe accepts a literal absolute path inside a scratch
// root (a Go build cache there cannot poison the user's real cache).
func scratchDirValueSafe(w *syntax.Word) bool {
	v, ok := LiteralAssignValue(w)
	if !ok || strings.Contains(v, "..") || !filepath.IsAbs(v) {
		return false
	}
	return PathWithin(filepath.Clean(v), ScratchRoots)
}

// trustedPathDirs are PATH entries that are already on a normal macOS
// developer PATH. "~" marks the home directory.
var trustedPathDirs = []*regexp.Regexp{
	regexp.MustCompile(`^/opt/homebrew/(s?bin|opt/[A-Za-z0-9@._+-]+/bin)$`),
	regexp.MustCompile(`^/usr/local/(s?bin|go/bin)$`),
	regexp.MustCompile(`^/(usr/)?s?bin$`),
	regexp.MustCompile(`^~/(bin|go/bin|\.local/bin|\.claude/bin|\.cargo/bin|\.nvm/versions/node/v[0-9.]+/bin)$`),
}

// pathValueSafe accepts PATH values built only from $PATH and trusted
// directories, e.g. PATH="/opt/homebrew/bin:$HOME/go/bin:$PATH". An
// empty entry (which means the current directory), a relative entry or
// any other directory makes it unsafe.
func pathValueSafe(w *syntax.Word) bool {
	const pathMarker = "\x00PATH\x00"
	home, _ := os.UserHomeDir()
	var b strings.Builder
	var walk func(parts []syntax.WordPart) bool
	walk = func(parts []syntax.WordPart) bool {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				if strings.ContainsAny(p.Value, "*?[`$") {
					return false
				}
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				if p.Dollar {
					return false
				}
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				if !walk(p.Parts) {
					return false
				}
			case *syntax.ParamExp:
				if !simpleParam(p) {
					return false
				}
				switch p.Param.Value {
				case "PATH":
					b.WriteString(pathMarker)
				case "HOME":
					b.WriteString("~")
				default:
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	if w == nil || !walk(w.Parts) {
		return false
	}
	for _, entry := range strings.Split(b.String(), ":") {
		if entry == pathMarker {
			continue
		}
		if home != "" && strings.HasPrefix(entry, home+"/") {
			entry = "~" + strings.TrimPrefix(entry, home)
		}
		ok := false
		for _, re := range trustedPathDirs {
			if re.MatchString(entry) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// simpleParam mirrors syntax.ParamExp.simple(): $name or ${name} with no
// operator, index, slice, replacement or length.
func simpleParam(p *syntax.ParamExp) bool {
	return p.Param != nil && p.Flags == nil &&
		!p.Excl && !p.Length && !p.Width && !p.IsSet &&
		p.NestedParam == nil && p.Index == nil &&
		len(p.Modifiers) == 0 && p.Slice == nil &&
		p.Repl == nil && p.Names == 0 && p.Exp == nil
}

// PathWithin reports whether p equals or sits below one of roots. Both
// sides must already be clean absolute paths.
func PathWithin(p string, roots []string) bool {
	for _, r := range roots {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

// hasUnsafeEnv reports whether the script contains an assignment the
// policy rejects, or a declaration builtin other than a safe `export`.
// declare/local/readonly/typeset can set attributes (-x exports, -n
// makes a nameref) that a name check alone cannot reason about.
func hasUnsafeEnv(f *syntax.File) bool {
	unsafe := false
	syntax.Walk(f, func(node syntax.Node) bool {
		if unsafe {
			return false
		}
		switch n := node.(type) {
		case *syntax.CallExpr:
			plain := len(n.Args) == 0 // `X=…` on its own: a shell variable, not exported
			for _, a := range n.Assigns {
				if plain && plainAssignSafe(a) {
					continue
				}
				if !AssignSafe(a) {
					unsafe = true
				}
			}
		case *syntax.DeclClause:
			if n.Variant == nil || n.Variant.Value != "export" || len(n.Args) == 0 {
				unsafe = true
				return false
			}
			for _, a := range n.Args {
				if !AssignSafe(a) {
					unsafe = true
				}
			}
		}
		return !unsafe
	})
	return unsafe
}
