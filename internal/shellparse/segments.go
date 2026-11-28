package shellparse

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Segments splits a script into the statements joined at top level by
// `;`, a newline or `&&`, in execution order. It returns ok=false when
// the script is not purely such a chain: any `||`, a backgrounded,
// negated or coprocess statement, or redirections attached to a whole
// `a && b` group. Pipelines, subshells and redirections inside a
// segment are left for the per-segment evaluation to judge.
//
// `||` is refused on purpose (the compound allow was specified for
// `&&` and `;` only), even though `a || b` runs a subset of what
// `a; b` runs.
func Segments(p *Parsed) ([]*syntax.Stmt, bool) {
	if p == nil || p.File == nil {
		return nil, false
	}
	return SegmentsOf(p.File.Stmts)
}

// SegmentsOf is Segments for a statement list, e.g. a loop body.
func SegmentsOf(stmts []*syntax.Stmt) ([]*syntax.Stmt, bool) {
	if len(stmts) == 0 {
		return nil, false
	}
	var out []*syntax.Stmt
	var add func(s *syntax.Stmt) bool
	add = func(s *syntax.Stmt) bool {
		if s == nil || s.Cmd == nil || s.Background || s.Coprocess || s.Disown || s.Negated {
			return false
		}
		if bin, ok := s.Cmd.(*syntax.BinaryCmd); ok {
			switch bin.Op {
			case syntax.AndStmt:
				if len(s.Redirs) > 0 {
					return false
				}
				return add(bin.X) && add(bin.Y)
			case syntax.OrStmt:
				return false
			}
		}
		out = append(out, s)
		return true
	}
	for _, s := range stmts {
		if !add(s) {
			return nil, false
		}
	}
	return out, true
}

// SubstValueRe is the character set a literal variable value must stay
// within to be substituted for `$NAME` in a later segment. Inside it an
// unquoted expansion and the literal text mean the same thing in bash
// and zsh: no whitespace (word splitting), no glob or brace characters,
// no quotes, no `$`/backtick, no `#` (comment at word start), no `~`.
// A leading `=` is excluded separately (zsh `=cmd` expansion).
var SubstValueRe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+,=-]+$`)

// SubstitutableValue reports whether v may replace `$NAME` textually.
func SubstitutableValue(v string) bool {
	return v != "" && !strings.HasPrefix(v, "=") && SubstValueRe.MatchString(v)
}

// ParseStmt renders one statement as a standalone script, replacing
// every simple `$NAME` / `${NAME}` whose name is in vars with its value,
// and parses the result. The input AST is not modified. Values must
// already satisfy SubstitutableValue; the caller owns that check.
func ParseStmt(stmt *syntax.Stmt, vars map[string]string) (*Parsed, error) {
	var b strings.Builder
	if err := syntax.NewPrinter().Print(&b, stmt); err != nil {
		return nil, err
	}
	if len(vars) == 0 {
		return Parse(b.String())
	}
	// Work on a fresh AST so the caller's tree stays untouched.
	fresh, err := syntax.NewParser(syntax.KeepComments(true)).Parse(strings.NewReader(b.String()), "")
	if err != nil {
		return nil, err
	}
	changed := false
	// Never substitute into a program slot: `for cmd in ls cat; do $cmd
	// /tmp; done` stays unresolved and is left to a prompt, as the corpus
	// has always required for a variable in program position.
	programWords := map[*syntax.Word]bool{}
	syntax.Walk(fresh, func(node syntax.Node) bool {
		if ce, ok := node.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
			programWords[ce.Args[0]] = true
		}
		return true
	})
	subst := func(parts []syntax.WordPart) {
		for i, part := range parts {
			pe, ok := part.(*syntax.ParamExp)
			if !ok || !simpleParam(pe) {
				continue
			}
			if v, ok := vars[pe.Param.Value]; ok {
				parts[i] = &syntax.Lit{ValuePos: pe.Pos(), ValueEnd: pe.End(), Value: v}
				changed = true
			}
		}
	}
	syntax.Walk(fresh, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Word:
			if programWords[n] {
				return false // skip the program word and anything inside it
			}
			subst(n.Parts)
		case *syntax.DblQuoted:
			subst(n.Parts)
		}
		return true
	})
	if !changed {
		return Parse(b.String())
	}
	b.Reset()
	if err := syntax.NewPrinter().Print(&b, fresh); err != nil {
		return nil, err
	}
	return Parse(b.String())
}

// onlyHarmlessRedirs reports whether every redirection on stmt is `>`
// or `>>` to /dev/null, or an fd duplicate like 2>&1.
func onlyHarmlessRedirs(stmt *syntax.Stmt) bool {
	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.DplOut, syntax.DplIn:
			if !IsFdDup(r) {
				return false
			}
		case syntax.RdrOut, syntax.AppOut:
			if lit, ok := resolveWord(r.Word); !ok || lit != "/dev/null" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// LiteralForLoop matches `for NAME in w1 w2 …; do BODY; done` where every
// word is a literal SubstitutableValue (so the shell neither splits nor
// globs it and an item is exactly what `$NAME` will hold), with at most
// maxItems items and no redirection on the loop. It returns the variable,
// the items and the body.
func LiteralForLoop(stmt *syntax.Stmt, maxItems int) (string, []string, []*syntax.Stmt, bool) {
	if stmt == nil || len(stmt.Redirs) > 0 {
		return "", nil, nil, false
	}
	fc, ok := stmt.Cmd.(*syntax.ForClause)
	if !ok || fc.Select {
		return "", nil, nil, false
	}
	wi, ok := fc.Loop.(*syntax.WordIter)
	if !ok || wi.Name == nil || !wi.InPos.IsValid() || len(wi.Items) == 0 || len(wi.Items) > maxItems || len(fc.Do) == 0 {
		return "", nil, nil, false
	}
	items := make([]string, 0, len(wi.Items))
	for _, w := range wi.Items {
		v, ok := LiteralAssignValue(w)
		if !ok || !SubstitutableValue(v) {
			return "", nil, nil, false
		}
		items = append(items, v)
	}
	return wi.Name.Value, items, fc.Do, true
}

// AssignOnly returns the assignments of a statement that is nothing but
// `A=1 B=2` (no program, no redirections), or ok=false.
func AssignOnly(stmt *syntax.Stmt) ([]*syntax.Assign, bool) {
	if stmt == nil || len(stmt.Redirs) > 0 {
		return nil, false
	}
	ce, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Args) != 0 || len(ce.Assigns) == 0 {
		return nil, false
	}
	return ce.Assigns, true
}

// ExportOnly returns the assignments of a statement that is nothing but
// `export A=1 B=2`, or ok=false.
func ExportOnly(stmt *syntax.Stmt) ([]*syntax.Assign, bool) {
	if stmt == nil || len(stmt.Redirs) > 0 {
		return nil, false
	}
	dc, ok := stmt.Cmd.(*syntax.DeclClause)
	if !ok || dc.Variant == nil || dc.Variant.Value != "export" || len(dc.Args) == 0 {
		return nil, false
	}
	return dc.Args, true
}

// CdTarget returns the literal argument of a statement that is exactly
// `cd <word>`: one argument, no flags, no assignments, no expansion, and
// no redirections other than output to /dev/null or an fd duplicate
// (`cd x 2>/dev/null`). Returns ok=false for anything else, including
// `cd`, `cd -`, `cd -P x` and zsh's two-argument `cd old new`.
func CdTarget(stmt *syntax.Stmt) (string, bool) {
	if stmt == nil || !onlyHarmlessRedirs(stmt) {
		return "", false
	}
	ce, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Assigns) != 0 || len(ce.Args) != 2 {
		return "", false
	}
	if prog, ok := resolveWord(ce.Args[0]); !ok || prog != "cd" {
		return "", false
	}
	for _, part := range ce.Args[1].Parts {
		switch part.(type) {
		case *syntax.Lit, *syntax.SglQuoted, *syntax.DblQuoted:
		default:
			return "", false
		}
	}
	arg, ok := resolveWord(ce.Args[1])
	if !ok || arg == "" || strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "+") {
		return "", false
	}
	if strings.ContainsAny(arg, "*?[$`") {
		return "", false
	}
	// A tilde is only expanded when unquoted and leading; keep the
	// distinction so the caller does not expand a quoted "~".
	if strings.HasPrefix(arg, "~") {
		if lit, ok := ce.Args[1].Parts[0].(*syntax.Lit); !ok || !strings.HasPrefix(lit.Value, "~") {
			return "", false // quoted tilde: a directory literally named ~
		}
	}
	return arg, true
}
