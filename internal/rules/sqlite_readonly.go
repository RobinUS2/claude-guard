package rules

import (
	"strings"

	"github.com/RobinUS2/claude-guard/internal/shellparse"
)

// Read-only sqlite3 on a local file.
//
// A SQLite database is a file on this machine, which in practice means a dev
// snapshot or a tool's own state, not a production database. Reading one is
// no different from `cat`, so it is exempt from the "direct database access
// is a last resort" prompt and is allowed by tier 2. Everything that talks
// to a server (psql, mysql, mongosh, redis-cli, the Cloud SQL proxy) keeps
// prompting: a host of 127.0.0.1 can be a tunnel to production, and the
// guard cannot tell.
//
// The check is an allowlist, and anything it does not recognise falls back
// to the prompt:
//
//   - `-readonly` must be present. SQLite then refuses every write,
//     including to databases ATTACHed later.
//   - every other flag must be a known output-format flag. `-cmd`, `-init`
//     and anything unknown are refused.
//   - at least one SQL argument is required, otherwise sqlite3 reads its
//     commands from stdin, which the guard cannot see.
//   - each SQL statement must start with SELECT, WITH, EXPLAIN, PRAGMA or
//     VALUES, and each dot-command must be a known read-only one.
//   - the sqlite3 shell adds SQL functions and commands that touch the file
//     system or run programs even on a read-only connection (writefile,
//     readfile, edit, load_extension, VACUUM INTO, .shell, .output, ...).
//     Any of those refuses the call.
//   - a `file:` URI, or a path with a `prod` / `production` component, is
//     refused: in case of doubt, ask.

var sqliteFlagsNoValue = map[string]bool{
	"-readonly": true, "-line": true, "-column": true, "-csv": true, "-json": true,
	"-header": true, "-noheader": true, "-list": true, "-table": true, "-box": true,
	"-markdown": true, "-html": true, "-tabs": true, "-quote": true, "-ascii": true,
	"-batch": true, "-bail": true, "-safe": true, "-echo": true,
}

var sqliteFlagsWithValue = map[string]bool{
	"-separator": true, "-nullvalue": true, "-newline": true,
}

var sqliteStatementStarts = map[string]bool{
	"select": true, "with": true, "explain": true, "pragma": true, "values": true,
}

var sqliteDotCommands = map[string]bool{
	".tables": true, ".schema": true, ".fullschema": true, ".indexes": true, ".indices": true,
	".databases": true, ".dbinfo": true, ".headers": true, ".header": true, ".mode": true,
	".width": true, ".nullvalue": true, ".separator": true, ".show": true, ".timer": true,
	".dump": true,
}

// sqliteForbiddenWords are identifiers that reach outside the database even
// on a read-only connection. Matched as whole identifiers anywhere in the
// SQL, string literals included: a false positive only costs a prompt.
var sqliteForbiddenWords = map[string]bool{
	"attach": true, "vacuum": true, "load_extension": true,
	"writefile": true, "readfile": true, "edit": true,
	"fsdir": true, "zipfile": true, "sqlar_compress": true, "sqlar_uncompress": true,
}

// SqliteReadOnlyCall reports whether c is a sqlite3 call that can only read
// a local database file.
//
// With strict set the call must be fully resolved (tier 2 allow). Without it
// the database path alone may be an unresolved expansion such as
// `$S/snap.db`, which is enough to skip the ask-reminder nudge; the allow
// decision is still made later on the resolved form.
func SqliteReadOnlyCall(c *shellparse.Call, strict bool) bool {
	if c == nil || baseProgram(c.Program) != "sqlite3" {
		return false
	}
	if strict && c.HasUnresolved {
		return false
	}
	readonly := false
	havePath := false
	sqlArgs := 0
	for i := 0; i < len(c.Args); i++ {
		a := c.Args[i]
		if strings.HasPrefix(a, "-") {
			flag := a
			if strings.HasPrefix(flag, "--") {
				flag = flag[1:] // sqlite3 accepts --flag for -flag
			}
			switch {
			case sqliteFlagsNoValue[flag]:
				if flag == "-readonly" {
					readonly = true
				}
			case sqliteFlagsWithValue[flag]:
				i++
				if i >= len(c.Args) || (c.Args[i] == "" && c.HasUnresolved) {
					return false
				}
			default:
				return false
			}
			continue
		}
		if !havePath {
			havePath = true
			if a == "" {
				// Unresolved expansion (or a literal ""): fine for the
				// nudge, never for the allow.
				if strict {
					return false
				}
				continue
			}
			if !sqlitePathLooksLocal(a) {
				return false
			}
			continue
		}
		if a == "" || !sqliteArgReadOnly(a) {
			return false
		}
		sqlArgs++
	}
	return readonly && havePath && sqlArgs > 0
}

// sqlitePathLooksLocal refuses URIs and anything that names production.
func sqlitePathLooksLocal(path string) bool {
	lower := strings.ToLower(path)
	if strings.Contains(lower, ":") { // file: URIs, and nothing a local path needs
		return false
	}
	for _, part := range sqliteIdentifiers(lower) {
		for piece := range strings.SplitSeq(part, "_") {
			if piece == "prod" || piece == "production" {
				return false
			}
		}
	}
	return true
}

// sqliteArgReadOnly checks one SQL / dot-command argument, line by line.
func sqliteArgReadOnly(arg string) bool {
	lower := strings.ToLower(arg)
	for _, word := range sqliteIdentifiers(lower) {
		if sqliteForbiddenWords[word] {
			return false
		}
	}
	seen := false
	var sql strings.Builder
	for line := range strings.SplitSeq(lower, "\n") {
		line = strings.TrimSpace(line)
		// A line starting with a dot is judged as a dot-command even
		// where sqlite3 would read it as the continuation of a statement.
		if strings.HasPrefix(line, ".") {
			if !sqliteDotCommands[strings.Fields(line)[0]] {
				return false
			}
			seen = true
			continue
		}
		sql.WriteString(line)
		sql.WriteByte(' ')
	}
	for stmt := range strings.SplitSeq(sql.String(), ";") {
		fields := strings.Fields(stmt)
		if len(fields) == 0 {
			continue
		}
		first := strings.TrimLeft(fields[0], "(")
		if i := strings.IndexAny(first, "(*"); i >= 0 {
			first = first[:i]
		}
		if !sqliteStatementStarts[first] {
			return false
		}
		seen = true
	}
	return seen
}

// sqliteIdentifiers splits s into runs of [a-z0-9_].
func sqliteIdentifiers(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	})
}

// SqliteReadOnly is the tier 2 allow rule: a single plain sqlite3 call that
// SqliteReadOnlyCall accepts in strict mode. Redirections other than
// fd-to-fd (`2>&1`) and /dev/null are refused, so output cannot be written
// over a file.
type SqliteReadOnly struct {
	RuleName string
}

func (r *SqliteReadOnly) Name() string { return r.RuleName }
func (r *SqliteReadOnly) Kind() string { return "sqlite_readonly" }

func (r *SqliteReadOnly) Eval(p *shellparse.Parsed) (Verdict, string) {
	f := p.Features
	if f.HasPipe || f.HasSubshell || f.HasCmdSub || f.HasProcSub ||
		f.HasBackground || f.HasBinaryOp || f.HasMultiStmt {
		return NoMatch, ""
	}
	if f.HasRedirect && !f.HasFdOnlyRedirects && !f.HasNullDevRedirects {
		return NoMatch, ""
	}
	if len(p.Calls) != 1 || !plainCallStmt(p) {
		return NoMatch, ""
	}
	c := p.Calls[0]
	if c.Nesting != shellparse.NestTopLevel || !SqliteReadOnlyCall(&c, true) {
		return NoMatch, ""
	}
	return Match, "read-only query on a local SQLite file"
}
