package engine

import "testing"

// A read-only query on a local SQLite file is not "direct database access"
// in the sense the ask-reminder means: it is allowed without a prompt.
func TestSqliteReadOnly_Allowed(t *testing.T) {
	e := askEngine(t)
	for _, cmd := range []string{
		`sqlite3 -readonly snap.db "select optionname,count(*) from specs where code='Client_Name' group by 1 limit 5;"`,
		`sqlite3 --readonly snap.db "SELECT 1"`,
		`sqlite3 -readonly -header -csv snap.db "with x as (select 1) select * from x"`,
		`sqlite3 -readonly -separator '|' snap.db "pragma table_info(specs)" ".tables"`,
		"sqlite3 -readonly snap.db \"select a,\n  b\nfrom t;\"",
		`sqlite3 -readonly snap.db "select 1" 2>&1`,
		`/usr/bin/sqlite3 -readonly snap.db ".schema specs"`,
		`S=/private/tmp/x; sqlite3 -readonly $S/snap.db "select 1"; sqlite3 -readonly $S/snap.db ".tables"`,
	} {
		out := e.Decide(Input{ToolName: "Bash", Command: cmd})
		if out.Verdict != Allow {
			t.Errorf("expected Allow for %q, got verdict=%s tier=%s rule=%s reason=%s", cmd, out.Verdict, out.Tier, out.Rule, out.Reason)
		}
	}
}

// Anything that could write, run a program, touch another file, read its
// commands from somewhere the guard cannot see, or that names production,
// keeps the prompt. In case of doubt, ask.
func TestSqliteReadOnly_StillAsks(t *testing.T) {
	e := askEngine(t)
	for _, cmd := range []string{
		// no -readonly
		`sqlite3 snap.db "select 1"`,
		`sqlite3 snap.db ".tables"`,
		// writes and non-SELECT statements
		`sqlite3 -readonly snap.db "delete from t"`,
		`sqlite3 -readonly snap.db "select 1; drop table t"`,
		`sqlite3 -readonly snap.db "vacuum into '/tmp/x.db'"`,
		`sqlite3 -readonly snap.db "attach 'other.db' as o; select * from o.t"`,
		// shell extensions that leave the database
		`sqlite3 -readonly snap.db "select writefile('/tmp/x', 'y')"`,
		`sqlite3 -readonly snap.db "select readfile('/tmp/notes.txt')"`,
		`sqlite3 -readonly snap.db "select load_extension('/tmp/evil.dylib')"`,
		`sqlite3 -readonly snap.db "select edit('x', 'rm -rf ~')"`,
		// dot-commands that run programs, write files or reopen writable
		`sqlite3 -readonly snap.db ".shell rm -rf /tmp/x"`,
		`sqlite3 -readonly snap.db ".system id"`,
		`sqlite3 -readonly snap.db ".output /tmp/x" "select 1"`,
		`sqlite3 -readonly snap.db ".open other.db" "delete from t"`,
		`sqlite3 -readonly snap.db ".read /tmp/x.sql"`,
		`sqlite3 -readonly snap.db ".import /tmp/x.csv t"`,
		"sqlite3 -readonly snap.db \"select 1;\n.shell id\"",
		// flags that run something first, or that we do not know
		`sqlite3 -readonly -cmd ".shell id" snap.db "select 1"`,
		`sqlite3 -readonly -init /tmp/x.sql snap.db "select 1"`,
		`sqlite3 -readonly -vfs unix-none snap.db "select 1"`,
		// commands come from stdin or an expansion
		`sqlite3 -readonly snap.db`,
		`sqlite3 -readonly snap.db < /tmp/x.sql`,
		`sqlite3 -readonly snap.db "$SQL"`,
		`sqlite3 -readonly snap.db "$(cat /tmp/x.sql)"`,
		// production, or not plainly a local file
		`sqlite3 -readonly /var/data/prod/app.db "select 1"`,
		`sqlite3 -readonly app-production.db "select 1"`,
		`sqlite3 -readonly "file:snap.db?mode=rwc" "select 1"`,
		// every other client talks to a server
		`psql -h 127.0.0.1 -p 5434 -d sitegen -c "select 1"`,
		`mysql -u root -e "select 1"`,
		`redis-cli -h localhost get x`,
	} {
		out := e.Decide(Input{ToolName: "Bash", Command: cmd})
		if out.Verdict != Ask || out.Tier != "ask_reminder" {
			t.Errorf("expected Ask (ask_reminder) for %q, got verdict=%s tier=%s rule=%s", cmd, out.Verdict, out.Tier, out.Rule)
		}
	}
}

// The exemption only removes the nudge. With the path unresolved, or the
// output redirected to a file, the command is not auto-allowed either.
func TestSqliteReadOnly_NotAutoAllowed(t *testing.T) {
	e := askEngine(t)
	for _, cmd := range []string{
		`sqlite3 -readonly $DB "select 1"`,
		`sqlite3 -readonly snap.db "select 1" > /tmp/out.txt`,
		`sqlite3 -readonly snap.db "select 1" | sh`,
	} {
		out := e.Decide(Input{ToolName: "Bash", Command: cmd})
		if out.Verdict == Allow {
			t.Errorf("did not expect Allow for %q, got tier=%s rule=%s", cmd, out.Tier, out.Rule)
		}
	}
}
