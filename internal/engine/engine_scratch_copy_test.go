package engine

import "testing"

const cpScratchDir = "/private/tmp/claude-501/s/1/scratchpad"

// Copying a file into the session scratch tree is allowed without a prompt.
func TestScratchCopy_Allowed(t *testing.T) {
	e := askEngine(t)
	for _, cmd := range []string{
		`cp dev-snapshot.db ` + cpScratchDir + `/snap.db`,
		`cp ~/Documents/code/10xcrew-listing-engine/dev-snapshot.db ` + cpScratchDir + `/snap.db`,
		`cp -p report.pdf ` + cpScratchDir + `/`,
		`cp a.txt b.txt ` + cpScratchDir + `/out`,
		`/bin/cp -v a.txt /tmp/claude-501/s/1/scratchpad/a.txt`,
		// the shape from the original prompt: variables, then copy, then read-only queries
		`S=` + cpScratchDir + `/loop; DB=/Users/robin/Documents/code/10xcrew-listing-engine/dev-snapshot.db; cp $DB $S/snap.db; sqlite3 -readonly $S/snap.db "select count(*) from specs"`,
	} {
		out := e.Decide(Input{ToolName: "Bash", Command: cmd, CWD: "/tmp"})
		if out.Verdict != Allow {
			t.Errorf("expected Allow for %q, got verdict=%s tier=%s rule=%s reason=%s", cmd, out.Verdict, out.Tier, out.Rule, out.Reason)
		}
	}
}

// Anything that is not a plain file copy into the scratch tree keeps its
// prompt (or its deny, for sensitive sources).
func TestScratchCopy_NotAllowed(t *testing.T) {
	e := askEngine(t)
	for _, cmd := range []string{
		// destination outside the scratch tree
		`cp a.txt /Users/robin/Documents/out.txt`,
		`cp a.txt ./out.txt`,
		`cp a.txt /private/tmp/other/out.txt`,
		`cp a.txt /private/tmp/claude-502/s/1/out.txt`,
		`cp a.txt /private/tmp/claude-501`,
		`cp a.txt ` + cpScratchDir + `/../../../etc/hosts`,
		`cp a.txt ` + cpScratchDir + `/../x`,
		// flags that copy trees, move the destination, or keep symlinks
		`cp -r some-dir ` + cpScratchDir + `/d`,
		`cp -R some-dir ` + cpScratchDir + `/d`,
		`cp -a some-dir ` + cpScratchDir + `/d`,
		`cp -t ` + cpScratchDir + ` a.txt`,
		`cp --target-directory=` + cpScratchDir + ` a.txt`,
		// shape
		`cp a.txt`,
		`cp a.txt ` + cpScratchDir + `/*`,
		`cp $SRC ` + cpScratchDir + `/x`,
		`cp a.txt ` + cpScratchDir + `/x > /tmp/y`,
		`cp a.txt ` + cpScratchDir + `/x | cat`,
		`cp a.txt ` + cpScratchDir + `/x; rm -rf ~/Documents`,
		`cp "$(echo a.txt)" ` + cpScratchDir + `/x`,
		// other programs
		`mv a.txt ` + cpScratchDir + `/x`,
		`rsync -a src/ ` + cpScratchDir + `/x`,
	} {
		out := e.Decide(Input{ToolName: "Bash", Command: cmd, CWD: "/tmp"})
		if out.Verdict == Allow {
			t.Errorf("did not expect Allow for %q, got tier=%s rule=%s", cmd, out.Tier, out.Rule)
		}
	}
}

// Tier 1 still judges the source: a sensitive file is denied, not copied.
func TestScratchCopy_SensitiveSourceStillDenied(t *testing.T) {
	e := askEngine(t)
	for _, cmd := range []string{
		`cp ~/.ssh/id_rsa ` + cpScratchDir + `/k`,
		`cp /Users/robin/.aws/credentials ` + cpScratchDir + `/c`,
	} {
		out := e.Decide(Input{ToolName: "Bash", Command: cmd, CWD: "/tmp"})
		if out.Verdict == Allow {
			t.Errorf("sensitive source allowed for %q (tier=%s rule=%s)", cmd, out.Tier, out.Rule)
		}
	}
}
