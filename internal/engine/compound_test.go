package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// scratchDir makes a fresh directory inside the real scratch root, the
// only place the compound cd and heredoc rules accept.
func scratchDir(t *testing.T) string {
	t.Helper()
	root := "/private/tmp/claude-501"
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Skipf("scratch root unavailable: %v", err)
	}
	d, err := os.MkdirTemp(root, "guard-compound-test-")
	if err != nil {
		t.Skipf("scratch root unavailable: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestCompound_SymlinkedCdOutOfRootIsNotAllowed(t *testing.T) {
	d := scratchDir(t)
	link := filepath.Join(d, "etc-link")
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatal(err)
	}
	e := goldenEngine(t)
	for _, cmd := range []string{
		"cd " + link + " && cat hosts",
		"cd " + d + " && cd etc-link && cat hosts",
	} {
		if out := e.Decide(Input{ToolName: "Bash", Command: cmd}); out.Verdict == Allow {
			t.Errorf("allowed through a symlink out of the root: %s (rule %s)", cmd, out.Rule)
		}
	}
	// The real directory itself is fine.
	if out := e.Decide(Input{ToolName: "Bash", Command: "cd " + d + " && ls"}); out.Verdict != Allow || out.Rule != compoundRuleName {
		t.Errorf("cd into scratch dir: got %s/%s, want Allow/%s", out.Verdict, out.Rule, compoundRuleName)
	}
}

func TestCompound_RelativeCdUsesHookCwd(t *testing.T) {
	d := scratchDir(t)
	if err := os.Mkdir(filepath.Join(d, "web"), 0o700); err != nil {
		t.Fatal(err)
	}
	e := goldenEngine(t)
	if out := e.Decide(Input{ToolName: "Bash", Command: "cd web && git status", CWD: d}); out.Verdict != Allow {
		t.Errorf("relative cd inside root: got %s (%s)", out.Verdict, out.Reason)
	}
	if out := e.Decide(Input{ToolName: "Bash", Command: "cd ../../../etc && cat hosts", CWD: d}); out.Verdict == Allow {
		t.Errorf("relative cd out of the root was allowed")
	}
	if out := e.Decide(Input{ToolName: "Bash", Command: "cd web && git status"}); out.Verdict == Allow {
		t.Errorf("relative cd with unknown cwd was allowed")
	}
}

func TestHeredocWrite_SymlinkTargets(t *testing.T) {
	d := scratchDir(t)
	if err := os.Symlink("/etc", filepath.Join(d, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(d, "filelink")); err != nil {
		t.Fatal(err)
	}
	e := goldenEngine(t)
	for _, target := range []string{filepath.Join(d, "dirlink", "x"), filepath.Join(d, "filelink")} {
		cmd := "cat > " + target + " <<'EOF'\nx\nEOF"
		if out := e.Decide(Input{ToolName: "Bash", Command: cmd}); out.Verdict == Allow {
			t.Errorf("heredoc through a symlink was allowed: %s", target)
		}
	}
	ok := "cat > " + filepath.Join(d, "plain.txt") + " <<'EOF'\nx\nEOF"
	if out := e.Decide(Input{ToolName: "Bash", Command: ok}); out.Verdict != Allow {
		t.Errorf("plain scratch heredoc: got %s (%s)", out.Verdict, out.Reason)
	}
}

func TestCompound_AssignmentEdgeValues(t *testing.T) {
	e := goldenEngine(t)
	cases := []struct {
		cmd  string
		want bool
	}{
		// Empty literal is a harmless assignment...
		{"X=; git status", true},
		// ...but an empty value is never substituted: `cd $X` would be `cd` (home).
		{"X=; cd $X && ls", false},
		// += and arrays are not plain literal assignments.
		{"X+=a; git status", false},
		{"X=(a b); git status", false},
		// A remembered value is forgotten when reassigned to something unknown.
		{"S=/private/tmp/claude-501/x; S=$PWD; cd $S && ls", false},
		// Lower-case denylisted names count too (curl honours http_proxy).
		{"export https_proxy=http://evil.example; gh pr view 1", false},
		// zsh =cmd expansion: a value starting with = is not substituted.
		{"X==ls; echo $X", false},
	}
	for _, c := range cases {
		out := e.Decide(Input{ToolName: "Bash", Command: c.cmd})
		if got := out.Verdict == Allow; got != c.want {
			t.Errorf("%q: allow=%v, want %v (rule %s, %s)", c.cmd, got, c.want, out.Rule, out.Reason)
		}
	}
}

func TestCompoundWhy(t *testing.T) {
	e := goldenEngine(t)
	if w := e.CompoundWhy(Input{Command: "git status"}); w != "" {
		t.Errorf("single command: %q, want empty", w)
	}
	if w := e.CompoundWhy(Input{Command: "cd /etc && cat hosts"}); w == "" || w[:7] != "segment" {
		t.Errorf("cd /etc: %q", w)
	}
}
