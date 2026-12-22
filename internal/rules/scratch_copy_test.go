package rules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/RobinUS2/claude-guard/internal/shellparse"
)

func scratchCopyMatches(t *testing.T, root, cmd string) bool {
	t.Helper()
	p, err := shellparse.Parse(cmd)
	if err != nil {
		t.Fatalf("parse %q: %v", cmd, err)
	}
	v, _ := (&ScratchCopy{RuleName: "t", Roots: []string{root}}).Eval(p)
	return v == Match
}

// A symlink inside the scratch root that leads outside it must not let a
// copy escape, whether the link is the destination itself, a directory on
// the way, or an existing file.
func TestScratchCopy_SymlinksCannotEscape(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.MkdirAll(filepath.Join(root, "s", "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "s", "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "target.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "target.txt"), filepath.Join(root, "s", "filelink")); err != nil {
		t.Fatal(err)
	}

	allowed := []string{
		"cp a.txt " + root + "/s/real/x.txt",
		"cp a.txt " + root + "/s/real/",
		"cp a.txt " + root + "/s/new-file.txt",
	}
	for _, cmd := range allowed {
		if !scratchCopyMatches(t, root, cmd) {
			t.Errorf("expected match for %q", cmd)
		}
	}
	refused := []string{
		"cp a.txt " + root + "/s/dirlink",           // the destination is a symlink to a directory
		"cp a.txt " + root + "/s/dirlink/",          // same, with a trailing slash
		"cp a.txt " + root + "/s/dirlink/x.txt",     // a directory on the way is a symlink
		"cp a.txt " + root + "/s/filelink",          // the destination is a symlink to a file
		"cp a.txt " + root + "/s/dirlink/new/x.txt", // deeper, not yet existing
		"cp a.txt " + root,                          // the root itself
	}
	for _, cmd := range refused {
		if scratchCopyMatches(t, root, cmd) {
			t.Errorf("expected no match for %q", cmd)
		}
	}
}
