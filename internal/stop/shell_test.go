package stop

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// statDirtyRepo returns a repo whose tracked file has a newer mtime than the
// index records, so a plain `git status` refreshes and rewrites the index
// (taking index.lock to do it), while an optional-locks-off status does not.
func statDirtyRepo(t *testing.T) (dir string, index []byte) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir = t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.hooksPath=/dev/null"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	f := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(f, []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "a.txt")
	run("commit", "-qm", "init")
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(f, later, later); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(filepath.Join(dir, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	return dir, index
}

// The Stop hook runs `git status` in the session's worktree with a 500 ms
// timeout that ends in SIGKILL. A plain status takes index.lock to refresh
// the index, so a kill inside that window orphans a 0-byte index.lock that
// blocks every later git write in that worktree (seen 2026-12-21 and -22, both
// created in the second a session's turn ended). The shell must run git with
// optional locks off, so the Stop rules never take index.lock at all.
func TestShellContext_GitTakesNoOptionalLocks(t *testing.T) {
	t.Run("control: plain git status rewrites a stat-dirty index", func(t *testing.T) {
		dir, before := statDirtyRepo(t)
		cmd := exec.Command("git", "-C", dir, "status", "--short")
		cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git status: %v\n%s", err, out)
		}
		after, _ := os.ReadFile(filepath.Join(dir, ".git", "index"))
		if bytes.Equal(before, after) {
			t.Fatal("control failed: plain git status did not rewrite the index, so this test cannot detect a lock")
		}
	})
	t.Run("stop shell leaves the index untouched", func(t *testing.T) {
		dir, before := statDirtyRepo(t)
		t.Setenv("GIT_OPTIONAL_LOCKS", "1") // a session env that would allow the lock
		sh := newShellContext(5 * time.Second)
		if _, err := sh.Run("cd '" + dir + "' && git status --short"); err != nil {
			t.Fatal(err)
		}
		after, _ := os.ReadFile(filepath.Join(dir, ".git", "index"))
		if !bytes.Equal(before, after) {
			t.Error("the Stop shell's git status rewrote the index, so it took index.lock")
		}
	})
}

func TestShellContext_Run(t *testing.T) {
	sh := newShellContext(500 * time.Millisecond)
	out, err := sh.Run("echo hello")
	if err != nil {
		t.Fatal(err)
	}
	if out != "hello\n" {
		t.Errorf("got %q, want %q", out, "hello\n")
	}
}

func TestShellContext_Cached(t *testing.T) {
	sh := newShellContext(500 * time.Millisecond)
	out1, _ := sh.Run("echo same")
	out2, _ := sh.Run("echo same")
	if out1 != out2 {
		t.Error("cached results should be identical")
	}
}

func TestShellContext_Timeout(t *testing.T) {
	sh := newShellContext(50 * time.Millisecond)
	_, err := sh.Run("sleep 2")
	if err == nil {
		t.Error("expected timeout error")
	}
}
