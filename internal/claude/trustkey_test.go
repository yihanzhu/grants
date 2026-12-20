package claude

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTrustKeyFollowsClaudeCodeLookup pins the lookup that Claude Code makes at startup:
// the canonical git root first, then a walk up to the nearest git root (or "/").
func TestTrustKeyFollowsClaudeCodeLookup(t *testing.T) {
	root := t.TempDir()
	mk := func(parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	parent := mk("git")     // no .git: like ~/git
	app := mk("git", "app") // a repository
	mk("git", "app", ".git", "worktrees", "wt")
	src := mk("git", "app", "src")       //
	vendor := mk("git", "app", "vendor") // a repository nested in app
	mk("git", "app", "vendor", ".git")
	notes := mk("git", "notes")               // a plain folder
	deep := mk("git", "notes", "deep")        //
	other := mk("git", "other")               // an untrusted repository
	mk("git", "other", ".git")                //
	plain := mk("git", "plain")               // a plain folder trusted on its own
	below := mk("git", "plain", "below", "x") //
	wt := mk("elsewhere", "wt")               // a linked worktree of app
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(app, ".git", "worktrees", "wt")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wtSub := mk("elsewhere", "wt", "pkg")
	lone := mk("lone") // a linked worktree whose main checkout has no entry; its own entry is trusted
	if err := os.WriteFile(filepath.Join(lone, ".git"), []byte("gitdir: "+filepath.Join(root, "nowhere", ".git", "worktrees", "lone")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	trusted := map[string]bool{parent: true, app: true, plain: true, lone: true}
	cases := []struct {
		name, cwd, want string
	}{
		{"the folder itself", parent, parent},
		{"a plain subfolder", notes, parent},
		{"deeper in a plain subfolder", deep, parent},
		{"the repository", app, app},
		{"a subfolder of the repository", src, app},
		{"a nested untrusted repository", vendor, ""},
		{"an untrusted repository", other, ""},
		{"a linked worktree", wt, app},
		{"a subfolder of a linked worktree", wtSub, app},
		{"below a trusted folder that is not a repository", below, plain},
		{"a worktree with an unknown main checkout uses its own entry", lone, lone},
		{"outside every trusted folder", filepath.Join(root, "else"), ""},
		{"no folder", "", ""},
	}
	for _, tt := range cases {
		if got := trustKey(tt.cwd, trusted); got != tt.want {
			rel := func(p string) string { r, _ := filepath.Rel(root, p); return r }
			t.Errorf("%s: trustKey(%s) = %q, want %q", tt.name, rel(tt.cwd), rel(got), rel(tt.want))
		}
	}

	// An entry set to false is not in the set, and does not block a trusted parent.
	if got := trustKey(notes, map[string]bool{parent: true}); got != parent {
		t.Errorf("a false entry for notes blocked the parent: %q", got)
	}
	// The repository entry wins over a trusted folder inside the repository.
	if got := trustKey(src, map[string]bool{app: true, src: true}); got != app {
		t.Errorf("repo key lost to a child entry: %q", got)
	}
	// With only a child trusted, the walk finds it.
	if got := trustKey(src, map[string]bool{src: true}); got != src {
		t.Errorf("child entry not found: %q", got)
	}
	// A folder that is gone is looked up through its existing ancestors.
	gone := filepath.Join(app, "src", "removed", "deeper")
	if got := trustKey(gone, trusted); got != app {
		t.Errorf("deleted subfolder of a live repository: %q, want %q", got, app)
	}
	// If the repository is gone too, the folder counts as outside git and the walk
	// reaches the nearest trusted folder.
	goneRepo := filepath.Join(parent, "vanished", "src")
	if got := trustKey(goneRepo, trusted); got != parent {
		t.Errorf("deleted repository: %q, want %q", got, parent)
	}
}

// Usage and dating both go through the same lookup: a session counts for the entry that
// Claude Code would use, and for no other.
func TestTrustUsageCountsOnlyTheEntryClaudeCodeUses(t *testing.T) {
	root := t.TempDir()
	parent, app := filepath.Join(root, "git"), filepath.Join(root, "git", "app")
	notes := filepath.Join(root, "git", "notes")
	for _, d := range []string{filepath.Join(app, ".git"), notes} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	end := ts("2026-09-10T10:00:00Z")
	c := &collector{
		trusted: map[string]bool{parent: true, app: true},
		paths:   []string{"a", "b", "c"},
		facts: map[string]*TranscriptFacts{
			"a": {Cwd: app, SessionID: "a", End: end},
			"b": {Cwd: notes, SessionID: "b", End: end},
			"c": {Cwd: parent, SessionID: "c", End: end},
		},
	}
	if got := c.trustUsage(parent, ts("2026-01-01T00:00:00Z")).Count; got != 2 {
		t.Errorf("parent usage = %d, want 2 (not the repository's session)", got)
	}
	if got := c.trustUsage(app, ts("2026-01-01T00:00:00Z")).Count; got != 1 {
		t.Errorf("app usage = %d, want 1", got)
	}
}

// A folder that an old backup trusted is not trusted now, so it takes no sessions from
// another grant. A grant that only a backup shows is still counted for itself.
func TestTrustForUsesTheCurrentEntriesAndTheGrantItself(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	src := filepath.Join(repo, "src")
	for _, d := range []string{filepath.Join(repo, ".git"), src} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := &collector{trusted: map[string]bool{src: true}} // repo was trusted in an old backup only
	if got := c.trustFor(src)(src); got != src {
		t.Errorf("active child grant: %q, want %q", got, src)
	}
	if got := c.trustFor(repo)(src); got != repo {
		t.Errorf("a gone repo grant is counted for itself: %q, want %q", got, repo)
	}
}

func TestMainCheckoutReadsOnlyLinkedWorktrees(t *testing.T) {
	root := t.TempDir()
	cases := []struct{ name, content, want string }{
		{"linked worktree", "gitdir: " + filepath.Join(root, "main", ".git", "worktrees", "wt") + "\n", filepath.Join(root, "main")},
		{"main at the root of the file system", "gitdir: /.git/worktrees/wt\n", "/"},
		{"submodule inside a worktree", "gitdir: " + filepath.Join(root, "main", ".git", "worktrees", "wt", "modules", "lib") + "\n", ""},
		{"submodule", "gitdir: " + filepath.Join(root, "main", ".git", "modules", "lib") + "\n", ""},
		{"relative", "gitdir: ../main/.git/worktrees/wt\n", filepath.Join(root, "main")},
		{"not a pointer", "hello\n", ""},
	}
	for i, tt := range cases {
		dir := filepath.Join(root, "wt", string(rune('a'+i)))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".git"), []byte(tt.content), 0o644); err != nil {
			t.Fatal(err)
		}
		want := tt.want
		if tt.name == "relative" {
			want = filepath.Join(root, "wt", "main")
		}
		if got, _ := mainCheckout(dir); got != want {
			t.Errorf("%s: mainCheckout = %q, want %q", tt.name, got, want)
		}
	}
}

// When a .git probe fails for a reason other than "not there", the repository boundary
// is unknown, so the session is credited to nobody.
func TestTrustKeyStopsWhenAProbeIsDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	root := t.TempDir()
	parent, locked := filepath.Join(root, "git"), filepath.Join(root, "git", "locked")
	deep := filepath.Join(locked, "src")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	if got := trustKey(deep, map[string]bool{parent: true}); got != "" {
		t.Errorf("trustKey = %q, want none", got)
	}
}

// A worktree file that cannot be read, or that is cut off, leaves the main checkout
// unknown, so nothing is credited.
func TestTrustKeyStopsOnAnUnreadableWorktreeFile(t *testing.T) {
	root := t.TempDir()
	wt := filepath.Join(root, "git", "wt")
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	trusted := map[string]bool{filepath.Join(root, "git"): true, wt: true}
	long := "gitdir: " + filepath.Join(root, "main", ".git", "worktrees", "wt") + strings.Repeat("/modules", 600)
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte(long), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := trustKey(wt, trusted); got != "" {
		t.Errorf("a cut-off pointer was read as a worktree: %q", got)
	}
	if os.Geteuid() != 0 {
		if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(wt, ".git"), 0); err != nil {
			t.Fatal(err)
		}
		if got := trustKey(wt, trusted); got != "" {
			t.Errorf("an unreadable worktree file was credited: %q", got)
		}
	}
}

// A session with no recorded folder is credited to nobody, even when grants itself runs
// inside a repository.
func TestTrustForIgnoresAnEmptyFolder(t *testing.T) {
	c := &collector{trusted: map[string]bool{"/x": true}}
	if got := c.trustFor("/x")(""); got != "" {
		t.Errorf("empty cwd resolved to %q", got)
	}
}
