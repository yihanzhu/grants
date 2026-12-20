package claude

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yihanzhu/grants/internal/model"
	"github.com/yihanzhu/grants/internal/scan"
)

func writeTo(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// linkWorktree makes wt a linked worktree of the repository whose common git folder is
// common (<main>/.git, or a bare repository), with the files git writes: the pointer in
// the worktree, and commondir and the back pointer in <common>/worktrees/<id>.
func linkWorktree(t *testing.T, common, id, wt string) string {
	t.Helper()
	admin := filepath.Join(common, "worktrees", id)
	writeTo(t, filepath.Join(wt, ".git"), "gitdir: "+admin+"\n")
	writeTo(t, filepath.Join(admin, "commondir"), "../..\n")
	writeTo(t, filepath.Join(admin, "gitdir"), filepath.Join(wt, ".git")+"\n")
	return admin
}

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
	parent := mk("git")                  // no .git: like ~/git
	app := mk("git", "app")              // a repository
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
	linkWorktree(t, filepath.Join(app, ".git"), "wt", wt)
	wtSub := mk("elsewhere", "wt", "pkg")
	lone := mk("lone") // a linked worktree whose main checkout has no entry; its own entry is trusted
	linkWorktree(t, filepath.Join(root, "nowhere", ".git"), "lone", lone)
	bare := mk("bare", "proj.git") // a bare repository with a worktree beside it
	bareWt := mk("bare", "main")
	linkWorktree(t, bare, "main", bareWt)

	trusted := map[string]bool{parent: true, app: true, plain: true, lone: true, bare: true}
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
		{"a worktree of a bare repository is keyed on the bare repository", bareWt, bare},
		{"outside every trusted folder", filepath.Join(root, "else"), ""},
		{"no folder", "", ""},
	}
	for _, tt := range cases {
		if got := trustKey(tt.cwd, trusted); got != tt.want {
			rel := func(p string) string { r, _ := filepath.Rel(root, p); return r }
			t.Errorf("%s: trustKey(%s) = %q, want %q", tt.name, rel(tt.cwd), rel(got), rel(tt.want))
		}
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

func TestMainCheckoutFollowsClaudeCode(t *testing.T) {
	root := t.TempDir()
	main, bare := filepath.Join(root, "main"), filepath.Join(root, "proj.git")
	n := 0
	fresh := func() (wt string) {
		n++
		return filepath.Join(root, "wt", string(rune('a'+n)))
	}
	check := func(name, wt, want string) {
		t.Helper()
		if got := mainCheckout(wt); got != want {
			t.Errorf("%s: mainCheckout = %q, want %q", name, got, want)
		}
	}

	wt := fresh()
	linkWorktree(t, filepath.Join(main, ".git"), "wt", wt)
	check("linked worktree", wt, main)

	wt = fresh()
	linkWorktree(t, bare, "wt", wt)
	check("worktree of a bare repository", wt, bare)

	wt = fresh()
	linkWorktree(t, bare, "wt2", wt)
	writeTo(t, filepath.Join(bare, ".git"), "x") // a folder that holds .git is not a bare repository
	check("common folder that holds .git", wt, "")
	os.Remove(filepath.Join(bare, ".git"))

	wt = fresh()
	admin := linkWorktree(t, filepath.Join(main, ".git"), "rel", wt)
	writeTo(t, filepath.Join(wt, ".git"), "gitdir: "+mustRel(t, wt, admin)+"\n")
	check("relative pointer", wt, main)

	wt = fresh()
	admin = linkWorktree(t, filepath.Join(main, ".git"), "nocommon", wt)
	os.Remove(filepath.Join(admin, "commondir"))
	check("no commondir", wt, "")

	wt = fresh()
	admin = linkWorktree(t, filepath.Join(main, ".git"), "wrongcommon", wt)
	writeTo(t, filepath.Join(admin, "commondir"), "../../other\n")
	check("commondir that does not match the gitdir", wt, "")

	wt = fresh()
	admin = linkWorktree(t, filepath.Join(main, ".git"), "stale", wt)
	writeTo(t, filepath.Join(admin, "gitdir"), filepath.Join(root, "moved", ".git")+"\n")
	check("stale back pointer", wt, "")

	wt = fresh()
	linkWorktree(t, filepath.Join(main, ".git"), "gone", wt)
	os.Remove(filepath.Join(main, ".git", "worktrees", "gone", "gitdir"))
	check("no back pointer", wt, "")

	wt = fresh()
	writeTo(t, filepath.Join(wt, ".git"), "gitdir: "+filepath.Join(main, ".git", "modules", "lib")+"\n")
	check("submodule", wt, "")

	wt = fresh()
	writeTo(t, filepath.Join(wt, ".git"), "hello\n")
	check("not a pointer", wt, "")
}

func mustRel(t *testing.T, from, to string) string {
	t.Helper()
	r, err := filepath.Rel(from, to)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// When a .git probe fails for a reason other than "not there" (macOS privacy blocks
// ~/Documents this way), Claude Code reads the level as "no .git here". The lookup then
// walks up without a git bound and credits the nearest trusted folder.
func TestTrustKeyWalksUpWhenAProbeIsDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	root := t.TempDir()
	docs := filepath.Join(root, "Documents")
	proj := filepath.Join(docs, "proj")
	deep := filepath.Join(proj, "src")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(docs, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(docs, 0o755) })
	if _, err := os.Lstat(filepath.Join(proj, ".git")); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Skip("this file system still lets the test folder be searched")
	}
	if got := trustKey(deep, map[string]bool{docs: true}); got != docs {
		t.Errorf("trustKey = %q, want the trusted parent %q", got, docs)
	}
	if got := trustKey(proj, map[string]bool{proj: true}); got != proj {
		t.Errorf("trustKey = %q, want the folder itself %q", got, proj)
	}

	// A repository above the denied folder is still the git root: it is the key, and the
	// walk stops there.
	repo := filepath.Join(root, "repo")
	locked := filepath.Join(repo, "locked")
	lockedDeep := filepath.Join(locked, "proj", "src")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lockedDeep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	if got := trustKey(lockedDeep, map[string]bool{repo: true, locked: true}); got != repo {
		t.Errorf("trustKey = %q, want the repository %q above the denied folder", got, repo)
	}
	if got := trustKey(lockedDeep, map[string]bool{root: true}); got != "" {
		t.Errorf("trustKey = %q: the walk must stop at the repository", got)
	}

	// The same through usage: a session in the trusted folder must count.
	c := &collector{
		trusted: map[string]bool{proj: true},
		paths:   []string{"a"},
		facts:   map[string]*TranscriptFacts{"a": {Cwd: proj, SessionID: "a", End: ts("2026-09-10T10:00:00Z")}},
	}
	if u := c.trustUsage(proj, time.Time{}); !u.Known || u.Count != 1 {
		t.Errorf("usage = known %v, count %d; want a session counted", u.Known, u.Count)
	}
}

// A worktree file that cannot be read, or that is cut off, is not a worktree pointer for
// Claude Code either: the folder is its own root.
func TestTrustKeyUsesTheFolderForAnUnreadableWorktreeFile(t *testing.T) {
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
	if got := trustKey(wt, trusted); got != wt {
		t.Errorf("a cut-off pointer: %q, want the folder %q", got, wt)
	}
	if os.Geteuid() != 0 {
		if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(wt, ".git"), 0); err != nil {
			t.Fatal(err)
		}
		if got := trustKey(wt, trusted); got != wt {
			t.Errorf("an unreadable worktree file: %q, want the folder %q", got, wt)
		}
	}
}

// Only the entries true now count for the lookup of a session's folder. An entry set to
// false (Claude Code writes many) does not take sessions from a trusted parent, and a
// folder that only an old backup trusted does not either.
func TestCollectTrustLookupUsesOnlyCurrentTrueEntries(t *testing.T) {
	env := bareEnv(t)
	parent := filepath.Join(t.TempDir(), "work", "proj") // folders that do not exist: no .git anywhere
	notes, kept := parent+"/notes", parent+"/kept"
	writeFile(t, env.ClaudeJSON, js(m{"projects": m{
		parent: m{"hasTrustDialogAccepted": true},
		notes:  m{"hasTrustDialogAccepted": false},
	}}))
	writeFile(t, filepath.Join(env.ClaudeDir, "backups", ".claude.json.backup.1790000000000"), js(m{"projects": m{
		parent: m{"hasTrustDialogAccepted": true},
		kept:   m{"hasTrustDialogAccepted": true}, // trusted in the backup only
	}}))
	writeFile(t, transcript(env, "s1"), lines(toolUseLine("2026-09-01T10:00:00Z", notes, "s1", "u1", "t1", "Bash", m{"command": "ls"})))
	writeFile(t, transcript(env, "s2"), lines(toolUseLine("2026-09-02T10:00:00Z", kept, "s2", "u2", "t2", "Bash", m{"command": "ls"})))
	writeFile(t, transcript(env, "s3"), lines(toolUseLine("2026-09-10T10:00:00Z", parent, "s3", "u3", "t3", "Bash", m{"command": "ls"})))
	rep := Collect(env, scan.Options{})

	p := find(t, rep, model.KindTrust, model.ScopeUser, parent)
	if p.Usage.Count != 3 {
		t.Errorf("parent usage = %d sessions, want 3 (its own, notes and the backup-only folder)", p.Usage.Count)
	}
	sameTime(t, "parent before", p.Granted.Before, ts("2026-09-01T10:00:00Z"))
	for _, g := range rep.Grants {
		if g.Kind == model.KindTrust && g.Value == notes {
			t.Errorf("an entry set to false is listed as a trust grant: %+v", g)
		}
	}
	if k := find(t, rep, model.KindTrust, model.ScopeUser, kept); k.Usage.Count != 1 {
		t.Errorf("backup-only folder usage = %d, want its own session only", k.Usage.Count)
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

// A commondir that is a pipe must not block the lookup.
func TestMainCheckoutDoesNotBlockOnAPipe(t *testing.T) {
	root := t.TempDir()
	wt := filepath.Join(root, "wt")
	admin := linkWorktree(t, filepath.Join(root, "main", ".git"), "wt", wt)
	pipe := filepath.Join(admin, "commondir")
	os.Remove(pipe)
	if err := syscall.Mkfifo(pipe, 0o644); err != nil {
		t.Skip("no named pipes here")
	}
	done := make(chan string, 1)
	go func() { done <- mainCheckout(wt) }()
	select {
	case got := <-done:
		if got != "" {
			t.Errorf("mainCheckout = %q, want the folder itself", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mainCheckout blocked on a pipe")
	}
}

// Revoking a trust that Claude Code still finds through another trusted folder warns about
// it. The lookup is the same as for a session: the repository root, then the parents, and
// the walk ends at the repository root.
func TestTrustRevokeWarnsWhenAnAncestorStillTrusts(t *testing.T) {
	env := bareEnv(t)
	root := filepath.Dir(env.Home)
	mk := func(parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := mk("plain")                // not a repository
	plainChild := mk("plain", "child")  // trusted too
	mk("repo", ".git")                  //
	repo := filepath.Join(root, "repo") // a repository root
	repoSub := mk("repo", "sub")        // trusted too
	above := mk("above")                // trusted, and above the repository below
	inner := mk("above", "inner")       // a repository root under a trusted folder
	mk("above", "inner", ".git")        //
	alone := mk("alone")                // trusted, with no trusted ancestor
	wt := mk("elsewhere", "wt")         // a linked worktree of repo, trusted too
	linkWorktree(t, filepath.Join(repo, ".git"), "wt", wt)
	trust := m{}
	for _, d := range []string{plain, plainChild, repo, repoSub, above, inner, alone, wt} {
		trust[d] = m{"hasTrustDialogAccepted": true}
	}
	writeFile(t, env.ClaudeJSON, js(m{"projects": trust}))
	rep := Collect(env, scan.Options{})

	note := func(dir string) string { return find(t, rep, model.KindTrust, model.ScopeUser, dir).RevokeNote }
	const outside = " The project allow rules and hooks of this folder turn off. Its project MCP servers need approval again, unless your user settings approve them."
	const inside = " The project allow rules, hooks and project MCP servers belong to the repository root (the main checkout, for a linked worktree), so this revoke changes none of them."
	for _, tt := range []struct {
		name, dir, through, tail string
	}{
		{"a trusted parent that is not a repository", plainChild, plain, outside},
		{"a trusted repository root", repoSub, repo, inside},
		{"a linked worktree whose main checkout is trusted", wt, repo, inside},
	} {
		n := note(tt.dir)
		want := "Claude Code will still trust " + tt.dir + " through " + tt.through + " while that folder stays trusted"
		if !strings.Contains(n, want) {
			t.Errorf("%s: note = %q, want it to contain %q", tt.name, n, want)
		}
		if !strings.Contains(n, tt.tail) {
			t.Errorf("%s: note = %q, want it to hold %q", tt.name, n, tt.tail)
		}
		if tt.tail == outside && strings.Contains(n, inside) || tt.tail == inside && strings.Contains(n, outside) {
			t.Errorf("%s: the note holds the wrong case: %q", tt.name, n)
		}
		if !strings.Contains(n, trustRevokeMsg) {
			t.Errorf("%s: the usual note is gone: %q", tt.name, n)
		}
	}
	for _, tt := range []struct{ name, dir string }{
		{"no trusted ancestor", alone},
		{"the parent itself", plain},
		{"a trusted folder above the repository root: the walk ends at the root", inner},
		{"a repository root", repo},
	} {
		if n := note(tt.dir); n != trustRevokeMsg {
			t.Errorf("%s: note = %q, want no warning", tt.name, n)
		}
	}
}
