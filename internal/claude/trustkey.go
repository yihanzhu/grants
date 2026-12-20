package claude

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// trustKey returns the ~/.claude.json project entry that Claude Code uses for a session
// started in cwd, or "" when none of the trusted folders covers it. It follows the
// startup check of Claude Code:
//
//  1. The key K is the canonical git root of cwd: the nearest ancestor (or cwd itself)
//     that holds .git. For a linked worktree, whose .git is a file that points into
//     <main>/.git/worktrees/, K is the main checkout, or the bare repository. Outside git, K is cwd. If K is
//     trusted, that entry is used.
//  2. Otherwise Claude Code walks from cwd up through each parent and uses the first
//     folder that is trusted. The walk ends after the nearest git root, or at "/" when
//     cwd is outside git.
//
// Only entries with hasTrustDialogAccepted true count, so trusted holds those alone; an
// entry set to false does not block a trusted parent.
//
// A folder that no longer exists is looked at through its nearest existing ancestors:
// the search for .git starts at cwd and goes up, so a deleted subfolder of a live
// repository still belongs to that repository. When the repository is gone too, the
// session counts as outside git.
//
// Two limits are known. A session folder is not resolved through symlinks: Claude Code
// records the real path, and so does this lookup. A deleted linked worktree that lived
// outside its repository is credited to a trusted parent folder, and the past sessions of
// a trusted folder whose entry was revoked go to the trusted folder above it.
func trustKey(cwd string, trusted map[string]bool) string {
	return trustKeyWith(cwd, trusted, repoRoot)
}

// trustKeyWith is trustKey with the git probe passed in, so that callers can remember it.
func trustKeyWith(cwd string, trusted map[string]bool, probe func(dir string) (root, linked string, ok bool)) string {
	if cwd == "" {
		return ""
	}
	cwd = filepath.Clean(cwd)
	root, linked, ok := probe(cwd)
	if !ok {
		// A .git probe failed for a reason other than "not there" (for example, macOS
		// privacy blocks ~/Documents). Claude Code reads such a level as "no .git here",
		// so the repository key is skipped and the walk has no git bound. That credits the
		// nearest trusted folder at or above cwd, which errs toward "used".
		root, linked = "", ""
	}
	key := cwd
	if root != "" {
		key = root
		if linked != "" {
			key = linked
		}
	}
	if trusted[key] {
		return key
	}
	for q := cwd; ; {
		if trusted[q] {
			return q
		}
		if q == root { // the walk ends after the nearest git root
			break
		}
		up := filepath.Dir(q)
		if up == q {
			break
		}
		q = up
	}
	return ""
}

// repoRoot finds the nearest folder at or above dir that holds .git. When that .git is a
// file of a linked worktree, linked is the main checkout. ok is false when a probe
// failed for a reason other than a missing path (for example, no permission): then the
// repository boundary cannot be told.
func repoRoot(dir string) (root, linked string, ok bool) {
	for q := dir; ; {
		info, err := os.Lstat(filepath.Join(q, ".git"))
		switch {
		case err == nil:
			if info.Mode().IsRegular() {
				linked = mainCheckout(q)
			}
			return q, linked, true
		case !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR):
			return "", "", false
		}
		up := filepath.Dir(q)
		if up == q {
			return "", "", true
		}
		q = up
	}
}

// mainCheckout follows the same steps as Claude Code for a folder whose .git is a file.
// It returns the folder that holds the trust entry for a linked worktree: the main
// checkout, or the bare repository. It returns "" when the folder is its own root: the file
// is not a worktree pointer, or one of the checks fails (no commondir, a gitdir that is not
// <common>/worktrees/<id>, or a back pointer that does not name this folder's .git).
func mainCheckout(dir string) string {
	data, ok := readSmall(filepath.Join(dir, ".git"))
	if !ok {
		return ""
	}
	gitdir, found := strings.CutPrefix(strings.TrimSpace(data), "gitdir:")
	if !found {
		return ""
	}
	gitdir = strings.TrimSpace(gitdir)
	if !filepath.IsAbs(gitdir) {
		gitdir = filepath.Join(dir, gitdir)
	}
	gitdir = filepath.Clean(gitdir)
	rel, ok := readSmall(filepath.Join(gitdir, "commondir"))
	if !ok {
		return ""
	}
	rel = strings.TrimSpace(rel)
	common := filepath.Clean(rel)
	if !filepath.IsAbs(common) {
		common = filepath.Join(gitdir, common)
	}
	if realPath(filepath.Dir(gitdir)) != realPath(filepath.Join(common, "worktrees")) {
		return ""
	}
	back, ok := readSmall(filepath.Join(gitdir, "gitdir"))
	if !ok {
		return ""
	}
	back = strings.TrimSpace(back)
	if !filepath.IsAbs(back) {
		back = filepath.Join(gitdir, back)
	}
	if realPath(back) != realPath(filepath.Join(dir, ".git")) {
		return ""
	}
	if filepath.Base(common) == ".git" {
		return filepath.Dir(common)
	}
	if _, err := os.Lstat(filepath.Join(common, ".git")); !errors.Is(err, fs.ErrNotExist) {
		return "" // a folder that holds .git (or cannot be told): the worktree folder is the root
	}
	return common // a bare repository
}

// readSmall reads a git pointer file: one short line.
func readSmall(path string) (string, bool) {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", false // a pipe or a device could block the read
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	const limit = 4096
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return "", false
	}
	return string(data), true
}

// realPath resolves symlinks when it can, so that two spellings of a folder compare equal.
func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// trustFor returns a lookup of the trust entry that covers a session started in a folder,
// for the grant on dir. The trusted set is the folders trusted now, plus dir itself: a
// grant that a backup shows and the file no longer holds is dated and counted as if it
// were still trusted, and a folder that an old backup trusted does not take sessions
// from another grant. The answers are remembered.
func (c *collector) trustFor(dir string) func(cwd string) string {
	set := make(map[string]bool, len(c.trusted)+1)
	for p, now := range c.trusted {
		if now {
			set[p] = true
		}
	}
	set[dir] = true
	memo := map[string]string{}
	return func(cwd string) string {
		if cwd == "" {
			return ""
		}
		cwd = filepath.Clean(cwd)
		if k, ok := memo[cwd]; ok {
			return k
		}
		k := trustKeyWith(cwd, set, c.probe)
		memo[cwd] = k
		return k
	}
}

// probe is repoRoot with the answers remembered for the whole collection: what is on disk
// does not depend on the grant being looked at.
func (c *collector) probe(dir string) (root, linked string, ok bool) {
	if r, found := c.repoMemo[dir]; found {
		return r.root, r.linked, r.ok
	}
	root, linked, ok = repoRoot(dir)
	if c.repoMemo == nil {
		c.repoMemo = map[string]repoInfo{}
	}
	c.repoMemo[dir] = repoInfo{root, linked, ok}
	return root, linked, ok
}

type repoInfo struct {
	root, linked string
	ok           bool
}
