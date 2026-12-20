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
//     <main>/.git/worktrees/, K is the main checkout. Outside git, K is cwd. If K is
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
func trustKey(cwd string, trusted map[string]bool) string {
	if cwd == "" {
		return ""
	}
	cwd = filepath.Clean(cwd)
	root, linked, ok := repoRoot(cwd)
	if !ok {
		return "" // a .git probe failed for a reason other than "not there": say nothing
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

// mainCheckout reads the .git file of a linked worktree at dir ("gitdir: <path>") and
// returns the main checkout, or "" when the file does not point into <main>/.git/worktrees/.
func mainCheckout(dir string) string {
	f, err := os.Open(filepath.Join(dir, ".git"))
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4096)) // a gitdir pointer is one short line
	if err != nil {
		return ""
	}
	gitdir, found := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
	if !found {
		return ""
	}
	gitdir = strings.TrimSpace(gitdir)
	if !filepath.IsAbs(gitdir) {
		gitdir = filepath.Join(dir, gitdir)
	}
	// A linked worktree's gitdir is exactly <main>/.git/worktrees/<id>.
	gitdir = filepath.Clean(gitdir)
	wts := filepath.Dir(gitdir)
	dotgit := filepath.Dir(wts)
	if filepath.Base(wts) != "worktrees" || filepath.Base(dotgit) != ".git" {
		return ""
	}
	return filepath.Dir(dotgit)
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
		cwd = filepath.Clean(cwd)
		if k, ok := memo[cwd]; ok {
			return k
		}
		k := trustKey(cwd, set)
		memo[cwd] = k
		return k
	}
}
