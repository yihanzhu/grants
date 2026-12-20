package claude

import (
	"os"
	"path/filepath"
	"strings"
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
	root, linked := repoRoot(cwd)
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
// file of a linked worktree, linked is the main checkout.
func repoRoot(dir string) (root, linked string) {
	for q := dir; ; {
		info, err := os.Lstat(filepath.Join(q, ".git"))
		if err == nil {
			if info.Mode().IsRegular() {
				linked = mainCheckout(q)
			}
			return q, linked
		}
		up := filepath.Dir(q)
		if up == q {
			return "", ""
		}
		q = up
	}
}

// mainCheckout reads the .git file of a linked worktree at dir ("gitdir: <path>") and
// returns the main checkout, or "" when the file does not point into <main>/.git/worktrees/.
func mainCheckout(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, ".git"))
	if err != nil {
		return ""
	}
	gitdir, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
	if !ok {
		return ""
	}
	gitdir = strings.TrimSpace(gitdir)
	if !filepath.IsAbs(gitdir) {
		gitdir = filepath.Join(dir, gitdir)
	}
	gitdir = filepath.Clean(gitdir)
	sep := string(filepath.Separator)
	if i := strings.LastIndex(gitdir, sep+".git"+sep+"worktrees"+sep); i > 0 {
		return gitdir[:i]
	}
	return ""
}

// trustFor returns the trust entry that covers a session started in cwd, remembering
// the answer.
func (c *collector) trustFor(cwd string) string {
	if k, ok := c.trustMemo[cwd]; ok {
		return k
	}
	k := trustKey(cwd, c.trusted)
	if c.trustMemo != nil {
		c.trustMemo[cwd] = k
	}
	return k
}
