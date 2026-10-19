package codex

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUsesTrustFollowsCodexLookup(t *testing.T) {
	root := t.TempDir()
	mk := func(parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	parent := mk("git")                  // no .git: like ~/git
	repo := mk("git", "app")             // a repository inside it
	mk("git", "app", ".git")             //
	nested := mk("git", "app", "vendor") // a repository nested in app
	mk("git", "app", "vendor", ".git")   //
	notes := mk("git", "notes")          // a plain folder inside parent
	sub := mk("git", "app", "src")       // a subfolder of app

	c := &collector{trustSet: map[string]bool{parent: true, repo: true}}
	cases := []struct {
		cwd, dir string
		want     bool
	}{
		{parent, parent, true}, // started in the folder itself
		{notes, parent, false}, // project root of notes is notes, not parent
		{repo, parent, false},  // app has its own project root
		{sub, repo, true},      // app is the project root of app/src
		{nested, repo, false},  // vendor is its own project root
		{repo, repo, true},     //
		{root, parent, false},  // outside
		{"", parent, false},    //
	}
	for _, tt := range cases {
		if got := c.usesTrust(tt.cwd, tt.dir); got != tt.want {
			rel := func(p string) string { r, _ := filepath.Rel(root, p); return r }
			t.Errorf("usesTrust(%s, %s) = %v, want %v", rel(tt.cwd), rel(tt.dir), got, tt.want)
		}
	}
}
