package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// grants promises that it never opens a network connection (README, docs/design.md).
// The standard library holds the connection code in package net, so grants must not
// link it, directly or through net/http or crypto/tls. net/url and net/netip only parse
// text and are allowed.
func TestNoNetworkPackagesLinked(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	for _, p := range deps {
		if p == "net" || p == "net/http" || p == "crypto/tls" || strings.HasPrefix(p, "net/http/") {
			t.Errorf("grants links %q, which can open a network connection", p)
		}
	}
	if len(deps) < 10 {
		t.Fatalf("go list returned only %d packages; the check is not looking at the program", len(deps))
	}
}

// The only program grants starts is git, in internal/claude/git.go (hardened against
// repository config, see the comments there). No other non-test file may import os/exec.
func TestOnlyGitFileStartsPrograms(t *testing.T) {
	allowed := filepath.Join("internal", "claude", "git.go")
	files := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "testdata") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			if imp.Path.Value == `"os/exec"` && path != allowed {
				t.Errorf("%s imports os/exec; only %s may", path, allowed)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("looked at only %d files; the check is not looking at the program", files)
	}
}
