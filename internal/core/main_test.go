package core

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// isolatedRoot is the temporary folder that every test in this package starts in.
var isolatedRoot string

// TestMain points every setting that locates real agent or grants files at a temporary
// folder before any test runs. A test that forgets to set up its own home then cannot
// read, rewrite or delete the developer's real settings. Tests still set their own
// values on top of this.
func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("", "grants-core-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	isolatedRoot = root
	for k, v := range map[string]string{
		"HOME":              filepath.Join(root, "home"),
		"CLAUDE_CONFIG_DIR": filepath.Join(root, "claude"),
		"CODEX_HOME":        filepath.Join(root, "codex"),
		"GRANTS_STATE_DIR":  filepath.Join(root, "state"),
	} {
		if err := os.Setenv(k, v); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	os.Unsetenv("XDG_STATE_HOME")
	code := m.Run()
	os.RemoveAll(root)
	os.Exit(code)
}

// TestEnvironmentIsIsolated fails if TestMain stops pointing settings at the temporary folder.
func TestEnvironmentIsIsolated(t *testing.T) {
	for _, k := range []string{"HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "GRANTS_STATE_DIR"} {
		v := os.Getenv(k)
		if rel, err := filepath.Rel(isolatedRoot, v); err != nil || rel == ".." || len(rel) > 2 && rel[:3] == "../" {
			t.Errorf("%s = %q, want a folder inside %q", k, v, isolatedRoot)
		}
	}
	if v, ok := os.LookupEnv("XDG_STATE_HOME"); ok {
		t.Errorf("XDG_STATE_HOME is set to %q", v)
	}
}
