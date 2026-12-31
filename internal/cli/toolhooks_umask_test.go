//go:build !windows

package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSharedFilesUnderStrictUmask(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	base := t.TempDir()
	src := filepath.Join(base, "src")
	if err := os.WriteFile(src, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	defer syscall.Umask(syscall.Umask(0o077))
	dst := filepath.Join(base, "bin")
	if err := copyFile(src, dst, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "etc", "policies")
	var out bytes.Buffer
	root := NewRoot(&out, &out)
	root.SetArgs([]string{"policy", "generate", "--dir", dir, "--log", filepath.Join(base, "none.jsonl")})
	if err := root.Execute(); err != nil {
		t.Fatal(err, out.String())
	}
	want := map[string]os.FileMode{dst: 0o755, filepath.Dir(dir): 0o755, dir: 0o755}
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if len(files) == 0 {
		t.Fatal("no policy written", out.String())
	}
	for _, f := range files {
		want[f] = 0o644
	}
	for path, mode := range want {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != mode {
			t.Errorf("%s: %v %v, want %v", path, st.Mode().Perm(), err, mode)
		}
	}
}

// Policies that cannot be read are not the same as no policies.
func TestHooksRefuseWhenPoliciesCannotBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "authsec", "policies")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	in := `{"tool_name":"Bash","tool_input":{"command":"curl x"}}`
	hooks := map[string]func(io.Writer) error{
		"codex":  func(w io.Writer) error { return runToolHook(strings.NewReader(in), io.Discard, w, "codex", dir) },
		"claude": func(w io.Writer) error { return runClaudeHook(strings.NewReader(in), io.Discard, w, dir) },
	}
	for _, closed := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(closed, 0); err != nil {
			t.Fatal(err)
		}
		for name, hook := range hooks {
			var why bytes.Buffer
			var ee *ExitError
			if err := hook(&why); !errors.As(err, &ee) || ee.Code != 2 || !strings.Contains(why.String(), "cannot be read") {
				t.Errorf("%s, %s closed: %v %q", name, filepath.Base(closed), err, why.String())
			}
		}
		if _, notes, _, err := claudeSettings(dir, "oar"); err == nil {
			t.Errorf("claude settings, %s closed: written, saying %q", filepath.Base(closed), notes)
		}
		if err := os.Chmod(closed, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "claude-code.yaml")
	if err := os.WriteFile(file, nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, notes, _, err := claudeSettings(dir, "oar"); err != nil || !strings.Contains(strings.Join(notes, "\n"), "blocks every tool call") {
		t.Errorf("claude settings with an unreadable policy: %v, %q", err, notes)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	for name, hook := range hooks {
		if err := hook(io.Discard); err != nil {
			t.Errorf("%s, no policy: %v", name, err)
		}
	}
}
