//go:build !windows

package cli

import (
	"bytes"
	"os"
	"path/filepath"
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
