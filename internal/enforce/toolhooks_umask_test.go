//go:build !windows

package enforce

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadableUnderStrictUmask(t *testing.T) {
	base := t.TempDir()
	old := filepath.Join(base, "admin")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	defer syscall.Umask(syscall.Umask(0o077))
	f := HookFiles("cursor", "linux")[0]
	f.Path = filepath.Join(old, "a", "b", "hooks.json")
	if _, err := f.Apply("x" + toolHookMark + "cursor"); err != nil {
		t.Fatal(err)
	}
	drop := filepath.Join(old, "a", "drop.json")
	if err := WriteReadable(drop, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{
		old: 0o700, filepath.Join(old, "a"): 0o755, filepath.Join(old, "a", "b"): 0o755, f.Path: 0o644, drop: 0o644,
	} {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", path, st.Mode().Perm(), err, want)
		}
	}
}
