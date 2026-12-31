//go:build !windows

package link

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The hooks of the agents' users read the policies: the folders on the way to
// them must not be closed by the umask of who ran connect.
func TestSharedFolderUnderStrictUmask(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077))
	base := t.TempDir()
	old := sharedDir
	t.Cleanup(func() { sharedDir = old })
	sharedDir = filepath.Join(base, "etc", "authsec")
	c := &Config{URL: "https://authsec.example", WorkspaceID: "11111111-1111-1111-1111-111111111111", IngestToken: "x"}
	for dir, want := range map[string]os.FileMode{sharedDir: 0o755, filepath.Join(base, "home", ".authsec"): 0o700} {
		path := filepath.Join(dir, "connect.json")
		if err := Save(path, c); err != nil {
			t.Fatal(err)
		}
		if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", dir, st.Mode().Perm(), err, want)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v, want 0600", path, st.Mode().Perm(), err)
		}
	}
	console := filepath.Join(sharedDir, "policies", "console")
	if _, err := WritePolicies(console, nil, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(console); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("%s: %v %v", console, st.Mode().Perm(), err)
	}
}
