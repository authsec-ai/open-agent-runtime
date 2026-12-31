//go:build linux

package enforce

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHideTargetsSkipsWhatADirectoryCovers(t *testing.T) {
	uid := os.Getuid()
	run := filepath.Join("/run/user", strconv.Itoa(uid))
	if _, err := os.Stat(run); err != nil {
		t.Skip("no " + run)
	}
	entries, err := os.ReadDir(run)
	if err != nil || len(entries) == 0 {
		t.Skip("nothing in " + run)
	}
	sock := filepath.Join(run, entries[0].Name())
	for _, h := range HideTargets(uid, "", map[string]string{"SSH_AUTH_SOCK": sock}) {
		if h.Path == sock {
			t.Errorf("%s is listed on its own; %s already covers it, so covering it fails", sock, run)
		}
	}
	if !underHidden([]Hidden{{Path: "/a", Dir: true}}, "/a/b/sock") || underHidden([]Hidden{{Path: "/a", Dir: true}, {Path: "/c"}}, "/ab") {
		t.Error("underHidden")
	}
}

// The test runs itself in the namespace an agent gets, as this user.
func TestIsolationHidesAndDropsCapabilities(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(os.Args[0], "-test.run=^TestIsolationHelper$", "-test.v")
	c.Env = append(os.Environ(), "ISOLATION_HELPER_DIR="+dir)
	c.SysProcAttr = IsolationAttr()
	out, err := c.CombinedOutput()
	switch {
	case strings.Contains(string(out), "permission denied") || (err != nil && len(out) == 0):
		t.Skipf("this system does not allow it (AppArmor, or no user namespaces): %v %s", err, out)
	case err != nil:
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "sock")); err != nil {
		t.Errorf("hidden outside the namespace too: %v", err)
	}
}

func TestIsolationHelper(t *testing.T) {
	dir := os.Getenv("ISOLATION_HELPER_DIR")
	if dir == "" {
		t.Skip("run by TestIsolationHidesAndDropsCapabilities")
	}
	if _, err := Hide([]Hidden{{Path: dir, Dir: true}}); err != nil {
		t.Fatalf("hide: %v", err)
	}
	if es, err := os.ReadDir(dir); err != nil || len(es) != 0 {
		t.Fatalf("still visible: %v %v", es, err)
	}
	runtime.LockOSThread()
	if err := DropCapabilities(); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 {
		return // root has them again at exec
	}
	b, _ := os.ReadFile("/proc/thread-self/status")
	for _, m := range regexp.MustCompile(`(?m)^Cap(Inh|Prm|Eff|Amb):\s+(\S+)$`).FindAllStringSubmatch(string(b), -1) {
		if strings.Trim(m[2], "0") != "" {
			t.Errorf("Cap%s is %s, want none", m[1], m[2])
		}
	}
	if err := unix.Unmount(dir, 0); err == nil {
		t.Error("the agent could uncover what was hidden")
	}
}
