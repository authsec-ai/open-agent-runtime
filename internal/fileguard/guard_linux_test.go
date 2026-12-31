//go:build linux

package fileguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/execguard"
)

// TestKernelGuard loads the guard for real (root, BPF LSM). A shell that is
// already running is put under the rules, then tries to get around them.
func TestKernelGuard(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	g, err := Open()
	if err != nil {
		if execguard.Available() != nil {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer g.Close()

	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"work/secret", "work/top/mid", "work/plain", "docs", "other"} {
		must(os.MkdirAll(filepath.Join(root, d), 0o755))
	}
	for _, f := range []string{"work/a", "work/secret/key", "work/env", "work/top/mid/key", "docs/r", "other/x"} {
		must(os.WriteFile(filepath.Join(root, f), []byte("data\n"), 0o644))
	}
	cg := "/sys/fs/cgroup/fileguard-test"
	must(os.MkdirAll(cg, 0o755))
	defer os.Remove(cg)
	id, err := execguard.CgroupID(cg)
	must(err)

	p := func(s string) string { return filepath.Join(root, s) }
	system := []string{"/usr", "/etc", "/proc"}
	ids, errs := g.Identify(append([]string{root, p("work"), p("work/secret"), p("work/env"), p("docs"), "/dev",
		p("work/top"), p("work/top/mid"), p("work/top/mid/key")}, system...))
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	rules := map[Key]Rule{
		{Ident: ids[p("work")]}:                ReadWrite,
		{Ident: ids[p("work/secret")]}:         Deny,
		{Ident: ids[p("work/env")]}:            Deny,
		{Ident: ids[p("work")], Name: "env"}:   Deny, // also when replaced
		{Ident: ids[p("work")], Name: "later"}: Deny, // does not exist yet
		{Ident: ids[p("docs")]}:                ReadOnly,
		// The way to a denied file: by identity, and one by name only.
		{Ident: ids[p("work")], Name: "top"}: Hold,
		{Ident: ids[p("work/top/mid")]}:      Hold,
		{Ident: ids[p("work/top/mid/key")]}:  Deny,
		{Ident: ids["/dev"]}:                 ReadWrite,
	}
	for _, s := range system {
		rules[Key{Ident: ids[s]}] = ReadOnly
	}
	must(g.SetRules(1, rules))

	// run gives a shell that is already running, and has a file open, to the
	// guard, and returns what the script printed.
	run := func(mode Mode, confined bool, script string) string {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", "read go; cd "+root+"; "+script)
		in, err := cmd.StdinPipe()
		must(err)
		var out strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &out
		must(cmd.Start())
		must(os.WriteFile(cg+"/cgroup.procs", []byte(itoa(cmd.Process.Pid)), 0))
		if mode != 0 {
			must(g.SetAgent(id, 1, mode, confined))
		}
		_, _ = in.Write([]byte("go\n"))
		_ = cmd.Wait()
		g.RemoveAgent(id)
		return out.String()
	}

	for _, c := range []struct {
		name, script string
		ok           bool
	}{
		{"read work", "cat work/a", true},
		{"write work", "echo x > work/new", true},
		{"rename in work", "mv work/new work/new2", true},
		{"remove in work", "rm work/new2", true},
		{"make a folder", "mkdir work/d && rmdir work/d", true},
		{"read docs", "cat docs/r", true},
		{"stdout by name", "echo x > /dev/stdout", true},
		{"a pipe", "echo x | cat", true},
		{"write docs", "echo x > docs/r", false},
		{"add to docs", "echo x > docs/new", false},
		{"remove docs", "rm -f docs/r", false},
		{"chmod docs", "chmod 600 docs/r", false},
		{"truncate docs", "truncate -s 0 docs/r", false},
		{"outside", "cat other/x", false},
		{"outside write", "echo x > other/y", false},
		{"list outside", "ls other", false},
		{"denied folder", "cat work/secret/key", false},
		{"denied file", "cat work/env", false},
		{"remove denied", "rm -f work/env", false},
		{"rename denied away", "mv work/env work/env2", false},
		{"rename denied folder", "mv work/secret work/open", false},
		{"rename a folder above a denied file", "mv work/top work/top2", false},
		{"rename the nearer one", "mv work/top/mid work/mid2", false},
		{"rename onto one", "mv -T work/plain work/top/mid", false},
		// renameat2 with RENAME_EXCHANGE: mv has no option for it everywhere.
		{"exchange one", `python3 -I -c 'import ctypes,os,sys; l=ctypes.CDLL(None,use_errno=True); l.renameat2(-100,b"work/plain",-100,b"work/top",2) and sys.exit(os.strerror(ctypes.get_errno()))'`, false},
		{"remove one", "rmdir work/top/mid", false},
		{"rename another folder", "mv work/plain work/plain2 && mv work/plain2 work/plain", true},
		{"make and move a folder beside them", "mkdir work/top/n && mv work/top/n work/n && rmdir work/n", true},
		{"make a denied name", "echo x > work/later", false},
		{"rename onto a denied name", "mv work/a work/later", false},
		{"symlink", "ln -s ../work/secret/key work/l; cat work/l", false},
		{"hard link to denied", "ln work/env work/h", false},
		{"hard link to outside", "ln other/x work/h", false},
		{"through /proc", "cat /proc/self/cwd/other/x", false},
		{"bind mount", "unshare -m sh -c 'mount --bind work/secret work/m && cat work/m/key'", false},
		{"bind mount of the parent", "unshare -m sh -c 'mount --bind work docs && cat docs/secret/key'", false},
		{"bind outside to work", "unshare -m sh -c 'mount --bind other work/m && cat work/m/x'", false},
		{"overlay", "unshare -m sh -c 'mount -t overlay o -o lowerdir=other:docs work/m && cat work/m/x'", false},
		{"chroot", "chroot . /bin/true; cat other/x", false},
		{"a child", "sh -c 'sh -c \"cat other/x\"'", false},
		{"too deep", "cd work; for i in $(seq 70); do mkdir d && cd d || exit 1; done", false},
	} {
		_ = os.Mkdir(p("work/m"), 0o755)
		out := run(Enforce, true, "("+c.script+") >/dev/null 2>"+p("work/err")+" && echo DONE || cat "+p("work/err"))
		// Refused by the guard, not for some other reason.
		if done := strings.TrimSpace(out) == "DONE"; done != c.ok || !c.ok && !strings.Contains(out, "not permitted") {
			t.Errorf("%s: %q, want allowed=%t", c.name, out, c.ok)
		}
	}
	// A denied file replaced from outside keeps its rule.
	must(os.WriteFile(p("work/tmp"), []byte("new\n"), 0o644))
	must(os.Rename(p("work/tmp"), p("work/env")))
	if out := run(Enforce, true, "cat work/env"); strings.Contains(out, "new") {
		t.Errorf("replaced file read: %q", out)
	}
	for _, f := range []string{"docs/r", "other/x", "work/env", "work/secret/key", "work/top/mid/key"} {
		if _, err := os.Stat(p(f)); err != nil {
			t.Errorf("%s was moved or removed", f)
		}
	}
	// Without confinement only the lists count; a rehearsal refuses nothing;
	// a shell that is not in the group is not touched.
	if out := run(Enforce, false, "cat other/x; cat work/env"); strings.Count(out, "data") != 1 || strings.Contains(out, "new") {
		t.Errorf("not confined: %q", out)
	}
	drain(g)
	if out := run(Rehearse, true, "cat other/x; cat work/secret/key"); strings.Count(out, "data") != 2 {
		t.Errorf("rehearse: %q", out)
	}
	seen := drain(g)
	if r := seen[p("work/secret/key")]; r.Mode != Rehearse || !r.Denied || r.Write || r.PID == 0 || r.Comm != "cat" {
		t.Errorf("report of the denied file: %+v (all: %v)", r, seen)
	}
	if r, ok := seen[p("other/x")]; !ok || r.Denied {
		t.Errorf("report of the outside file: %+v", r)
	}
	if out := run(0, false, "cat other/x work/secret/key"); strings.Count(out, "data") != 2 {
		t.Errorf("no rules: %q", out)
	}
	if n := g.Lost(); n != 0 {
		t.Errorf("%d reports lost", n)
	}
}

func drain(g *Guard) map[string]Refusal {
	out := map[string]Refusal{}
	for {
		select {
		case r := <-g.Refusals():
			out[r.Path] = r
		case <-time.After(300 * time.Millisecond):
			return out
		}
	}
}

func itoa(n int) string {
	b := []byte{}
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// BenchmarkOpen measures an open and close of a file eight folders deep.
func BenchmarkOpen(b *testing.B) {
	if os.Geteuid() != 0 || execguard.Available() != nil {
		b.Skip("needs root and the BPF LSM")
	}
	dir := filepath.Join(b.TempDir(), "a/b/c/d/e")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		b.Fatal(err)
	}
	f := filepath.Join(dir, "f")
	_ = os.WriteFile(f, nil, 0o644)
	open := func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			fd, err := os.Open(f)
			if err != nil {
				b.Fatal(err)
			}
			fd.Close()
		}
	}
	b.Run("no guard", open)
	g, err := Open()
	if err != nil {
		b.Fatal(err)
	}
	defer g.Close()
	b.Run("guard, not an agent", open)
	var cg string
	own, _ := os.ReadFile("/proc/self/cgroup")
	for _, l := range strings.Split(string(own), "\n") {
		if rel, ok := strings.CutPrefix(l, "0::"); ok {
			cg = "/sys/fs/cgroup" + rel
		}
	}
	id, err := execguard.CgroupID(cg)
	if err != nil {
		b.Fatal(err)
	}
	if err := g.SetAgent(id, 1, Enforce, false); err != nil {
		b.Fatal(err)
	}
	defer g.RemoveAgent(id)
	b.Run("guard, an agent", open)
}
