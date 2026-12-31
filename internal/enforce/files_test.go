//go:build !windows

package enforce

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/fileguard"
)

type fakeFiles struct {
	ino    uint64
	idOf   map[string]fileguard.Ident
	rules  map[uint32]map[fileguard.Key]fileguard.Rule
	agents map[uint64]fileSetting
}

func (f *fakeFiles) Identify(paths []string) (map[string]fileguard.Ident, map[string]error) {
	out, errs := map[string]fileguard.Ident{}, map[string]error{}
	for _, p := range paths {
		if _, err := os.Lstat(p); err != nil {
			errs[p] = err
			continue
		}
		if _, ok := f.idOf[p]; !ok {
			f.ino++
			f.idOf[p] = fileguard.Ident{Dev: 1, Ino: f.ino}
		}
		out[p] = f.idOf[p]
	}
	return out, errs
}
func (f *fakeFiles) SetRules(slot uint32, r map[fileguard.Key]fileguard.Rule) error {
	f.rules[slot] = r
	return nil
}
func (f *fakeFiles) DropRules(slot uint32) { delete(f.rules, slot) }
func (f *fakeFiles) SetAgent(cg uint64, slot uint32, m fileguard.Mode, confined bool) error {
	f.agents[cg] = fileSetting{slot, m, confined}
	return nil
}
func (f *fakeFiles) RemoveAgent(cg uint64) { delete(f.agents, cg) }

// rule is what the only list says about a path itself.
func (f *fakeFiles) rule(t *testing.T, path string) fileguard.Rule {
	t.Helper()
	if len(f.rules) != 1 {
		t.Fatalf("%d lists", len(f.rules))
	}
	for _, r := range f.rules {
		if id, ok := f.idOf[path]; ok && r[fileguard.Key{Ident: id}] != 0 {
			return r[fileguard.Key{Ident: id}]
		}
		return r[fileguard.Key{Ident: f.idOf[filepath.Dir(path)], Name: filepath.Base(path)}]
	}
	return 0
}

type filesEnv struct {
	e     *Engine
	g     *fakeFiles
	now   time.Time
	home  string
	ctx   FileContext
	log   []events.Record
	state string
}

func newFilesEnv(t *testing.T, min time.Duration) *filesEnv {
	t.Helper()
	// On Linux the test's home is in /tmp, which every agent may write: its
	// rule would make the ones tested here unnecessary.
	rw := systemRW
	systemRW = []string{"/dev"}
	t.Cleanup(func() { systemRW = rw })
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{".ssh", "work/.git", ".codex", "docs"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Also when root runs the tests, a link in here is one an agent could make.
	if err := os.Chmod(home, 0o777); err != nil {
		t.Fatal(err)
	}
	env := &filesEnv{now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), home: home, state: filepath.Join(t.TempDir(), "s.json"),
		ctx: FileContext{Cwd: filepath.Join(home, "work")}}
	env.start(min)
	return env
}

func (env *filesEnv) start(min time.Duration) {
	env.g = &fakeFiles{idOf: map[string]fileguard.Ident{}, rules: map[uint32]map[fileguard.Key]fileguard.Rule{}, agents: map[uint64]fileSetting{}}
	env.e = NewEngine(EngineConfig{Cgroups: newFakeCG(), Firewall: &fakeFW{}, StatePath: env.state,
		Log: func(r events.Record) { env.log = append(env.log, r) }, Now: func() time.Time { return env.now },
		FileGuard: env.g, FileContext: func(int) FileContext { return env.ctx }, MinRehearsal: min,
		Alive: func(int) (uint64, bool) { return 7, true }, Home: func(string) string { return env.home },
		CgroupID: func(name string) (uint64, error) { return uint64(len(name)), nil }})
}

func (env *filesEnv) run(t *testing.T, doc string) {
	t.Helper()
	env.e.SetPolicies(setOf(t, doc))
	env.e.AgentStarted(events.Agent{ID: "codex", PID: 200, User: "u"}, 0)
	env.sync(t)
}

func (env *filesEnv) sync(t *testing.T) {
	t.Helper()
	env.e.Tick()
	if err := env.e.Flush(); err != nil {
		t.Fatal(err)
	}
}

func (env *filesEnv) mode() fileguard.Mode {
	for _, s := range env.g.agents {
		return s.mode
	}
	return 0
}

func filesDoc(mode, files, lists string) string {
	return "apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: " + mode +
		"\nnetwork: {default: allow}\nfilesystem:\n  mode: " + files + "\n" + lists
}

const lists = "  read_write: ['{project}', '{home}/new', '{home}/link']\n  read_only: ['{home}/docs']\n  deny: ['{home}/.ssh', '{home}/work/.env']\n"

func TestFileRules(t *testing.T) {
	env := newFilesEnv(t, 0)
	h := func(p string) string { return filepath.Join(env.home, p) }
	if err := os.Symlink(h(".ssh"), h("link")); err != nil {
		t.Fatal(err)
	}
	env.run(t, filesDoc("enforce", "enforce", lists))
	if env.mode() != fileguard.Enforce || !env.e.FilesChecked(200) {
		t.Fatalf("not enforced: %v", env.g.agents)
	}
	for p, want := range map[string]fileguard.Rule{
		"work": fileguard.ReadWrite, "docs": fileguard.ReadOnly, ".codex": fileguard.ReadWrite,
		"new": fileguard.ReadWrite, "work/.env": fileguard.Deny, // neither exists: ruled by name
		".ssh": fileguard.Deny, // the link to it grants nothing
	} {
		if got := env.g.rule(t, h(p)); got != want {
			t.Errorf("%s: rule %d, want %d", p, got, want)
		}
	}
	if st := env.e.Status(); len(st.Files) != 1 || len(st.Files[0].LeftOut) != 1 || !strings.Contains(st.Files[0].LeftOut[0], "link") {
		t.Errorf("status %+v", st.Files)
	}

	// The agent replaces a folder it may write by a link to another one, and
	// moves to the home folder: neither gives it anything.
	if err := os.Rename(h(".codex"), h("work/old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.home, h(".codex")); err != nil {
		t.Fatal(err)
	}
	env.ctx.Cwd = env.home
	env.sync(t)
	env.start(0) // also when the daemon starts again
	env.run(t, filesDoc("enforce", "enforce", lists))
	if r := env.g.rule(t, env.home); r != 0 {
		t.Errorf("the home folder got rule %d", r)
	}
	if r := env.g.rule(t, h("work")); r != fileguard.ReadWrite {
		t.Errorf("the project's rule after a restart: %d", r)
	}
}

func TestFileProject(t *testing.T) {
	for cwd, want := range map[string]string{"/home/u": "", "/": "", "/home": "", "": "", "/usr/lib": "", "/home/u/p": "/home/u/p", "/srv/app": "/srv/app"} {
		if got := fileProject("/home/u", cwd); got != want {
			t.Errorf("%q: %q, want %q", cwd, got, want)
		}
	}
}

func TestFilesArming(t *testing.T) {
	env := newFilesEnv(t, time.Hour)
	env.run(t, filesDoc("enforce", "enforce", lists))
	if env.mode() != fileguard.Rehearse {
		t.Fatal("enforced without a rehearsal")
	}
	refuse := func(denied bool) {
		for cg, s := range env.g.agents {
			env.e.FileRefused(fileguard.Refusal{Cgroup: cg, Slot: s.slot, Mode: s.mode, Path: "/srv/x", Denied: denied, PID: 201})
		}
	}
	env.now = env.now.Add(50 * time.Minute)
	refuse(false) // something is missing from the lists: the wait starts again
	env.now = env.now.Add(50 * time.Minute)
	refuse(true) // what the policy denies is no surprise
	env.sync(t)
	if env.mode() != fileguard.Rehearse {
		t.Fatal("armed 50 minutes after a refusal")
	}
	env.now = env.now.Add(11 * time.Minute)
	env.sync(t)
	if env.mode() != fileguard.Enforce {
		t.Fatal("not armed after a clean hour")
	}
	refuse(false)
	last := env.log[len(env.log)-1]
	if last.Kind != "file" || !last.Enforced || last.Path != "/srv/x" || last.Agent == nil || last.Agent.ID != "codex" {
		t.Errorf("log %+v", last)
	}

	// Nothing changes for policies that do not ask, and monitor blocks nothing.
	for _, c := range []struct {
		doc  string
		want fileguard.Mode
	}{
		{filesDoc("enforce", "observe", lists), 0},
		{strings.Replace(filesDoc("enforce", "X", lists), "  mode: X\n", "", 1), 0},
		{filesDoc("monitor", "enforce", lists), fileguard.Rehearse},
		{filesDoc("enforce", "enforce", "  deny: []\n"), 0},
	} {
		env := newFilesEnv(t, 0)
		env.run(t, c.doc)
		if env.mode() != c.want {
			t.Errorf("mode %d, want %d for %s", env.mode(), c.want, c.doc)
		}
	}
	env = newFilesEnv(t, 0)
	env.ctx = FileContext{Foreign: true}
	env.run(t, filesDoc("enforce", "enforce", lists))
	if env.mode() != 0 {
		t.Error("an agent in a container was checked by the host's paths")
	}
}

func TestMountPoints(t *testing.T) {
	old := mountInfo
	defer func() { mountInfo = old }()
	mountInfo = filepath.Join(t.TempDir(), "m")
	_ = os.WriteFile(mountInfo, []byte("22 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n30 22 0:5 / /home/a\\040b rw - ext4 /dev/sdb rw\n31 22 0:6 / /net rw shared:2 - autofs x rw\n"), 0o600)
	if got := strings.Join(mountPoints(), "|"); got != "/|/home/a b" {
		t.Errorf("%q", got)
	}
}
