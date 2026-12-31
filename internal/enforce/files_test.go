//go:build !windows

package enforce

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/fileguard"
	"github.com/authsec-ai/open-agent-runtime/internal/policy"
)

// identOf is what the guard would say of a file: the same wherever it moves.
func identOf(path string) (fileguard.Ident, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return fileguard.Ident{}, false
	}
	return fileguard.Ident{Dev: 1, Ino: uint64(st.Sys().(*syscall.Stat_t).Ino)}, true
}

// denied reports whether any list denies this identity.
func (f *fakeFiles) denied(id fileguard.Ident) bool {
	for _, r := range f.rules {
		if r[fileguard.Key{Ident: id}]&fileguard.Deny != 0 {
			return true
		}
	}
	return false
}

type fakeFiles struct {
	idOf   map[string]fileguard.Ident
	rules  map[uint32]map[fileguard.Key]fileguard.Rule
	agents map[uint64]fileSetting
	// learned runs after the identities were read.
	learned func()
}

func (f *fakeFiles) Identify(paths []string) (map[string]fileguard.Ident, map[string]error) {
	out, errs := map[string]fileguard.Ident{}, map[string]error{}
	for _, p := range paths {
		id, ok := identOf(p)
		if !ok {
			delete(f.idOf, p)
			errs[p] = os.ErrNotExist
			continue
		}
		f.idOf[p], out[p] = id, id
	}
	if f.learned != nil {
		f.learned()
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

// held reports whether the only list keeps a folder where it is.
func (f *fakeFiles) held(path string) bool {
	id, ok := identOf(path)
	for _, r := range f.rules {
		return ok && r[fileguard.Key{Ident: id}]&fileguard.Hold != 0
	}
	return false
}

// rule is what the only list says may be done with a path itself.
func (f *fakeFiles) rule(t *testing.T, path string) fileguard.Rule {
	t.Helper()
	if len(f.rules) != 1 {
		t.Fatalf("%d lists", len(f.rules))
	}
	for _, r := range f.rules {
		if id, ok := f.idOf[path]; ok && r[fileguard.Key{Ident: id}]&^fileguard.Hold != 0 {
			return r[fileguard.Key{Ident: id}] &^ fileguard.Hold
		}
		return r[fileguard.Key{Ident: f.idOf[filepath.Dir(path)], Name: filepath.Base(path)}] &^ fileguard.Hold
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

// A denied file or folder stays denied, wherever it goes, while it exists.
func TestDeniedStaysDeniedWhenMoved(t *testing.T) {
	env := newFilesEnv(t, 0)
	h := func(p string) string { return filepath.Join(env.home, p) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ident := func(p string) fileguard.Ident {
		t.Helper()
		id, ok := identOf(h(p))
		if !ok {
			t.Fatalf("no %s", p)
		}
		return id
	}
	must(os.MkdirAll(h("work/conf"), 0o755))
	must(os.MkdirAll(h("work/a/private"), 0o755))
	must(os.WriteFile(h("work/conf/key"), []byte("k"), 0o600))
	doc := filesDoc("enforce", "enforce", "  deny: ['{project}/conf/key', '{project}/a/private']\n")
	env.run(t, doc)
	key, dir := ident("work/conf/key"), ident("work/a/private")

	must(os.Rename(h("work/conf"), h("work/moved")))
	must(os.Rename(h("work/a"), h("work/b")))
	env.sync(t)
	env.sync(t)
	if !env.g.denied(key) || !env.g.denied(dir) {
		t.Fatalf("moved: file denied %t, folder denied %t", env.g.denied(key), env.g.denied(dir))
	}
	// Also for an agent started after the first one ended.
	env.e.AgentStopped(200)
	env.sync(t)
	env.e.AgentStarted(events.Agent{ID: "codex", PID: 201, User: "u"}, 0)
	env.sync(t)
	if !env.g.denied(key) || !env.g.denied(dir) {
		t.Fatal("moved: not denied to the next agent")
	}
	// A policy that no longer denies the paths gives them back.
	env.e.SetPolicies(setOf(t, filesDoc("enforce", "enforce", "  deny: ['{home}/.ssh']\n")))
	env.sync(t)
	if env.g.denied(key) || env.g.denied(dir) {
		t.Fatal("still denied without the rule")
	}
	if n := len(env.e.files.kept); n != 1 { // {home}/.ssh
		t.Fatalf("%d held without the rule", n)
	}
	// Back at their paths they are denied again, and stay so when moved.
	must(os.Rename(h("work/moved"), h("work/conf")))
	must(os.Rename(h("work/b"), h("work/a")))
	env.e.SetPolicies(setOf(t, doc))
	env.sync(t)
	must(os.Rename(h("work/conf"), h("work/moved")))
	must(os.Rename(h("work/a"), h("work/b")))
	env.sync(t)
	if !env.g.denied(key) || !env.g.denied(dir) {
		t.Fatal("not denied when the rule is back")
	}
	// Once deleted, its number may go to any file: the rule goes with it.
	must(os.Remove(h("work/moved/key")))
	must(os.Remove(h("work/b/private")))
	env.sync(t)
	if env.g.denied(key) {
		t.Fatal("deleted: still denied")
	}
	// The guard is Linux only, and elsewhere an open folder that was removed
	// does not say so.
	if runtime.GOOS == "linux" && (env.g.denied(dir) || len(env.e.files.kept) != 0) {
		t.Fatalf("deleted: folder denied %t, %d still held", env.g.denied(dir), len(env.e.files.kept))
	}
}

// A file saved by writing another over it is not held on to; another hard link
// to a denied file keeps it denied.
func TestDeniedReplacedAndLinked(t *testing.T) {
	env := newFilesEnv(t, 0)
	h := func(p string) string { return filepath.Join(env.home, p) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(h("work/.env"), []byte("one"), 0o600))
	env.run(t, filesDoc("enforce", "enforce", "  deny: ['{project}/.env']\n"))
	first, _ := identOf(h("work/.env"))
	must(os.WriteFile(h("work/tmp"), []byte("two"), 0o600))
	must(os.Rename(h("work/tmp"), h("work/.env")))
	env.sync(t)
	second, _ := identOf(h("work/.env"))
	if env.g.denied(first) || !env.g.denied(second) || len(env.e.files.kept) != 1 {
		t.Fatalf("replaced: old %t, new %t, held %d", env.g.denied(first), env.g.denied(second), len(env.e.files.kept))
	}
	must(os.Link(h("work/.env"), h("work/copy")))
	must(os.Remove(h("work/.env")))
	env.sync(t)
	if !env.g.denied(second) {
		t.Fatal("the file is still there under another name")
	}
}

// Held files are let go when no policy denies them, also while no agent runs,
// and stay held when another policy denies the same path.
func TestDeniedLetGoWithTheRule(t *testing.T) {
	env := newFilesEnv(t, 0)
	name := filepath.Join(env.home, "work/.env")
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	env.run(t, filesDoc("enforce", "enforce", "  deny: ['{project}/.env']\n"))
	env.e.AgentStopped(200)
	env.sync(t)
	if n := len(env.e.files.kept); n != 1 {
		t.Fatalf("%d held for the next agent, want 1", n)
	}
	other := strings.Replace(filesDoc("enforce", "enforce", "  deny: ['{home}/work/.env']\n"), "id: codex", "id: goose", 1)
	env.e.SetPolicies(setOf(t, filesDoc("enforce", "observe", "  deny: ['{project}/.env']\n"), other))
	env.sync(t)
	if n := len(env.e.files.kept); n != 1 {
		t.Fatalf("%d held, want 1: another policy denies it", n)
	}
	env.e.SetPolicies(setOf(t, filesDoc("enforce", "observe", "  deny: ['{project}/.env']\n"),
		strings.Replace(other, "  mode: enforce", "  mode: observe", 1)))
	env.sync(t)
	if n := len(env.e.files.kept); n != 0 {
		t.Fatalf("%d held by a policy that only observes", n)
	}
	// A broken policy's last usable one still counts; a removed one's does not.
	env.run(t, filesDoc("enforce", "enforce", "  deny: ['{project}/.env']\n"))
	env.e.AgentStopped(200)
	env.e.SetPolicies(setOf(t, "agent: {id: codex}\nmode: nonsense\n"))
	env.sync(t)
	if n := len(env.e.files.kept); n != 1 {
		t.Fatalf("%d held while the policy's file is broken, want 1", n)
	}
	env.e.SetPolicies(policy.NewSet(nil))
	env.sync(t)
	if n := len(env.e.files.kept); n != 0 {
		t.Fatalf("%d held after the policy was removed", n)
	}
}

// A file replaced between two looks is never held under the other's identity.
func TestDeniedReplacedWhileLearning(t *testing.T) {
	env := newFilesEnv(t, 0)
	name := filepath.Join(env.home, "work/.env")
	write := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(name)
	write(name + ".new")
	old, _ := identOf(name)
	env.g.learned = func() { _ = os.Rename(name+".new", name) }
	env.run(t, filesDoc("enforce", "enforce", "  deny: ['{project}/.env']\n"))
	env.g.learned = nil
	env.sync(t)
	env.sync(t)
	now, _ := identOf(name)
	if err := os.Rename(name, name+".moved"); err != nil {
		t.Fatal(err)
	}
	env.sync(t)
	if env.g.denied(old) || !env.g.denied(now) {
		t.Errorf("replaced: old %t, new %t", env.g.denied(old), env.g.denied(now))
	}
}

// What one denied path can hold is bounded; the first stay held.
func TestDeniedKeptIsBounded(t *testing.T) {
	env := newFilesEnv(t, 0)
	env.run(t, filesDoc("enforce", "enforce", "  deny: ['{project}/.env']\n"))
	name := filepath.Join(env.home, "work/.env")
	var first fileguard.Ident
	for i := 0; i < keptPerPath+3; i++ {
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		env.sync(t)
		if i == 0 {
			first, _ = identOf(name)
		}
		if err := os.Rename(name, fmt.Sprintf("%s.%d", name, i)); err != nil {
			t.Fatal(err)
		}
	}
	env.sync(t)
	if len(env.e.files.kept) != keptPerPath || !env.g.denied(first) {
		t.Errorf("%d held, first denied %t", len(env.e.files.kept), env.g.denied(first))
	}
}

// The folders on the way to a denied path are held, also one made later, and
// only those.
func TestDeniedPathFoldersAreHeld(t *testing.T) {
	env := newFilesEnv(t, 0)
	h := func(p string) string { return filepath.Join(env.home, p) }
	if err := os.MkdirAll(h("work/other"), 0o755); err != nil {
		t.Fatal(err)
	}
	env.run(t, filesDoc("enforce", "enforce", "  deny: ['{project}/conf/deep/key']\n"))
	if !env.g.held(h("work")) || !env.g.held(env.home) || env.g.held(h("work/other")) || env.g.held("/") {
		t.Fatal("held: want the project and above, and nothing beside them")
	}
	// The folders are made one by one; the file is still not there.
	for _, d := range []string{"work/conf", "work/conf/deep"} {
		if err := os.Mkdir(h(d), 0o755); err != nil {
			t.Fatal(err)
		}
		env.sync(t)
		if !env.g.held(h(d)) {
			t.Fatalf("%s is not held", d)
		}
	}
	if r := env.g.rule(t, h("work/conf/deep/key")); r != fileguard.Deny {
		t.Errorf("the missing file in a new folder: rule %d", r)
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

// What an ended agent left running keeps the rules made for that agent, whose
// folder can no longer be looked up, also after the daemon was started again.
func TestLeftoverKeepsItsFileRules(t *testing.T) {
	env := newFilesEnv(t, 0)
	cg, running := newFakeCG(), true
	daemon := func(on bool) {
		c := env.e.cfg
		if c.Cgroups = cg; !on {
			c.Cgroups = nil
		}
		c.Alive = func(int) (uint64, bool) {
			if !running {
				return 0, false
			}
			return 7, true
		}
		env.e = NewEngine(c)
	}
	daemon(true)
	env.run(t, filesDoc("enforce", "enforce", lists))
	project := filepath.Join(env.home, "work")
	if env.g.rule(t, project)&fileguard.ReadWrite == 0 {
		t.Fatal("the project is not writable")
	}
	for name := range cg.groups {
		cg.busy[name] = true
	}
	running, env.ctx = false, FileContext{}
	env.sync(t)
	daemon(false) // one that cannot enforce keeps what is saved
	env.e.Tick()
	env.g.rules, env.g.agents = map[uint32]map[fileguard.Key]fileguard.Rule{}, map[uint64]fileSetting{}
	daemon(true)
	env.e.SetPolicies(setOf(t, filesDoc("enforce", "enforce", lists)))
	env.sync(t)
	if env.mode() != fileguard.Enforce || env.g.rule(t, project)&fileguard.ReadWrite == 0 {
		t.Errorf("after the restart: mode %d, project %v", env.mode(), env.g.rule(t, project))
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
