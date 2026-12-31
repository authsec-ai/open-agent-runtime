package enforce

// Files of agents that are already running: the file guard
// (internal/fileguard) in the engine. The kernel checks every open and change
// in an agent's group against its policy's filesystem lists.
//
// What a list names is looked up again on every Tick, because files are
// replaced and folders made. An agent can write in some of those folders, so
// the look-up must not be a way out: a link the agent could have made is not
// followed to grant anything, and what is only known from the agent's process
// (its project, its program) is taken once, when it is first seen.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/execguard"
	"github.com/authsec-ai/open-agent-runtime/internal/fileguard"
	"github.com/authsec-ai/open-agent-runtime/internal/policy"
)

// FileGuard is the part of fileguard.Guard the engine uses (faked in tests).
type FileGuard interface {
	Identify(paths []string) (map[string]fileguard.Ident, map[string]error)
	SetRules(slot uint32, rules map[fileguard.Key]fileguard.Rule) error
	DropRules(slot uint32)
	SetAgent(cgroup uint64, slot uint32, mode fileguard.Mode, confined bool) error
	RemoveAgent(cgroup uint64)
}

// FileContext is what an agent's file rules need to know of its process.
type FileContext struct {
	Cwd     string   `json:"cwd,omitempty"`
	Program []string `json:"program,omitempty"` // its binary and, for a script, the script
	// Foreign: it sees another root than the daemon (a container), so the
	// policy's paths are not its paths.
	Foreign bool `json:"foreign,omitempty"`
}

type fileState struct {
	lists    map[string]*fileList // by key
	bySlot   map[uint32]*fileList
	nextSlot uint32
	applied  map[uint64]fileSetting
	contexts map[int]savedContext // by top pid; persisted
	quiet    map[string]time.Time
	kept     map[string]*keptFile // by denied path and fileID
}

// keptFile is what a denied path led to, held open: while it is, no other
// file can get its number.
type keptFile struct {
	from  string // the denied path, as the list names it
	f     *os.File
	ident fileguard.Ident
	named map[naming]bool // for whom a policy named the path
}

// naming is what a policy's {home} and {project} stand for.
type naming struct{ home, project string }

type savedContext struct {
	PID     int         `json:"pid"`
	Start   uint64      `json:"start"`
	Context FileContext `json:"context"`
}

type fileSetting struct {
	slot     uint32
	mode     fileguard.Mode
	confined bool
}

type fileList struct {
	slot    uint32
	policy  string
	named   naming
	paths   []filePath
	seen    string // what the paths led to when the rules were made
	rules   int
	leftOut []string
	broken  bool   // the rules are not all in place
	kept    string // the kept files the rules were made with
}

// filePath is a path a policy, or an agent's need to run, names.
type filePath struct {
	path string
	rule fileguard.Rule
}

func newFileState() *fileState {
	return &fileState{lists: map[string]*fileList{}, bySlot: map[uint32]*fileList{}, nextSlot: 1,
		applied: map[uint64]fileSetting{}, contexts: map[int]savedContext{}, quiet: map[string]time.Time{},
		kept: map[string]*keptFile{}}
}

func (e *Engine) filesOn() bool {
	return e.Active() && e.cfg.FileGuard != nil && e.cfg.CgroupID != nil && e.cfg.FileContext != nil
}

func wantsFiles(p *policy.Policy) bool {
	return p != nil && p.FilesMode() != policy.ProgramsObserve && (p.Confined() || len(p.Filesystem.Deny) > 0)
}

// FilesChecked reports whether the kernel checks an instance's files (and so
// reports what its policy does not allow).
func (e *Engine) FilesChecked(top int) bool {
	g := e.groups[top]
	if g == nil {
		g = e.outer(top)
	}
	if !e.filesOn() || g == nil {
		return false
	}
	cg, err := e.cfg.CgroupID(g.name)
	if err != nil {
		return false
	}
	_, ok := e.files.applied[cg]
	return ok
}

// fileContext is what was known of an instance when it was first seen. An
// agent under a policy can change folder and program; its rules stay.
func (e *Engine) fileContext(g *group) FileContext {
	if c, ok := e.files.contexts[g.top]; ok && c.Start == g.start {
		return c.Context
	}
	c := e.cfg.FileContext(g.top)
	e.files.contexts[g.top] = savedContext{PID: g.top, Start: g.start, Context: c}
	e.saveState()
	return c
}

// forgetContexts drops those of processes that ended and left no group. One
// still running is kept: a daemon that just started may not have seen it yet.
func (e *Engine) forgetContexts() {
	kept := map[int]bool{}
	for _, g := range append(e.groupList(), e.retired...) {
		kept[g.top] = true
	}
	for _, g := range e.parked {
		kept[g.Top] = true
	}
	for top, c := range e.files.contexts {
		if !kept[top] && e.startOf(top) != c.Start {
			delete(e.files.contexts, top)
		}
	}
}

// filePaths lists what a policy says about files, with what its agent needs
// to run at all (as for `run --enforce`). It is expanded for one agent.
func filePaths(p *policy.Policy, home string, c FileContext) []filePath {
	n := naming{home, fileProject(home, c.Cwd)}
	ep := p.Expand(n.home, n.project)
	var out []filePath
	add := func(rule fileguard.Rule, paths ...string) {
		for _, x := range paths {
			if filepath.IsAbs(x) {
				out = append(out, filePath{filepath.Clean(x), rule})
			}
		}
	}
	add(fileguard.Deny, deniedPaths(p, n)...)
	if !p.Confined() {
		return out
	}
	add(fileguard.ReadWrite, ep.Filesystem.ReadWrite...)
	add(fileguard.ReadWrite, systemRW...)
	add(fileguard.ReadOnly, ep.Filesystem.ReadOnly...)
	inHome := func(rule fileguard.Rule, paths []string) {
		for _, x := range paths {
			if !strings.Contains(x, "{home}") || home != "" {
				add(rule, strings.ReplaceAll(x, "{home}", home))
			}
		}
	}
	inHome(fileguard.ReadWrite, OwnState[p.Agent.ID])
	inHome(fileguard.ReadOnly, systemRO)
	for _, bin := range c.Program {
		if root := packageRoot(bin); home == "" || !within(home, root) {
			add(fileguard.ReadOnly, root)
		} else {
			add(fileguard.ReadOnly, bin) // a program in the home folder does not open it
		}
	}
	return out
}

// deniedPaths lists what a policy denies.
func deniedPaths(p *policy.Policy, n naming) []string {
	var out []string
	for _, x := range p.Expand(n.home, n.project).Filesystem.Deny {
		if filepath.IsAbs(x) {
			out = append(out, filepath.Clean(x))
		}
	}
	return out
}

// fileProject is the project of an agent running in cwd, "" when that would be
// the home folder, one above it or a system folder.
func fileProject(home, cwd string) string {
	ok := func(d string) bool {
		if d == "" || d == "/" || (home != "" && within(home, d)) {
			return false
		}
		for _, s := range systemRO {
			if !strings.Contains(s, "{") && within(d, s) {
				return false
			}
		}
		return true
	}
	if root := ProjectRoot(cwd); ok(root) {
		return root
	}
	if ok(cwd) {
		return filepath.Clean(cwd)
	}
	return ""
}

// place is where a path leads.
type place struct {
	path   string // without links
	exists bool
	id     string // changes when another file is there
}

var errAgentLink = errors.New("it goes through a link the agent could have made")

// locate follows a path one element at a time. For a path that grants access,
// a link inside writable (folders the agent may write) is an error, unless
// only root can have made it.
func locate(path string, grants bool, writable []string) (place, error) {
	todo := strings.Split(strings.Trim(filepath.Clean(path), "/"), "/")
	cur, links := "/", 0
	for len(todo) > 0 {
		if todo[0] == "" || todo[0] == "." {
			todo = todo[1:]
			continue
		}
		if todo[0] == ".." {
			cur, todo = filepath.Dir(cur), todo[1:]
			continue
		}
		next := filepath.Join(cur, todo[0])
		st, err := os.Lstat(next)
		if errors.Is(err, os.ErrNotExist) {
			return place{path: filepath.Join(append([]string{cur}, todo...)...)}, nil
		}
		if err != nil {
			return place{}, err
		}
		todo = todo[1:]
		if st.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > 40 {
			return place{}, errors.New("too many links")
		}
		if grants && withinAny(next, writable) && !rootOnly(next, st) {
			return place{}, errAgentLink
		}
		to, err := os.Readlink(next)
		if err != nil {
			return place{}, err
		}
		if filepath.IsAbs(to) {
			cur = "/"
		}
		todo = append(strings.Split(strings.Trim(to, "/"), "/"), todo...)
	}
	st, err := os.Lstat(cur)
	if err != nil {
		return place{}, err
	}
	return place{path: cur, exists: true, id: fileID(st)}, nil
}

func withinAny(path string, dirs []string) bool {
	for _, d := range dirs {
		if within(path, d) {
			return true
		}
	}
	return false
}

// fileRules turns paths into the guard's rules. It returns them by place; the
// second result changes when they must be made again.
func fileRules(paths []filePath, mounts []string) (rules map[place]fileguard.Rule, seen string, leftOut []string) {
	// What the agent may write, by the policy's names, then where those names
	// are and lead without following a link the agent could have made.
	var writable []string
	for _, p := range paths {
		if p.rule == fileguard.ReadWrite {
			writable = append(writable, p.path)
		}
	}
	named := writable
	for _, x := range named {
		if inside(x, named) {
			continue
		}
		if dir, err := locate(filepath.Dir(x), false, nil); err == nil {
			writable = append(writable, filepath.Join(dir.path, filepath.Base(x)))
		}
	}
	for _, x := range named {
		if at, err := locate(x, true, writable); err == nil {
			writable = append(writable, at.path)
		}
	}
	rules = map[place]fileguard.Rule{}
	for _, p := range paths {
		grants := p.rule != fileguard.Deny
		if grants && inside(p.path, writable) {
			continue // it says nothing new, and the agent could put another file there
		}
		at, err := locate(p.path, grants, writable)
		if err == nil && grants && inside(at.path, writable) {
			continue
		}
		if err != nil {
			leftOut = append(leftOut, p.path+": "+err.Error())
			if grants {
				continue
			}
			at = place{path: p.path}
		}
		rules[at] |= p.rule
	}
	// The folders on the way to a denied path stay where they are, or the path
	// would no longer lead to it. They are also rules to make again when one
	// appears: only then can the next one be ruled by name.
	var denied []string
	for at, r := range rules {
		if r&fileguard.Deny != 0 {
			denied = append(denied, at.path)
		}
	}
	for _, x := range denied {
		for d := filepath.Dir(x); d != "/"; d = filepath.Dir(d) {
			if st, err := os.Lstat(d); err == nil {
				rules[place{path: d, exists: true, id: fileID(st)}] |= fileguard.Hold
			}
		}
	}
	// The kernel judges a file by its place in its own filesystem: one mounted
	// inside a folder needs the folder's rules at its root.
	for _, m := range mounts {
		var r fileguard.Rule
		for at, rule := range rules {
			if at.path != m && within(m, at.path) {
				r |= rule &^ fileguard.Hold // a mount point cannot be moved
			}
		}
		if r == 0 {
			continue
		}
		if st, err := os.Lstat(m); err == nil {
			rules[place{path: m, exists: true, id: fileID(st)}] |= r
		}
	}
	var all []string
	for at, r := range rules {
		all = append(all, fmt.Sprintf("%s\x00%t\x00%s\x00%d", at.path, at.exists, at.id, r))
	}
	sort.Strings(all)
	sort.Strings(leftOut)
	h := sha256.Sum256([]byte(strings.Join(all, "\n")))
	return rules, hex.EncodeToString(h[:]), leftOut
}

// inside: below one of the folders, not the folder itself.
func inside(path string, dirs []string) bool {
	for _, d := range dirs {
		if path != d && within(path, d) {
			return true
		}
	}
	return false
}

// mountInfo is this process's list of mounts.
var mountInfo = "/proc/self/mountinfo"

// mountPoints lists where filesystems are mounted. Automount points are left
// out: looking at one mounts it.
func mountPoints() []string {
	f, err := os.Open(mountInfo)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		w := strings.Fields(sc.Text())
		if len(w) < 7 {
			continue
		}
		for i := 6; i+1 < len(w); i++ {
			if w[i] == "-" {
				if w[i+1] != "autofs" {
					out = append(out, unescapeMount(w[4]))
				}
				break
			}
		}
	}
	return out
}

// unescapeMount reads the octal escapes of a mountinfo path (\040 is a space).
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// fileListFor returns the rules that apply to an agent, made again when what
// they name changed.
func (e *Engine) fileListFor(p *policy.Policy, home string, c FileContext, mounts []string) *fileList {
	fs := e.files
	paths := filePaths(p, home, c)
	key := p.Agent.ID
	for _, x := range paths {
		key += fmt.Sprintf("\x00%d%s", x.rule, x.path)
	}
	l := fs.lists[key]
	if l == nil {
		l = &fileList{slot: fs.nextSlot, policy: p.Agent.ID, named: naming{home, fileProject(home, c.Cwd)}, paths: paths}
		fs.nextSlot++
		fs.lists[key], fs.bySlot[l.slot] = l, l
	}
	rules, seen, leftOut := fileRules(l.paths, mounts)
	if strings.Join(leftOut, "\n") != strings.Join(l.leftOut, "\n") {
		for _, x := range leftOut {
			e.cfg.Log(events.Record{Type: events.Sensor, Kind: "file", Note: "files of " + l.policy + ": left out " + x})
		}
		l.leftOut = leftOut
	}
	if _, kept := e.keptFor(l); seen != l.seen || kept != l.kept || l.broken {
		e.setFileRules(l, rules)
		l.seen = seen
	}
	return l
}

func (e *Engine) setFileRules(l *fileList, rules map[place]fileguard.Rule) {
	want := map[string]bool{}
	for at := range rules {
		if at.exists {
			want[at.path] = true
		}
		want[filepath.Dir(at.path)] = true
	}
	paths := make([]string, 0, len(want))
	for x := range want {
		paths = append(paths, x)
	}
	sort.Strings(paths)
	ids, _ := e.cfg.FileGuard.Identify(paths)
	out := map[fileguard.Key]fileguard.Rule{}
	var errs []error
	for at, r := range rules {
		id, known := ids[at.path]
		if at.exists && known {
			out[fileguard.Key{Ident: id}] |= r
		}
		// By name too: the file may not exist yet, or be replaced.
		dir, name := filepath.Dir(at.path), filepath.Base(at.path)
		parent, ok := ids[dir]
		switch {
		case at.path == "/":
		case ok && len(name) <= fileguard.MaxName:
			out[fileguard.Key{Ident: parent, Name: name}] |= r
		case r&fileguard.Deny != 0 && at.exists && !known:
			errs = append(errs, fmt.Errorf("%s is denied but could not be identified", at.path))
		}
	}
	// A denied file or folder stays denied by identity while it exists, also
	// when its path no longer leads to it (a folder above it was renamed).
	for _, p := range l.paths {
		if p.rule == fileguard.Deny {
			e.keep(p.path, l.named, ids)
		}
	}
	kept, seen := e.keptFor(l)
	for _, id := range kept {
		out[fileguard.Key{Ident: id}] |= fileguard.Deny
	}
	l.kept = seen
	errs = append(errs, e.cfg.FileGuard.SetRules(l.slot, out))
	l.rules = len(out)
	err := errors.Join(errs...)
	if l.broken = err != nil; l.broken {
		e.fail("files of %s: %v", l.policy, err)
	}
}

// keptPerPath bounds what one denied path holds. The first ones stay: a path
// an agent can lead elsewhere time after time does not push them out.
const keptPerPath = 64

// keep holds on to what a denied path leads to now.
func (e *Engine) keep(from string, by naming, ids map[string]fileguard.Ident) {
	at, err := locate(from, false, nil)
	if err != nil || !at.exists {
		return
	}
	id, known := ids[at.path]
	key := from + "\x00" + at.id
	if k := e.files.kept[key]; k != nil {
		k.named[by] = true
		return
	}
	if !known {
		return
	}
	n := 0
	for _, k := range e.files.kept {
		if k.from == from {
			n++
		}
	}
	if n >= keptPerPath {
		e.sayPrograms("files\x00"+from, "kept", "files: "+from+" led to "+strconv.Itoa(n)+" files or folders; further ones are denied only at the path")
		return
	}
	f, err := openKept(at.path)
	if err != nil {
		e.fail("files: %s is denied but cannot be kept track of: %v", from, err)
		return
	}
	if st, err := f.Stat(); err != nil || fileID(st) != at.id || !isNode(st, id.Ino) {
		f.Close() // replaced just now: the next look finds the new one
		return
	}
	e.files.kept[key] = &keptFile{from: from, f: f, ident: id, named: map[naming]bool{by: true}}
}

// dropKept lets go of what was deleted (there is nothing left to deny) and of
// what no policy denies any more.
func (e *Engine) dropKept() {
	if len(e.files.kept) == 0 {
		return
	}
	// What applies now: a broken policy's last usable one, not a removed one.
	var policies []*policy.Policy
	for id := range e.lastGood {
		policies = append(policies, e.Policy(id))
	}
	denied := map[naming]map[string]bool{}
	wanted := func(k *keptFile) bool {
		for n := range k.named {
			if denied[n] == nil {
				denied[n] = map[string]bool{}
				for _, p := range policies {
					if wantsFiles(p) {
						for _, x := range deniedPaths(p, n) {
							denied[n][x] = true
						}
					}
				}
			}
			if denied[n][k.from] {
				return true
			}
		}
		return false
	}
	for key, k := range e.files.kept {
		if deleted(k.f) || !wanted(k) {
			k.f.Close()
			delete(e.files.kept, key)
		}
	}
}

// keptFor lists what was kept of a list's denied paths. The second result
// changes when the first does.
func (e *Engine) keptFor(l *fileList) ([]fileguard.Ident, string) {
	denied := map[string]bool{}
	for _, p := range l.paths {
		if p.rule == fileguard.Deny {
			denied[p.path] = true
		}
	}
	var ids []fileguard.Ident
	var keys []string
	for key, k := range e.files.kept {
		if denied[k.from] {
			ids, keys = append(ids, k.ident), append(keys, key)
		}
	}
	sort.Strings(keys)
	return ids, strings.Join(keys, "\n")
}

// syncFiles gives the guard what each group's agent may use.
func (e *Engine) syncFiles() {
	if !e.filesOn() {
		return
	}
	fs := e.files
	e.dropKept()
	want := map[uint64]fileSetting{}
	used := map[uint32]bool{}
	var mounts []string
	add := func(g *group, policyID string) {
		p := e.Policy(policyID)
		if !wantsFiles(p) || g.quarantined {
			return
		}
		c := e.fileContext(g)
		if c.Foreign {
			e.sayPrograms("files\x00"+g.name, "foreign", "files of "+p.Agent.ID+" (pid "+strconv.Itoa(g.top)+
				"): not checked, it runs with another root folder (a container)")
			return
		}
		cg, err := e.cfg.CgroupID(g.name)
		if err != nil {
			return
		}
		if mounts == nil {
			mounts = mountPoints()
		}
		home := ""
		if e.cfg.Home != nil {
			home = e.cfg.Home(g.agent.User)
		}
		l := e.fileListFor(p, home, c, mounts)
		used[l.slot] = true
		mode := e.arm("files", p.Agent.ID, p.FilesMode(), filesHash(p))
		if l.broken && mode == execguard.Enforce {
			// Rules are missing: keep what is in place, and refuse nothing by
			// a list that was never whole.
			if fs.applied[cg].mode != fileguard.Enforce {
				mode = execguard.Rehearse
			}
		}
		want[cg] = fileSetting{slot: l.slot, mode: fileguard.Mode(mode), confined: p.Confined()}
	}
	for top, g := range e.groups {
		if g.active || g.exec {
			add(g, e.policyID(top))
		}
	}
	for _, g := range e.retired {
		if (g.active || g.exec) && g.top != 0 {
			add(g, g.policy)
		}
	}
	for cg := range fs.applied {
		if _, ok := want[cg]; !ok {
			e.cfg.FileGuard.RemoveAgent(cg)
			delete(fs.applied, cg)
		}
	}
	for cg, s := range want {
		if fs.applied[cg] != s {
			if err := e.cfg.FileGuard.SetAgent(cg, s.slot, s.mode, s.confined); err != nil {
				e.fail("files: %v", err)
				continue
			}
			fs.applied[cg] = s
		}
	}
	for key, l := range fs.lists {
		if !used[l.slot] {
			e.cfg.FileGuard.DropRules(l.slot)
			delete(fs.lists, key)
			delete(fs.bySlot, l.slot)
		}
	}
}

func filesHash(p *policy.Policy) string {
	s := p.Agent.ID
	for _, l := range [][]string{p.Filesystem.ReadWrite, p.Filesystem.ReadOnly, p.Filesystem.Deny} {
		l = append([]string(nil), l...)
		sort.Strings(l)
		s += "\x01" + strings.Join(l, "\x00")
	}
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

// FileRefused logs what the guard refused (or would have). In a rehearsal, an
// access nothing allows starts the wait for enforce again; one that is denied
// is what the policy asks for and does not.
func (e *Engine) FileRefused(r fileguard.Refusal) {
	if !e.filesOn() {
		return
	}
	var agent *events.Agent
	for _, g := range append(e.groupList(), e.retired...) {
		if cg, err := e.cfg.CgroupID(g.name); err == nil && cg == r.Cgroup {
			a := g.agent
			agent = &a
			break
		}
	}
	if l := e.files.bySlot[r.Slot]; l != nil && r.Mode == fileguard.Rehearse && !r.Denied {
		e.missed("files", l.policy)
	}
	access, rule := "read", "filesystem (outside read_write and read_only)"
	if r.Write {
		access, rule = "write", "filesystem (not writable by the policy)"
	}
	if r.Denied {
		rule = "filesystem.deny"
	}
	qk := fmt.Sprintf("%d/%s/%s", r.Cgroup, access, r.Path)
	if t, ok := e.files.quiet[qk]; ok && e.cfg.Now().Sub(t) < refusalQuiet {
		return
	}
	if len(e.files.quiet) > 4096 {
		e.files.quiet = map[string]time.Time{}
	}
	e.files.quiet[qk] = e.cfg.Now()
	note := "refused"
	if r.Mode == fileguard.Rehearse {
		note = "would be refused (rehearse)"
	}
	e.cfg.Log(events.Record{Type: events.Decision, Kind: "file", Action: policy.Deny, Enforced: r.Mode == fileguard.Enforce,
		Source: "daemon", Agent: agent, PID: r.PID, Comm: r.Comm, Path: r.Path, Access: access, Rule: rule, Note: note})
}

// FileStatus is one policy's file rules as the guard has them.
type FileStatus struct {
	Policy   string    `json:"policy"`
	Mode     string    `json:"mode"` // what the guard does: rehearse | enforce
	Asked    string    `json:"asked"`
	Rules    int       `json:"rules"`
	LeftOut  []string  `json:"left_out,omitempty"`
	Waits    time.Time `json:"enforce_from,omitempty"`
	Instance int       `json:"instances"`
}

func (e *Engine) fileStatus() []FileStatus {
	by := map[uint32]*FileStatus{}
	for _, s := range e.files.applied {
		l := e.files.bySlot[s.slot]
		if l == nil {
			continue
		}
		st := by[s.slot]
		if st == nil {
			st = &FileStatus{Policy: l.policy, Mode: execguard.Mode(s.mode).String(), Rules: l.rules, LeftOut: l.leftOut}
			if p := e.Policy(l.policy); p != nil {
				st.Asked = p.FilesMode()
			}
			if r := e.prog.rehearsals["files\x00"+l.policy]; r != nil && s.mode == fileguard.Rehearse && st.Asked == policy.ProgramsEnforce {
				st.Waits = r.cleanSince().Add(e.cfg.MinRehearsal)
			}
			by[s.slot] = st
		}
		st.Instance++
	}
	out := make([]FileStatus, 0, len(by))
	for _, st := range by {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Policy < out[j].Policy })
	return out
}
