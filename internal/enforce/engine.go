package enforce

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/policy"
)

// CgroupAPI is the part of Cgroups the engine uses (faked in tests).
type CgroupAPI interface {
	Ensure(name string) error
	Move(name string, pids []int) (int, error)
	Freeze(name string, on bool) error
	Remove(name string) (busy bool, err error)
	Rel(name string) string
	List() []string
}

// Limits.
const (
	maxForced = 256              // run --enforce registrations alive at once
	dnsMinTTL = 10 * time.Minute // CDNs rotate addresses: keep recent ones
	dnsMaxTTL = time.Hour        // an answer never vouches for longer
)

// Engine keeps the enforcement state of the running agents and turns it
// into cgroups and nftables rules. It is driven from the daemon's single
// goroutine and is not safe for concurrent use.
type Engine struct {
	cfg EngineConfig

	set      policy.Set
	lastGood map[string]*policy.Policy // agent id ("*" too) -> last usable policy
	// lastGoodPath is the file each lastGood policy came from.
	lastGoodPath map[string]string
	keptPolicies map[string]savedPolicy // lastGood as the state file holds it

	known   map[int]instance // running agent instances by top pid
	groups  map[int]*group   // groups of running instances by top pid
	retired []*group         // groups of stopped instances, removed once empty
	forced  map[int]instance // run --enforce registrations (agent.ID is the policy; persisted)
	// stays: instances started inside an enforced group, which they stay in
	// under that group's policy (top pid -> group).
	stays   map[int]*group
	qAgents map[string]bool // quarantined agent ids (persisted)
	qPIDs   map[int]bool    // quarantined instances (persisted)
	dns     map[string]map[string]time.Time

	dirty      bool
	tableEmpty bool
	failUntil  time.Time // back off after a failed apply
	failDelay  time.Duration
	LastError  string

	prog  *progState
	files *fileState

	saved []byte // the state file as last written
	// parked: groups of the state file, written back as they are while this
	// daemon cannot enforce.
	parked []savedGroup
}

type instance struct {
	agent events.Agent
	start uint64 // process start time (boot ticks); 0 if unknown
}

type group struct {
	agent       events.Agent
	policy      string // the policy's id: what it stays under once its agent has exited
	top         int
	start       uint64
	name        string
	active      bool // in nftables (enforced or quarantined)
	exec        bool // programs or files checked (rehearsed or enforced)
	quarantined bool
	forced      bool // run --enforce: held whatever its policy's mode
	// restored: an earlier daemon left it and no instance has taken it over
	// yet. held is whether it was in nftables then.
	restored bool
	held     bool
}

// EngineConfig configures an engine. Without Cgroups and Firewall it decides
// and logs only.
type EngineConfig struct {
	Cgroups   CgroupAPI
	Firewall  Firewall
	Resolvers []net.IP
	StatePath string
	Log       func(events.Record)
	Now       func() time.Time
	// Members returns an instance's processes now (top first); nil means
	// just the top.
	Members func(top int) []int
	// GroupOf is the name of the agent group a process is in now, "" when it
	// is in none (nil: only Members is asked). Unlike Members it also knows
	// processes whose agent has exited.
	GroupOf func(pid int) string
	// Alive returns a process's start time, false when it is gone.
	Alive func(pid int) (uint64, bool)
	// DestroySockets closes the TCP and UDP sockets the processes hold
	// (they were opened outside the group, so its rules never see them).
	DestroySockets func(pids []int) (int, error)
	// ExecGuard checks the programs agents in a group start (nil: policies'
	// programs are not checked). CgroupID gives a group's cgroup id.
	ExecGuard ExecGuard
	CgroupID  func(name string) (uint64, error)
	// FileGuard checks the files agents in a group use (nil: a running
	// agent's files are only logged). FileContext describes an instance.
	FileGuard   FileGuard
	FileContext func(top int) FileContext
	// MinRehearsal is how long a programs or files list must rehearse, unchanged and
	// without a refusal, before enforce arms it.
	MinRehearsal time.Duration
	// Home is an agent user's home folder, for {home} in programs.
	Home func(user string) string
}

// NewEngine creates an engine, loads the persisted state and, when active,
// adopts the groups a previous daemon left behind: as they were saved, and
// thawed and without rules when nothing is known about them.
func NewEngine(c EngineConfig) *Engine {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = func(events.Record) {}
	}
	e := &Engine{cfg: c, lastGood: map[string]*policy.Policy{}, lastGoodPath: map[string]string{}, known: map[int]instance{}, groups: map[int]*group{},
		forced: map[int]instance{}, stays: map[int]*group{}, qAgents: map[string]bool{}, qPIDs: map[int]bool{}, dns: map[string]map[string]time.Time{},
		tableEmpty: true, prog: newProgState(), files: newFileState()}
	was := e.loadState()
	if !e.Active() {
		e.parked = was
		return e
	}
	for _, name := range c.Cgroups.List() {
		g := &group{name: name}
		if i := slices.IndexFunc(was, func(s savedGroup) bool { return s.Name == name }); i >= 0 {
			// An empty one holds nothing, quarantined or not.
			if busy, err := c.Cgroups.Remove(name); !busy && err == nil {
				continue
			}
			g = e.restoreGroup(was[i])
		}
		// A crashed daemon may have left it frozen, a stopped one thawed it.
		_ = c.Cgroups.Freeze(name, g.quarantined)
		e.retired = append(e.retired, g)
	}
	return e
}

// restoreGroup is a saved group as it goes on without its instance: under the
// rules it had, until it is empty or released.
func (e *Engine) restoreGroup(s savedGroup) *group {
	g := &group{agent: events.Agent{ID: s.Agent, Name: s.AgentName, User: s.User, PID: s.Top}, policy: s.Policy,
		top: s.Top, start: s.Start, name: s.Name, exec: s.Exec, forced: s.Forced,
		quarantined: s.Quarantined || e.qAgents[s.Agent], restored: true, held: s.Active}
	e.recheck(g)
	return g
}

// recheck puts a restored group under rules if it is quarantined, or was
// under them and its policy still asks for that (one of run --enforce: is
// still there). A broken policy file never lifts them.
func (e *Engine) recheck(g *group) {
	p := e.Policy(g.policy)
	enforced := p != nil && (g.forced || p.Mode == policy.Enforce)
	if p == nil {
		_, err := e.set.For(g.policy)
		enforced = err != nil
	}
	g.active = g.quarantined || (g.held && enforced)
	e.dirty = true
}

// adopt gives an instance back the group an earlier daemon had it in, so it
// has one group and what was started in it still points at that one.
func (e *Engine) adopt(top int, start uint64) {
	i := slices.IndexFunc(e.retired, func(g *group) bool { return g.restored && g.top == top && g.start == start })
	if i < 0 || start == 0 || e.groups[top] != nil {
		return
	}
	g := e.retired[i]
	e.retired = slices.Delete(e.retired, i, i+1)
	e.groups[top] = g
	if g.quarantined && !e.quarantinedInst(top) {
		e.qPIDs[top] = true
	}
	// One that was started inside another agent's group stays under that
	// group's policy, also when that agent is gone.
	if _, own := e.forced[top]; !own && (g.forced || g.policy != e.known[top].agent.ID) {
		h := &group{name: g.name, policy: g.policy, forced: g.forced, restored: true, held: g.held}
		e.recheck(h)
		e.stays[top] = h
	}
}

// Active reports whether the engine can enforce (cgroups and firewall).
func (e *Engine) Active() bool { return e.cfg.Cgroups != nil && e.cfg.Firewall != nil }

// SetPolicies installs a new policy set. An agent whose file became broken
// keeps its last usable policy, also across a restart, so a typo never lifts
// enforcement.
func (e *Engine) SetPolicies(s policy.Set) {
	for _, id := range s.SortedIDs() {
		if p, err := s.For(id); err == nil && p != nil {
			e.lastGood[id] = p
			e.lastGoodPath[id] = s.PathFor(id)
		}
	}
	e.set = s
	e.keepPolicies()
	for _, g := range e.retired {
		if g.restored {
			e.recheck(g)
		}
	}
	for _, h := range e.stays {
		if h.restored {
			e.recheck(h)
		}
	}
	// The groups others stay in come first: those follow what they do.
	for _, inner := range []bool{false, true} {
		for top := range e.known {
			if (e.stays[top] != nil) == inner {
				_ = e.evaluate(top, false)
			}
		}
	}
	e.dirty = true
	e.saveState()
}

// keepPolicies prepares what the state file holds of the usable policies. One
// that was removed is forgotten: a broken file must not bring it back.
func (e *Engine) keepPolicies() {
	e.keptPolicies = map[string]savedPolicy{}
	for id, p := range e.lastGood {
		if _, err := e.set.For(id); err == nil && !e.set.Has(id) {
			delete(e.lastGood, id)
			delete(e.lastGoodPath, id)
			continue
		}
		e.keptPolicies[id] = savedPolicy{Path: e.lastGoodPath[id], YAML: p.Source()}
	}
}

// Policy returns the policy that applies to an agent: its own; if that (or
// the default) is broken, the last usable one; else the default.
func (e *Engine) Policy(agentID string) *policy.Policy {
	p, err := e.set.For(agentID)
	if err == nil {
		return p
	}
	if lg := e.lastGood[agentID]; lg != nil {
		return lg
	}
	return e.lastGood[policy.AnyAgent]
}

// policyFile is the file of the policy Policy returns for an agent ("" when
// none), so status can say where an enforced policy came from.
func (e *Engine) policyFile(agentID string) string {
	if p, err := e.set.For(agentID); err == nil && p != nil {
		return e.set.PathFor(agentID)
	}
	if e.lastGood[agentID] != nil {
		return e.lastGoodPath[agentID]
	}
	return e.lastGoodPath[policy.AnyAgent]
}

// policyID is the policy an instance is enforced by: the one a re-run asked
// for, else that of the group it was started in, else the recognised agent's.
func (e *Engine) policyID(top int) string {
	if f, ok := e.forced[top]; ok {
		return f.agent.ID
	}
	if h := e.outer(top); h != nil {
		return e.groupPolicy(h)
	}
	return e.known[top].agent.ID
}

// Enforcing reports whether an agent instance is enforced (its denials
// block) and the policy that applies.
func (e *Engine) Enforcing(top int, agentID string) (bool, *policy.Policy) {
	f, forced := e.forced[top]
	g, h := e.groups[top], e.outer(top)
	switch {
	case forced:
		agentID = f.agent.ID
	case h != nil:
		agentID = e.groupPolicy(h)
		if g == nil {
			g = h
		}
	}
	p := e.Policy(agentID)
	if g == nil || !g.active || !e.Active() {
		return false, p
	}
	return forced || h != nil || g.quarantined || (p != nil && p.Mode == policy.Enforce), p
}

// holds reports whether a group's rules block anything: a programs list that
// is only rehearsed does not.
func (e *Engine) holds(g *group) bool {
	return g.active || g.quarantined
}

// groupPolicy is the id of the policy a group is under.
func (e *Engine) groupPolicy(g *group) string {
	if e.groups[g.top] == g {
		return e.policyID(g.top)
	}
	return g.policy
}

// outer is the group an instance was started in and stays under, nil when it
// has its own policy.
func (e *Engine) outer(top int) *group {
	h := e.stays[top]
	if h == nil || !e.holds(h) {
		return nil
	}
	return h
}

// holder is the group that holds a process: the one the kernel says it is
// in, else the one of the instance it belongs to or was started by (it may
// not have been moved yet). nil when nothing holds it.
func (e *Engine) holder(pid, parent int) *group {
	if e.cfg.GroupOf != nil {
		if in := e.cfg.GroupOf(pid); in != "" {
			for _, g := range append(e.groupList(), e.retired...) {
				if g.name == in && e.holds(g) {
					return g
				}
			}
		}
	}
	of := func(top int) *group {
		if g := e.groups[top]; g != nil && e.holds(g) {
			return g
		}
		return e.outer(top)
	}
	if g := of(pid); g != nil {
		return g
	}
	if g := of(parent); g != nil {
		return g
	}
	for top := range e.known {
		if slices.Contains(e.members(top), pid) {
			if g := of(top); g != nil {
				return g
			}
		}
	}
	return nil
}

func (e *Engine) startOf(pid int) uint64 {
	if e.cfg.Alive == nil {
		return 0
	}
	s, _ := e.cfg.Alive(pid)
	return s
}

// AgentStarted puts an agent into enforcement if its policy or a
// quarantine says so. An agent started inside a group that is enforced stays
// under that group's policy, whatever it is called: a program's name must not
// be a way out. parent is the top pid of the agent it was started by.
func (e *Engine) AgentStarted(a events.Agent, parent int) {
	start := e.startOf(a.PID)
	if f, ok := e.forced[a.PID]; ok && f.start != 0 && start != 0 && f.start != start {
		delete(e.forced, a.PID) // the pid was reused
		e.saveState()
	}
	if g := e.groups[a.PID]; g != nil && g.start != start {
		e.retire(a.PID)
	}
	if k, ok := e.known[a.PID]; ok && k.start != start {
		delete(e.stays, a.PID)
	}
	e.known[a.PID] = instance{agent: a, start: start}
	e.adopt(a.PID, start) // its own group is not one it was started inside
	if _, forced := e.forced[a.PID]; !forced && e.groups[a.PID] == nil && e.Active() {
		if h := e.holder(a.PID, parent); h != nil {
			e.stays[a.PID] = h
			if id := e.groupPolicy(h); id != a.ID {
				e.cfg.Log(events.Record{Type: events.Decision, Kind: "agent", Action: "enforce", Agent: &a, PID: a.PID, Enforced: true, Source: "daemon",
					Note: "started inside " + id + ", so it stays under the policy of " + id})
			}
		}
	}
	_ = e.evaluate(a.PID, false)
}

// AgentStopped forgets an instance; its group is removed once empty.
func (e *Engine) AgentStopped(pid int) {
	_, forced := e.forced[pid]
	saved := forced || e.qPIDs[pid]
	delete(e.known, pid)
	delete(e.qPIDs, pid)
	delete(e.forced, pid)
	e.retire(pid)
	delete(e.stays, pid)
	if saved {
		e.saveState()
	}
}

func (e *Engine) retire(top int) {
	if g := e.groups[top]; g != nil {
		delete(e.groups, top)
		e.retired = append(e.retired, g)
		e.dirty = true
		e.saveState()
	}
}

// Force enforces one process (a re-run agent registering itself before it
// execs) with agentID's policy, whatever its mode.
func (e *Engine) Force(pid int, agentID string) error {
	if !e.Active() {
		return errors.New("enforcement is not active (daemon not root, or no cgroup v2/nftables)")
	}
	if pid <= 0 || agentID == "" {
		return errors.New("enforce_pid needs a pid and an agent id")
	}
	if _, ok := e.forced[pid]; !ok && len(e.forced) >= maxForced {
		return fmt.Errorf("too many processes registered with run --enforce (%d)", maxForced)
	}
	start, alive := uint64(0), true
	if e.cfg.Alive != nil {
		start, alive = e.cfg.Alive(pid)
	}
	if !alive {
		return fmt.Errorf("no process %d", pid)
	}
	a := events.Agent{ID: agentID, Name: agentID, PID: pid}
	e.forced[pid] = instance{agent: a, start: start}
	if k, ok := e.known[pid]; !ok || k.start != start {
		e.known[pid] = instance{agent: a, start: start}
	}
	if err := e.evaluate(pid, true); err != nil {
		delete(e.forced, pid)
		e.saveState()
		return err
	}
	e.saveState()
	if err := e.Flush(); err != nil {
		return err
	}
	if e.dirty {
		// Flush is waiting after a failure: the rules are not in place.
		return fmt.Errorf("the rules could not be applied yet: %s", e.LastError)
	}
	return nil
}

// Owner is the agent whose group a process is in, whether or not the group
// blocks anything now, else the agent of what holds it. It finds a process
// that no longer has its agent among its parents. A group an earlier daemon
// left is named by the group until its agent is found again.
func (e *Engine) Owner(pid int) (events.Agent, bool) {
	if e.cfg.GroupOf != nil {
		if in := e.cfg.GroupOf(pid); in != "" {
			for _, g := range append(e.groupList(), e.retired...) {
				if g.name == in && g.agent.ID != "" {
					return g.agent, true
				}
			}
			return events.Agent{ID: in}, true
		}
	}
	if g := e.holder(pid, 0); g != nil {
		return g.agent, true
	}
	return events.Agent{}, false
}

// Held reports whether a process is under rules that block, and which: the
// policy's id, and whether it is quarantined.
func (e *Engine) Held(pid int) (policyID string, quarantined, held bool) {
	g := e.holder(pid, 0)
	if g == nil {
		return "", false, false
	}
	return e.groupPolicy(g), g.quarantined, true
}

// Quarantine freezes and isolates agents: by id (every instance, now and
// later, and what ended ones left running; persisted) or by pid (one instance).
// It returns how many of these were quarantined.
func (e *Engine) Quarantine(agentID string, pid int) (int, error) {
	if !e.Active() {
		return 0, errors.New("enforcement is not active (daemon not root, or no cgroup v2/nftables)")
	}
	if pid != 0 {
		if _, ok := e.known[pid]; !ok {
			return 0, fmt.Errorf("no running agent with pid %d", pid)
		}
		e.qPIDs[pid] = true
	}
	if agentID != "" {
		e.qAgents[agentID] = true
	}
	e.saveState()
	n := 0
	var errs []string
	for top, inst := range e.known {
		if inst.agent.ID != agentID && top != pid {
			continue
		}
		a := inst.agent
		if err := e.evaluate(top, false); err != nil {
			errs = append(errs, fmt.Sprintf("%s (pid %d): %v", a.ID, top, err))
			continue
		}
		n++
		e.cfg.Log(events.Record{Type: events.Decision, Kind: "agent", Action: "quarantine", Agent: &a, PID: top, Enforced: true, Source: "daemon"})
	}
	// What an ended instance left running is that agent's too.
	for _, g := range e.retired {
		if agentID == "" || g.agent.ID != agentID || g.quarantined {
			continue
		}
		if busy, err := e.cfg.Cgroups.Remove(g.name); !busy && err == nil {
			continue // nothing left in it: Tick forgets it
		}
		if err := e.cfg.Cgroups.Freeze(g.name, true); err != nil {
			errs = append(errs, fmt.Sprintf("what %s (pid %d) left running: %v", g.agent.ID, g.top, err))
			continue
		}
		g.quarantined, e.dirty = true, true
		n++
		a := g.agent
		e.cfg.Log(events.Record{Type: events.Decision, Kind: "agent", Action: "quarantine", Agent: &a, PID: g.top, Enforced: true, Source: "daemon",
			Note: "the agent ended; what it left running is held"})
	}
	e.saveState()
	if err := e.Flush(); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return n, errors.New(strings.Join(errs, "; "))
	}
	return n, nil
}

// ErrNotQuarantined: a release named an id or pid that no quarantine holds,
// so nothing was lifted (a policy in enforce mode is not a quarantine).
var ErrNotQuarantined = errors.New("not quarantined")

// Quarantined reports whether a release of (agentID, pid) has anything to
// lift: the id's quarantine, the pid's, the id quarantine of the pid's agent,
// or a stopped instance's group still frozen.
func (e *Engine) Quarantined(agentID string, pid int) bool {
	if agentID != "" && e.qAgents[agentID] {
		return true
	}
	if pid != 0 {
		if e.qPIDs[pid] {
			return true
		}
		if inst, ok := e.known[pid]; ok && e.qAgents[inst.agent.ID] {
			return true
		}
	}
	for _, g := range e.retired {
		if g.quarantined && ((agentID != "" && g.agent.ID == agentID) || (pid != 0 && g.top == pid)) {
			return true
		}
	}
	return slices.ContainsFunc(e.parked, func(s savedGroup) bool { return s.Quarantined && s.names(agentID, pid) })
}

// Release lifts a quarantine (by id or pid). An instance still quarantined
// another way (its id, when released by pid) stays frozen and is not
// counted. A release with nothing to lift changes nothing and returns
// ErrNotQuarantined.
func (e *Engine) Release(agentID string, pid int) (int, error) {
	if !e.Quarantined(agentID, pid) {
		return 0, ErrNotQuarantined
	}
	if agentID != "" {
		delete(e.qAgents, agentID)
	}
	if pid != 0 {
		delete(e.qPIDs, pid)
	}
	e.saveState()
	n := 0
	var still []string
	for top, inst := range e.known {
		if inst.agent.ID != agentID && top != pid {
			continue
		}
		if e.quarantinedInst(top) {
			// Held by what this release did not name: the id (released
			// by pid) or the pid (released by id).
			if e.qAgents[inst.agent.ID] {
				still = append(still, "release the id "+inst.agent.ID)
			} else {
				still = append(still, "release the pid "+strconv.Itoa(top))
			}
			continue
		}
		if g := e.groups[top]; g != nil && e.Active() {
			_ = e.cfg.Cgroups.Freeze(g.name, false)
		}
		_ = e.evaluate(top, false)
		n++
		a := inst.agent
		e.cfg.Log(events.Record{Type: events.Decision, Kind: "agent", Action: "release", Agent: &a, PID: top, Source: "daemon"})
	}
	// Groups of stopped instances keep their leftover processes frozen
	// until released.
	for _, g := range e.retired {
		if (agentID != "" && g.agent.ID == agentID) || (pid != 0 && g.top == pid) {
			if e.Active() {
				_ = e.cfg.Cgroups.Freeze(g.name, false)
			}
			if g.quarantined {
				n++
			}
			g.quarantined = false
			if g.restored {
				e.recheck(g)
			}
			e.dirty = true
		}
	}
	// The same for the groups that wait for a daemon that enforces: it must not
	// find them quarantined.
	for i := range e.parked {
		s := &e.parked[i]
		_, running := e.known[s.Top]
		if !s.Quarantined || !s.names(agentID, pid) || (running && e.quarantinedInst(s.Top)) {
			continue
		}
		s.Quarantined = false
		if !running {
			n++
		}
	}
	var err error
	if e.Active() {
		err = e.Flush()
	}
	e.saveState()
	if len(still) > 0 && err == nil {
		sort.Strings(still)
		err = fmt.Errorf("%d instance(s) stay quarantined: %s", len(still), strings.Join(still, "; "))
	}
	return n, err
}

func (e *Engine) quarantinedInst(top int) bool {
	return e.qAgents[e.known[top].agent.ID] || e.qPIDs[top]
}

// evaluate decides whether an instance must be in an enforced group and
// puts its whole current process tree there. beforeExec is a re-run that
// registers before it starts the agent (it has no connections to close).
func (e *Engine) evaluate(top int, beforeExec bool) error {
	if !e.Active() {
		return nil
	}
	inst, ok := e.known[top]
	if !ok {
		return nil
	}
	defer e.saveState() // what each group is under outlives this daemon
	e.adopt(top, inst.start)
	p := e.Policy(e.policyID(top))
	_, forced := e.forced[top]
	q := e.quarantinedInst(top)
	g, h := e.groups[top], e.outer(top)
	if h != nil && !forced && !q && g == nil {
		// Its processes belong in the group it was started in. Nothing is
		// moved out of it.
		_, err := e.cfg.Cgroups.Move(h.name, e.loose(h, e.members(top)))
		return err
	}
	wantNet := q || forced || (h != nil && h.active) || (p != nil && p.Mode == policy.Enforce)
	wantExec := e.programsOn() && wantsPrograms(p) || e.filesOn() && wantsFiles(p)
	if !wantNet && !wantExec {
		if g != nil && (g.active || g.exec || g.quarantined) {
			g.active, g.exec, g.quarantined, g.restored = false, false, false, false
			e.dirty = true
		}
		return nil
	}
	if g == nil {
		name := GroupName(e.policyID(top), top)
		if inst.start != 0 {
			name += "-" + strconv.FormatUint(inst.start%1000000, 10)
		}
		if err := e.cfg.Cgroups.Ensure(name); err != nil {
			e.fail("cgroup %s: %v", name, err)
			return err
		}
		g = &group{agent: inst.agent, top: top, start: inst.start, name: name}
		e.groups[top] = g
		// A leftover of this name that nothing was known about is this group
		// again: Tick must not thaw and remove it.
		e.retired = slices.DeleteFunc(e.retired, func(o *group) bool { return o.name == name })
	}
	g.agent, g.policy = inst.agent, e.policyID(top)
	g.forced = forced || (h != nil && h.forced)
	pids := e.members(top)
	if !q {
		pids = e.loose(g, pids)
	}
	moved, err := e.cfg.Cgroups.Move(g.name, pids)
	if moved == 0 {
		if err == nil {
			err = errors.New("no process left to move")
		}
		e.fail("move %s into %s: %v", inst.agent.ID, g.name, err)
		return err
	}
	if wantNet && !beforeExec && (!g.active || g.restored) && e.cfg.DestroySockets != nil {
		// Sockets opened before the move keep their old cgroup, so the
		// group's rules never see them: close them.
		if n, err := e.cfg.DestroySockets(pids); err != nil {
			e.cfg.Log(events.Record{Type: events.Sensor, Agent: &g.agent, PID: top,
				Note: fmt.Sprintf("connections opened before enforcement could not be closed (%v): they are not covered by the rules until they end", err)})
		} else if n > 0 {
			e.cfg.Log(events.Record{Type: events.Decision, Kind: "network", Action: "close", Agent: &g.agent, PID: top, Enforced: true, Source: "daemon",
				Note: fmt.Sprintf("%d connections opened before enforcement were closed", n)})
		}
	}
	if err := e.cfg.Cgroups.Freeze(g.name, q); err != nil {
		e.fail("freeze %s: %v", g.name, err)
		return err
	}
	g.quarantined, g.restored = q, false
	g.active, g.exec = wantNet, wantExec
	e.dirty = true
	return nil
}

// loose leaves out the processes another group already holds (an instance
// started inside this one and enforced on its own): moving them back and forth
// would leave them under whichever group moved last.
func (e *Engine) loose(g *group, pids []int) []int {
	if e.cfg.GroupOf == nil {
		return pids
	}
	held := map[string]bool{}
	for _, o := range append(e.groupList(), e.retired...) {
		if o != g && e.holds(o) {
			held[o.name] = true
		}
	}
	var out []int
	for _, pid := range pids {
		if pid == g.top || !held[e.cfg.GroupOf(pid)] {
			out = append(out, pid)
		}
	}
	return out
}

func (e *Engine) members(top int) []int {
	if e.cfg.Members != nil {
		if m := e.cfg.Members(top); len(m) > 0 {
			return m
		}
	}
	return []int{top}
}

// TrustedDNS reports whether a DNS answer's source is one of the configured
// resolvers (answers from anywhere else could forge allowed addresses).
// With a loopback stub resolver, answers come from loopback.
func (e *Engine) TrustedDNS(src net.IP) bool {
	if src == nil {
		return false
	}
	for _, r := range e.cfg.Resolvers {
		if r.Equal(src) || (r.IsLoopback() && src.IsLoopback()) {
			return true
		}
	}
	return false
}

// DNS records what a name resolved to, for the host rules of the policies.
// Names no policy names are ignored.
func (e *Engine) DNS(name string, ips []net.IP, ttl time.Duration) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !e.relevant(name) {
		return
	}
	if ttl < dnsMinTTL {
		ttl = dnsMinTTL
	}
	if ttl > dnsMaxTTL {
		ttl = dnsMaxTTL
	}
	m := e.dns[name]
	if m == nil {
		m = map[string]time.Time{}
		e.dns[name] = m
	}
	for _, ip := range ips {
		k := ip.String()
		if v4 := ip.To4(); v4 != nil {
			k = v4.String()
		}
		if _, had := m[k]; !had {
			e.dirty = true
		}
		m[k] = e.cfg.Now().Add(ttl)
	}
}

func (e *Engine) relevant(name string) bool {
	for _, p := range e.allPolicies() {
		for _, r := range append(append([]policy.Rule(nil), p.Network.Allow...), p.Network.Deny...) {
			if r.Host != "" && policy.HostMatches(r.Host, name) {
				return true
			}
		}
	}
	return false
}

// allPolicies are every policy that may apply: the usable ones and the last
// good ones of broken files. Addresses are learnt for all of them, so they
// are ready before an agent starts.
func (e *Engine) allPolicies() []*policy.Policy {
	var out []*policy.Policy
	seen := map[string]bool{}
	for _, id := range e.set.SortedIDs() {
		if p, err := e.set.For(id); err == nil && p != nil {
			out = append(out, p)
			seen[id] = true
		}
	}
	for id, p := range e.lastGood {
		if !seen[id] {
			out = append(out, p)
		}
	}
	return out
}

// HostOf names an address from the resolved hosts ("" if unknown), so
// decisions use the same names as the rules.
func (e *Engine) HostOf(ip string) string {
	best := ""
	for name, ips := range e.dns {
		if _, ok := ips[ip]; ok && (best == "" || name < best) {
			best = name
		}
	}
	return best
}

// Hosts are the exact host names the policies name: the daemon resolves
// them ahead of the agents (wildcards are learnt from DNS answers).
func (e *Engine) Hosts() []string {
	seen := map[string]bool{}
	for _, p := range e.allPolicies() {
		for _, r := range append(append([]policy.Rule(nil), p.Network.Allow...), p.Network.Deny...) {
			if r.Host != "" && !strings.HasPrefix(r.Host, "*.") {
				seen[strings.ToLower(r.Host)] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Tick forgets instances whose process is gone (or was replaced), moves
// processes that joined an enforced instance since the last move, expires
// DNS entries and removes empty groups of stopped instances.
func (e *Engine) Tick() {
	now := e.cfg.Now()
	if e.cfg.Alive != nil {
		for top, inst := range e.known {
			if start, ok := e.cfg.Alive(top); !ok || (inst.start != 0 && start != inst.start) {
				e.AgentStopped(top)
			}
		}
		for pid, f := range e.forced {
			if start, ok := e.cfg.Alive(pid); !ok || (f.start != 0 && start != f.start) {
				e.AgentStopped(pid)
			}
		}
	}
	if e.Active() {
		for top, g := range e.groups {
			if g.active || g.exec {
				pids := e.members(top)
				if !g.quarantined {
					pids = e.loose(g, pids)
				}
				_, _ = e.cfg.Cgroups.Move(g.name, pids)
			}
		}
		for top := range e.stays {
			if h := e.outer(top); h != nil && e.groups[top] == nil {
				_, _ = e.cfg.Cgroups.Move(h.name, e.loose(h, e.members(top)))
			}
		}
	}
	if e.programsOn() {
		e.checkReplaced()
	}
	if e.programsOn() || e.filesOn() {
		e.prog.dirty = true // arming depends on the time
	}
	e.forgetContexts()
	for name, m := range e.dns {
		for ip, exp := range m {
			if now.After(exp) {
				delete(m, ip)
				e.dirty = true
			}
		}
		if len(m) == 0 {
			delete(e.dns, name)
		}
	}
	if e.Active() {
		kept := e.retired[:0]
		for _, g := range e.retired {
			if g.quarantined {
				kept = append(kept, g) // frozen leftovers wait for release
				continue
			}
			_ = e.cfg.Cgroups.Freeze(g.name, false)
			if busy, _ := e.cfg.Cgroups.Remove(g.name); busy {
				kept = append(kept, g)
			} else {
				e.dirty = true
			}
		}
		e.retired = kept
	}
	e.saveState()
}

// Rules builds the nftables rules of the active groups. Groups of stopped
// instances that still hold processes keep their last rules.
func (e *Engine) Rules() []NetRules {
	var out []NetRules
	add := func(g *group, id string) {
		nr := NetRules{Name: g.name, Cgroup: e.cfg.Cgroups.Rel(g.name), Resolvers: e.cfg.Resolvers}
		if g.quarantined {
			nr.Quarantine = true
			out = append(out, nr)
			return
		}
		p := e.Policy(id)
		if p == nil {
			nr.Quarantine = true // enforced with no usable policy: nothing goes out
			out = append(out, nr)
			return
		}
		nr.DefaultAllow = p.Network.Default == policy.Allow
		nr.Allow = e.elems(p.Network.Allow)
		nr.Deny = e.elems(p.Network.Deny)
		out = append(out, nr)
	}
	for top, g := range e.groups {
		if g.active {
			add(g, e.policyID(top))
		}
	}
	for _, g := range e.retired {
		if g.active || g.quarantined {
			add(g, g.policy)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (e *Engine) elems(rules []policy.Rule) []Elem {
	var out []Elem
	for _, r := range rules {
		lo, hi := r.Port, r.Port
		if r.Port == 0 {
			lo, hi = 0, 65535
		}
		if r.CIDR != "" {
			if _, n, err := net.ParseCIDR(r.CIDR); err == nil {
				out = append(out, Elem{Net: n, PortLo: lo, PortHi: hi})
			}
			continue
		}
		for name, ips := range e.dns {
			if !policy.HostMatches(r.Host, name) {
				continue
			}
			for ip := range ips {
				if parsed := net.ParseIP(ip); parsed != nil {
					out = append(out, Elem{Net: hostNet(parsed), PortLo: lo, PortHi: hi})
				}
			}
		}
	}
	return out
}

func hostNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

// Flush applies the rules if anything changed. After a failure it backs off
// (up to a minute) instead of retrying every call.
func (e *Engine) Flush() error {
	if !e.Active() {
		return nil
	}
	if e.dirty {
		e.prog.dirty = true
	}
	if e.prog.dirty {
		e.prog.dirty = e.programsOn() // syncPrograms is next
		e.syncFiles()
	}
	e.syncPrograms()
	if !e.dirty {
		return nil
	}
	now := e.cfg.Now()
	if now.Before(e.failUntil) {
		return nil
	}
	rules := e.Rules()
	var err error
	if len(rules) == 0 {
		if !e.tableEmpty {
			err = e.cfg.Firewall.Remove()
			e.tableEmpty = err == nil
		}
	} else {
		err = e.cfg.Firewall.Apply(Script(rules))
		e.tableEmpty = false
	}
	if err != nil {
		if e.failDelay == 0 {
			e.failDelay = time.Second
		} else if e.failDelay < time.Minute {
			e.failDelay *= 2
		}
		e.failUntil = now.Add(e.failDelay)
		e.fail("%v", err)
		return err
	}
	e.failDelay, e.failUntil = 0, time.Time{}
	e.dirty = false
	return nil
}

// Shutdown removes the rules and groups. A stopped daemon never leaves a
// machine half-enforced with no way to release it; quarantines by id come
// back when it starts again.
func (e *Engine) Shutdown() {
	if !e.Active() {
		return
	}
	_ = e.cfg.Firewall.Remove()
	for _, g := range append(e.groupList(), e.retired...) {
		_ = e.cfg.Cgroups.Freeze(g.name, false)
		_, _ = e.cfg.Cgroups.Remove(g.name)
	}
}

func (e *Engine) groupList() []*group {
	var out []*group
	for _, g := range e.groups {
		out = append(out, g)
	}
	return out
}

func (e *Engine) fail(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if msg != e.LastError {
		e.cfg.Log(events.Record{Type: events.Sensor, Note: "enforcement error: " + msg})
	}
	e.LastError = msg
}

// Status is what `open-agent-runtime enforce status` shows.
type Status struct {
	Active   bool     `json:"active"`
	Policies []string `json:"policies"`
	// PolicyFiles: agent id -> the file its policy was loaded from.
	PolicyFiles map[string]string `json:"policy_files,omitempty"`
	Enforced    []GroupStatus     `json:"enforced"`
	// Leftovers is what ended agents left running and is still held.
	Leftovers   []GroupStatus   `json:"leftovers,omitempty"`
	Quarantined []string        `json:"quarantined_agents"`
	Programs    []ProgramStatus `json:"programs,omitempty"`
	Files       []FileStatus    `json:"files,omitempty"`
	LastError   string          `json:"last_error,omitempty"`
}

// GroupStatus is one enforced instance.
type GroupStatus struct {
	Agent       events.Agent `json:"agent"`
	Group       string       `json:"group"`
	Policy      string       `json:"policy"`
	Quarantined bool         `json:"quarantined"`
	Forced      bool         `json:"forced,omitempty"`
	Allowed     int          `json:"allowed_addresses"`
	// PolicyFile is the file of the policy (Policy) it is enforced by.
	PolicyFile string `json:"policy_file,omitempty"`
	// DefaultAllow: network.default allow, so everything but Denied goes
	// out (Allowed is then not a limit).
	DefaultAllow bool `json:"default_allow,omitempty"`
	Denied       int  `json:"denied_addresses,omitempty"`
	// ProgramsOnly: only its programs or files are checked (its network is not
	// enforced).
	ProgramsOnly bool `json:"programs_only,omitempty"`
}

// Status reports the enforcement state.
func (e *Engine) Status() Status {
	s := Status{Active: e.Active(), Policies: e.set.SortedIDs(), LastError: e.LastError}
	if s.Policies == nil {
		s.Policies = []string{}
	}
	for _, id := range s.Policies {
		if f := e.set.PathFor(id); f != "" {
			if s.PolicyFiles == nil {
				s.PolicyFiles = map[string]string{}
			}
			s.PolicyFiles[id] = f
		}
	}
	rules := map[string]NetRules{}
	for _, r := range e.Rules() {
		rules[r.Name] = r
	}
	for top, g := range e.groups {
		if !g.active && !g.exec {
			continue
		}
		_, forced := e.forced[top]
		r := rules[g.name]
		id := e.policyID(top)
		s.Enforced = append(s.Enforced, GroupStatus{Agent: g.agent, Group: g.name, Policy: id,
			Quarantined: g.quarantined, Forced: forced, Allowed: len(r.Allow), ProgramsOnly: !g.active,
			PolicyFile: e.policyFile(id), DefaultAllow: r.DefaultAllow, Denied: len(r.Deny)})
	}
	for top := range e.stays {
		h := e.outer(top)
		if h == nil || e.groups[top] != nil {
			continue
		}
		r, id := rules[h.name], e.groupPolicy(h)
		s.Enforced = append(s.Enforced, GroupStatus{Agent: e.known[top].agent, Group: h.name, Policy: id,
			Quarantined: h.quarantined, Allowed: len(r.Allow), ProgramsOnly: !h.active,
			PolicyFile: e.policyFile(id), DefaultAllow: r.DefaultAllow, Denied: len(r.Deny)})
	}
	for _, g := range e.retired {
		if !g.active && !g.exec && !g.quarantined {
			continue
		}
		r := rules[g.name]
		s.Leftovers = append(s.Leftovers, GroupStatus{Agent: g.agent, Group: g.name, Policy: g.policy,
			Quarantined: g.quarantined, Forced: g.forced, Allowed: len(r.Allow), ProgramsOnly: !g.active,
			PolicyFile: e.policyFile(g.policy), DefaultAllow: r.DefaultAllow, Denied: len(r.Deny)})
	}
	sort.Slice(s.Leftovers, func(i, j int) bool { return s.Leftovers[i].Group < s.Leftovers[j].Group })
	s.Programs = e.programStatus()
	s.Files = e.fileStatus()
	sort.Slice(s.Enforced, func(i, j int) bool { return s.Enforced[i].Group < s.Enforced[j].Group })
	for id := range e.qAgents {
		s.Quarantined = append(s.Quarantined, id)
	}
	sort.Strings(s.Quarantined)
	return s
}

type state struct {
	QuarantinedAgents []string `json:"quarantined_agents"`
	// Policies are the last usable version of each policy.
	Policies   map[string]savedPolicy `json:"policies,omitempty"`
	Rehearsals map[string]*rehearsal  `json:"program_rehearsals,omitempty"`
	// Processes, which mean nothing after a reboot (Boot differs).
	Boot            string     `json:"boot,omitempty"`
	QuarantinedPIDs []savedPID `json:"quarantined_pids,omitempty"`
	Forced          []savedPID `json:"forced,omitempty"` // run --enforce; Agent is the policy
	// Files: what agents' file rules were made for when they were first seen.
	Files []savedContext `json:"files,omitempty"`
	// Groups is what each agent group is under, by its name.
	Groups []savedGroup `json:"groups,omitempty"`
}

type savedPolicy struct {
	Path string `json:"path"`
	YAML string `json:"yaml"`
}

type savedGroup struct {
	Name        string `json:"name"`
	Agent       string `json:"agent"`
	AgentName   string `json:"agent_name,omitempty"`
	User        string `json:"user,omitempty"`
	Policy      string `json:"policy"`
	Top         int    `json:"top"`
	Start       uint64 `json:"start"`
	Active      bool   `json:"active,omitempty"`
	Exec        bool   `json:"exec,omitempty"`
	Quarantined bool   `json:"quarantined,omitempty"`
	Forced      bool   `json:"forced,omitempty"`
}

// names reports whether a release of (agentID, pid) means this group.
func (s savedGroup) names(agentID string, pid int) bool {
	return (agentID != "" && s.Agent == agentID) || (pid != 0 && s.Top == pid)
}

// savedGroups are the groups something is known about, by name.
func (e *Engine) savedGroups() []savedGroup {
	if !e.Active() {
		return e.parked
	}
	var out []savedGroup
	for _, g := range append(e.groupList(), e.retired...) {
		if g.policy == "" {
			continue
		}
		active := g.active
		if g.restored {
			active = g.held // a policy may ask for enforcement again
		}
		out = append(out, savedGroup{Name: g.name, Agent: g.agent.ID, AgentName: g.agent.Name, User: g.agent.User,
			Policy: g.policy, Top: g.top, Start: g.start, Active: active, Exec: g.exec,
			Quarantined: g.quarantined, Forced: g.forced})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// savedPID is one process: its start time tells it from a later one that got
// the same pid.
type savedPID struct {
	PID   int    `json:"pid"`
	Start uint64 `json:"start"`
	Agent string `json:"agent"`
}

func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

// restore takes back a saved process if it is still the one running.
func (e *Engine) restore(s savedPID) (instance, bool) {
	if s.PID <= 0 || s.Start == 0 || s.Agent == "" || e.startOf(s.PID) != s.Start {
		return instance{}, false
	}
	inst := instance{agent: events.Agent{ID: s.Agent, Name: s.Agent, PID: s.PID}, start: s.Start}
	if _, ok := e.known[s.PID]; !ok {
		e.known[s.PID] = inst
	}
	return inst, true
}

func savedPIDs(m map[int]instance) []savedPID {
	var out []savedPID
	for pid, i := range m {
		out = append(out, savedPID{PID: pid, Start: i.start, Agent: i.agent.ID})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// loadState takes back what was saved and returns the groups of this boot.
func (e *Engine) loadState() []savedGroup {
	if e.cfg.StatePath == "" {
		return nil
	}
	b, err := os.ReadFile(e.cfg.StatePath)
	if err != nil {
		return nil
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		aside := e.cfg.StatePath + ".broken"
		_ = os.Rename(e.cfg.StatePath, aside)
		e.cfg.Log(events.Record{Type: events.Sensor, Note: fmt.Sprintf("the saved state cannot be read (%v): quarantines and what ended agents left running are not known any more; the file is kept as %s", err, aside)})
	} else {
		for _, id := range s.QuarantinedAgents {
			e.qAgents[id] = true
		}
		for id, r := range s.Rehearsals {
			if r != nil {
				e.prog.rehearsals[id] = r
			}
		}
		e.keptPolicies = s.Policies // as they are, until the policies are read
		for id, k := range s.Policies {
			if p, issues := policy.Parse([]byte(k.YAML)); p != nil && (&policy.File{Policy: p, Issues: issues}).OK() && p.Agent.ID == id {
				e.lastGood[id], e.lastGoodPath[id] = p, k.Path
			}
		}
		if s.Boot != bootID() {
			return nil
		}
		for _, q := range s.QuarantinedPIDs {
			if _, ok := e.restore(q); ok {
				e.qPIDs[q.PID] = true
			}
		}
		for _, f := range s.Forced {
			if inst, ok := e.restore(f); ok {
				e.forced[f.PID] = inst
			}
		}
		for _, c := range s.Files {
			// Also of an agent that ended and left something running in its group.
			left := slices.ContainsFunc(s.Groups, func(g savedGroup) bool { return g.Top == c.PID && g.Start == c.Start })
			if c.Start != 0 && (left || e.startOf(c.PID) == c.Start) {
				e.files.contexts[c.PID] = c
			}
		}
		return s.Groups
	}
	return nil
}

func (e *Engine) saveState() {
	if e.cfg.StatePath == "" {
		return
	}
	var s state
	for id := range e.qAgents {
		s.QuarantinedAgents = append(s.QuarantinedAgents, id)
	}
	sort.Strings(s.QuarantinedAgents)
	if len(e.prog.rehearsals) > 0 {
		s.Rehearsals = e.prog.rehearsals
	}
	quarantined := map[int]instance{}
	for pid := range e.qPIDs {
		if k, ok := e.known[pid]; ok {
			quarantined[pid] = k
		}
	}
	s.Boot, s.QuarantinedPIDs, s.Forced = bootID(), savedPIDs(quarantined), savedPIDs(e.forced)
	for _, c := range e.files.contexts {
		s.Files = append(s.Files, c)
	}
	sort.Slice(s.Files, func(i, j int) bool { return s.Files[i].PID < s.Files[j].PID })
	s.Groups, s.Policies = e.savedGroups(), e.keptPolicies
	b, _ := json.MarshalIndent(s, "", "  ")
	if bytes.Equal(b, e.saved) {
		return
	}
	_ = os.MkdirAll(filepath.Dir(e.cfg.StatePath), 0o700)
	tmp := e.cfg.StatePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		if os.Rename(tmp, e.cfg.StatePath) == nil {
			e.saved = b
		}
	}
}
