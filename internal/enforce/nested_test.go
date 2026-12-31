package enforce

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
)

// kernelCG is a fake cgroup tree that, like the kernel, has each process in
// one group.
type kernelCG struct {
	*fakeCG
	in map[int]string
}

func (k *kernelCG) Move(n string, pids []int) (int, error) {
	for _, p := range pids {
		k.in[p] = n
	}
	return len(pids), nil
}

func (k *kernelCG) Remove(n string) (bool, error) {
	for _, g := range k.in {
		if g == n {
			return true, nil
		}
	}
	return false, nil
}

type nest struct {
	e       *Engine
	cg      *kernelCG
	fw      *fakeFW
	members map[int][]int
	log     []events.Record
	now     time.Time
}

const codexLoose = `apiVersion: authsec.ai/v1
kind: AgentPolicy
agent: {id: codex}
mode: enforce
network: {default: allow}
`

func newNest(t *testing.T, docs ...string) *nest {
	n := &nest{cg: &kernelCG{fakeCG: newFakeCG(), in: map[int]string{}}, fw: &fakeFW{}, members: map[int][]int{}, now: time.Now()}
	n.e = NewEngine(EngineConfig{Cgroups: n.cg, Firewall: n.fw, Now: func() time.Time { return n.now },
		Log:     func(r events.Record) { n.log = append(n.log, r) },
		GroupOf: func(pid int) string { return n.cg.in[pid] },
		Members: func(top int) []int { return append([]int{top}, n.members[top]...) }})
	n.e.SetPolicies(setOf(t, docs...))
	return n
}

func (n *nest) start(id string, pid, parent int) {
	n.e.AgentStarted(events.Agent{ID: id, PID: pid}, parent)
}

func (n *nest) under(t *testing.T, what string, pid int, policy string) {
	t.Helper()
	id, _, held := n.e.Held(pid)
	on, p := n.e.Enforcing(pid, "codex")
	if !held || id != policy || !on || p == nil || p.Agent.ID != policy {
		t.Errorf("%s: pid %d held=%v by %q, enforcing=%v %+v; want %s", what, pid, held, id, on, p, policy)
	}
}

// A program that calls itself another agent is not moved to that agent's
// looser policy, however the engine learns where it came from.
func TestAgentStartedInsideAGroupStaysUnderItsPolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		group  string // where the kernel has the new process
		parent int
	}{
		"in the group, parent unknown": {"goose-100", 0},
		"not moved yet":                {"", 100},
		"both":                         {"goose-100", 100},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNest(t, gooseEnforce, codexLoose)
			n.start("goose", 100, 0)
			n.cg.in[101] = tc.group
			n.start("codex", 101, tc.parent)
			n.under(t, "started", 101, "goose")
			n.e.Tick()
			if n.cg.in[101] != "goose-100" {
				t.Errorf("it runs in %q", n.cg.in[101])
			}
			if len(n.log) == 0 || !strings.Contains(n.log[len(n.log)-1].Note, "stays under the policy of goose") {
				t.Errorf("not logged: %+v", n.log)
			}
			if st := n.e.Status().Enforced; len(st) != 2 || st[0].Policy != "goose" || st[1].Policy != "goose" {
				t.Errorf("status: %+v", st)
			}

			// Its own quarantine, and the release of it, do not free it.
			if c, err := n.e.Quarantine("codex", 0); c != 1 || err != nil || !n.cg.frozen[n.cg.in[101]] || n.cg.frozen["goose-100"] {
				t.Errorf("quarantine: %d %v, in %q, frozen %v", c, err, n.cg.in[101], n.cg.frozen)
			}
			if c, err := n.e.Release("codex", 0); c != 1 || err != nil || n.cg.frozen[n.cg.in[101]] {
				t.Errorf("release: %d %v %v", c, err, n.cg.frozen)
			}
			n.under(t, "released", 101, "goose")

			// Nor does the end of the agent that started it.
			n.e.AgentStopped(100)
			n.e.Tick()
			n.under(t, "outer agent gone", 101, "goose")
			n.start("codex", 102, 101)
			n.under(t, "started by the inner one", 102, "goose")
		})
	}
}

// Only what is enforced holds: once the outer policy stops enforcing, or when
// it never did, the inner agent has its own policy.
func TestInnerAgentGetsItsOwnPolicyWhenNothingHoldsIt(t *testing.T) {
	n := newNest(t, gooseEnforce, codexLoose)
	n.start("goose", 100, 0)
	n.start("codex", 101, 100)
	for i := 0; i < 10; i++ { // whatever order the map gives
		n.e.SetPolicies(setOf(t, strings.Replace(gooseEnforce, "mode: enforce", "mode: monitor", 1), codexLoose))
		n.under(t, "outer in monitor", 101, "codex")
	}
	n = newNest(t, codexLoose)
	n.start("goose", 100, 0)
	n.start("codex", 101, 100)
	n.under(t, "outer without a policy", 101, "codex")
}

// run --enforce for the agent it already runs in: the process is enforced in
// its own right, and stays so when the policy goes to monitor.
func TestForceInsideTheSamePolicy(t *testing.T) {
	n := newNest(t, gooseEnforce, codexLoose)
	n.start("goose", 100, 0)
	n.members[100] = []int{101, 102}
	n.e.Tick()
	if err := n.e.Force(101, "goose"); err != nil {
		t.Fatal(err)
	}
	if n.cg.in[101] != "goose-101" {
		t.Fatalf("not in its own group: %v", n.cg.in)
	}
	n.cg.in[102] = "goose-101" // started by 101
	for i := 0; i < 10; i++ {
		n.e.Tick()
		if n.cg.in[101] != "goose-101" || n.cg.in[102] != "goose-101" || n.cg.in[100] != "goose-100" {
			t.Fatalf("moved back: %v", n.cg.in)
		}
	}
	n.e.SetPolicies(setOf(t, strings.Replace(gooseEnforce, "mode: enforce", "mode: monitor", 1), codexLoose))
	if _, _, held := n.e.Held(100); held {
		t.Error("the outer agent is still held in monitor mode")
	}
	n.under(t, "forced", 101, "goose")
	if id, _, held := n.e.Held(102); !held || id != "goose" {
		t.Errorf("its child lost the rules: %q %v", id, held)
	}
	// What a forced agent leaves behind keeps the forced policy, not that of
	// the agent it was recognised as.
	n.start("codex", 101, 0)
	n.e.AgentStopped(101)
	if id, _, held := n.e.Held(102); !held || id != "goose" {
		t.Errorf("leftovers are under %q (%v)", id, held)
	}
	for _, r := range n.e.Rules() {
		if r.Name == "goose-101" && r.DefaultAllow {
			t.Error("leftovers got the network rules of codex")
		}
	}
}

// A child in a quarantine is held by it.
func TestHeldSaysQuarantined(t *testing.T) {
	n := newNest(t, gooseEnforce)
	n.start("goose", 100, 0)
	n.members[100] = []int{101}
	if _, err := n.e.Quarantine("goose", 0); err != nil {
		t.Fatal(err)
	}
	if id, quarantined, held := n.e.Held(101); !held || !quarantined || id != "goose" {
		t.Errorf("%q %v %v", id, quarantined, held)
	}
}

type failingFW struct {
	fakeFW
	err error
}

func (f *failingFW) Apply(s string) error {
	if f.err != nil {
		return f.err
	}
	return f.fakeFW.Apply(s)
}

// A process is told it is enforced only when the rules are in place, also
// while the engine waits after a failure.
func TestForceFailsWhileRulesCannotBeApplied(t *testing.T) {
	fw := &failingFW{err: errors.New("nft: busy")}
	now := time.Now()
	e := NewEngine(EngineConfig{Cgroups: newFakeCG(), Firewall: fw, Now: func() time.Time { return now }})
	e.SetPolicies(setOf(t, gooseEnforce))
	for _, pid := range []int{100, 101} {
		if err := e.Force(pid, "goose"); err == nil || !strings.Contains(err.Error(), "nft: busy") {
			t.Errorf("pid %d: %v", pid, err)
		}
	}
	fw.err, now = nil, now.Add(time.Minute)
	if err := e.Force(102, "goose"); err != nil {
		t.Error(err)
	}
}

// A programs list that is only rehearsed refuses nothing, so it does not keep
// a process from run --enforce for another agent.
func TestRehearsedProgramsHoldNothing(t *testing.T) {
	env := newProgEnv(t, time.Hour)
	env.e.SetPolicies(setOf(t, programsDoc("monitor", "enforce", env.dir+"/*"), gooseEnforce))
	env.e.AgentStarted(events.Agent{ID: "codex", PID: 200}, 0)
	_ = env.e.Flush()
	if _, _, held := env.e.Held(200); held {
		t.Error("held while its programs are only rehearsed")
	}
	if err := env.e.Force(200, "goose"); err != nil {
		t.Errorf("run --enforce for another agent: %v", err)
	}
	if id, _, held := env.e.Held(200); !held || id != "goose" {
		t.Errorf("not enforced: %q %v", id, held)
	}
}
