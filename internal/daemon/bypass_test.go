package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/control"
	"github.com/authsec-ai/open-agent-runtime/internal/enforce"
	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/policy"
	"github.com/authsec-ai/open-agent-runtime/internal/proc"
	"github.com/authsec-ai/open-agent-runtime/internal/sensor"
)

const loose = `apiVersion: authsec.ai/v1
kind: AgentPolicy
agent: {id: codex}
mode: enforce
network: {default: allow}
`

// enforced is a harness with claude (strict) and codex (loose) enforced.
func enforced(t *testing.T) (*harness, *enforce.Engine) {
	t.Helper()
	dir := t.TempDir()
	for name, doc := range map[string]string{"claude": claudePolicy, "codex": loose} {
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := policy.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	eng := enforce.NewEngine(enforce.EngineConfig{Cgroups: nopCG{}, Firewall: nopFW{}, Members: func(top int) []int { return h.m.Members(top) }})
	eng.SetPolicies(policy.NewSet(files))
	h.m.deps.Enforcer = eng
	return h, eng
}

func policyOf(eng *enforce.Engine, pid int) string {
	id, _, _ := eng.Held(pid)
	return id
}

// A child of an enforced agent that runs a program called codex stays under
// the agent's policy, seen at exec, by a scan, or when the daemon starts.
func TestRenamedProgramKeepsThePolicy(t *testing.T) {
	const fake = "/tmp/codex"
	t.Run("exec", func(t *testing.T) {
		h, eng := enforced(t)
		h.m.Seed(h.snap)
		h.add(50, 11, "codex", fake, fake)
		h.m.Handle(sensor.Event{Type: sensor.Fork, PID: 50, PPID: 11})
		h.m.Handle(sensor.Event{Type: sensor.Exec, PID: 50, PPID: 11, Comm: "codex", Path: fake})
		if a := h.m.agents[50]; a == nil || a.ID != "codex" {
			t.Fatalf("not recognised: %+v", a)
		}
		if got := policyOf(eng, 50); got != "claude-code" {
			t.Errorf("policy %q", got)
		}
	})
	t.Run("scan", func(t *testing.T) {
		h, eng := enforced(t)
		h.m.Seed(h.snap)
		h.add(50, 11, "codex", fake, fake)
		h.m.Reconcile(h.snap, true)
		if got := policyOf(eng, 50); got != "claude-code" {
			t.Errorf("policy %q", got)
		}
	})
	t.Run("daemon start, inner pid lower", func(t *testing.T) {
		h, eng := enforced(t)
		h.add(7, 11, "codex", fake, fake)
		h.m.Seed(h.snap)
		if got := policyOf(eng, 7); got != "claude-code" {
			t.Errorf("policy %q", got)
		}
	})
	t.Run("the agent itself", func(t *testing.T) {
		h, eng := enforced(t)
		h.m.Seed(h.snap)
		h.add(10, 5, "codex", fake, fake)
		h.m.Handle(sensor.Event{Type: sensor.Exec, PID: 10, PPID: 5, Comm: "codex", Path: fake})
		if got := policyOf(eng, 10); got != "claude-code" {
			t.Errorf("policy %q", got)
		}
		if h.m.member[10] != 10 {
			t.Error("it is no longer followed")
		}
	})
	t.Run("started by the user", func(t *testing.T) {
		h, eng := enforced(t)
		h.m.Seed(h.snap)
		h.add(50, 5, "codex", fake, fake)
		h.m.Handle(sensor.Event{Type: sensor.Exec, PID: 50, PPID: 5, Comm: "codex", Path: fake})
		if got := policyOf(eng, 50); got != "codex" {
			t.Errorf("policy %q", got)
		}
	})
}

type caller struct {
	h       *harness
	eng     *enforce.Engine
	boxes   *sandboxRegistry
	written []events.Record
}

func (c *caller) call(peer control.Peer, req control.Request) control.Response {
	return handleCall(ctlCall{req: req, peer: peer}, c.eng, c.h.m, c.boxes, func(r events.Record) { c.written = append(c.written, r) }, func() {})
}

func (c *caller) report(peer control.Peer, source, agent string, pid int) events.Record {
	c.call(peer, control.Request{Op: control.OpReport, Record: &events.Record{Type: events.Decision, Kind: "command", Action: "deny", Enforced: true,
		Source: source, Agent: &events.Agent{ID: agent, PID: pid}}})
	return c.written[len(c.written)-1]
}

// A sandbox speaks only through the process that started it, and an agent
// cannot announce one.
func TestSandboxBelongsToItsRunner(t *testing.T) {
	h, eng := enforced(t)
	h.m.Seed(h.snap)
	h.add(60, 5, "open-agent-runt", "/usr/local/bin/open-agent-runtime")
	h.add(61, 5, "python3", "/usr/bin/python3")
	c := &caller{h: h, eng: eng, boxes: testSandboxes()}
	box := &control.Sandbox{Name: "authsec-codex-1", Runtime: "openshell", Agent: "codex"}
	announce := control.Request{Op: control.OpSandbox, Sandbox: box}

	if r := c.call(h.peer(1000, 11), announce); r.OK || !strings.Contains(r.Error, "inside an agent (claude-code)") {
		t.Errorf("announced from inside Claude Code: %+v", r)
	}
	deep := h.peer(1000, 61)
	deep.Lineage = make([]int, proc.MaxLineage)
	if r := c.call(deep, announce); r.OK {
		t.Error("announced from behind too many parents")
	}
	if r := c.call(h.peer(1000, 60), announce); !r.OK {
		t.Fatalf("the runner: %+v", r)
	}
	if r := c.report(h.peer(1000, 60), "openshell", "codex", 10); !r.Enforced || r.Agent.PID != 0 {
		t.Errorf("the runner's report: %+v %+v", r, r.Agent)
	}
	for name, peer := range map[string]control.Peer{"another process of the user": h.peer(1000, 61), "the agent": h.peer(1000, 11)} {
		if r := c.report(peer, "openshell", "codex", 0); r.Enforced || !strings.Contains(r.Note, "not verified") {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := c.call(h.peer(1000, 61), announce); r.OK || !strings.Contains(r.Error, "another process") {
		t.Errorf("refreshed by another process: %+v", r)
	}
	// The runner's pid, used again by another process.
	c.boxes.start = func(pid int) (uint64, bool) { return 999, true }
	if r := c.report(h.peer(1000, 60), "openshell", "codex", 0); r.Enforced {
		t.Errorf("a reused pid speaks for the sandbox: %+v", r)
	}
}

// The pid in the log is the agent the caller is inside, never the caller's
// claim. The hook may have exited, and its process be unknown by then.
func TestReportNamesTheAgentItCameFrom(t *testing.T) {
	h, eng := enforced(t)
	h.m.Seed(h.snap)
	h.add(50, 11, "open-agent-runt", "/usr/local/bin/open-agent-runtime")
	c := &caller{h: h, eng: eng, boxes: testSandboxes()}
	hook := h.peer(1000, 50)
	delete(h.snap.Procs, 50)
	if r := c.report(hook, "", "claude-code", 99999); !r.Enforced || r.Agent.PID != 10 {
		t.Errorf("the hook: %+v %+v", r, r.Agent)
	}
	if r := c.report(h.peer(1000, 5), "", "claude-code", 10); r.Enforced || r.Agent.PID != 0 {
		t.Errorf("from outside: %+v %+v", r, r.Agent)
	}
}

// Using up the limit on reports does not hide a refused switch.
func TestRefusalIsLoggedAfterManyReports(t *testing.T) {
	h, eng := enforced(t)
	h.m.Seed(h.snap)
	c := &caller{h: h, eng: eng, boxes: testSandboxes()}
	peer := h.peer(4242, 11)
	for reports.allow(4242) {
	}
	if r := c.call(peer, control.Request{Op: control.OpEnforcePID, PID: 11, Agent: "codex"}); r.OK {
		t.Fatal("switched")
	}
	if len(c.written) != 1 || c.written[0].Action != "deny" || c.written[0].Agent.ID != "claude-code" {
		t.Errorf("log: %+v", c.written)
	}
}

func TestQuarantinedChildCannotLeave(t *testing.T) {
	h, eng := enforced(t)
	h.m.Seed(h.snap)
	c := &caller{h: h, eng: eng, boxes: testSandboxes()}
	if _, err := eng.Quarantine("claude-code", 0); err != nil {
		t.Fatal(err)
	}
	if r := c.call(h.peer(1000, 11), control.Request{Op: control.OpEnforcePID, PID: 11, Agent: "claude-code"}); r.OK || !strings.Contains(r.Error, "quarantined") {
		t.Errorf("%+v", r)
	}
}

// Reading a caller's parents must stay cheap whatever the processes carry.
func TestLineageIsCheap(t *testing.T) {
	start := time.Now()
	const n = 200
	for i := 0; i < n; i++ {
		if len(proc.Lineage(os.Getpid())) == 0 {
			t.Fatal("no lineage")
		}
	}
	if per := time.Since(start) / n; per > 5*time.Millisecond {
		t.Errorf("%v per lookup", per)
	}
}
