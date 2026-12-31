package daemon

import (
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/detect"
	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/proc"
	"github.com/authsec-ai/open-agent-runtime/internal/sensor"
)

// behaviourHarness is a harness with detections on.
func behaviourHarness(t *testing.T, baseline string) *harness {
	h := newHarness(t)
	deps := h.m.deps
	deps.Detect, deps.BaselinePath = true, baseline
	deps.HomeOf = func(string) string { return "/home/dev" }
	deps.OnThreat = func(r events.Record) {
		if r.Severity == "high" {
			t.Errorf("a high detection, which may quarantine: %+v", r)
		}
	}
	h.m = NewMonitor(deps, func(r events.Record) { h.recs = append(h.recs, r) }, map[string]string{"160.79.104.10": "api.anthropic.com"})
	return h
}

func (h *harness) rule(rule string) []events.Record {
	var out []events.Record
	for _, r := range h.of(events.Detection) {
		if r.Rule == rule {
			out = append(out, r)
		}
	}
	return out
}

// spawn runs a tool that ends at once.
func (h *harness) spawn(pid, ppid int, comm string) {
	h.add(pid, ppid, comm, "/usr/bin/"+comm, comm)
	h.m.Handle(sensor.Event{Type: sensor.Exec, PID: pid, PPID: ppid, Comm: comm})
	delete(h.snap.Procs, pid)
}

func TestPossibleAgentByProcessShape(t *testing.T) {
	tools := []string{"bash", "git", "grep", "cat", "curl"}
	for _, c := range []struct {
		name   string
		parent string
		above  string
		env    []string
		want   int
	}{
		{"a worker with a key", "worker", "systemd", []string{"OPENAI_API_KEY"}, 1},
		{"a worker without any sign", "worker", "systemd", nil, 0},
		{"a shell with a key", "bash", "zsh", []string{"OPENAI_API_KEY"}, 0},
		{"make with a key", "make", "zsh", []string{"OPENAI_API_KEY"}, 0},
		{"under a CI runner", "worker", "Runner.Worker", []string{"OPENAI_API_KEY"}, 0},
		{"inside an agent", "worker", "claude", []string{"OPENAI_API_KEY"}, 0},
	} {
		h := behaviourHarness(t, "")
		above := 1
		switch c.above {
		case "claude":
			above = 10
			h.m.Seed(h.snap)
		case "systemd":
		default:
			h.add(6, 1, c.above, "/opt/"+c.above, c.above)
			above = 6
		}
		h.add(50, above, c.parent, "/opt/x/"+c.parent, c.parent).EnvNames = c.env
		for i := 0; i < 30; i++ {
			h.spawn(100+i, 50, tools[i%len(tools)])
			h.now = h.now.Add(40 * time.Second)
		}
		got := h.rule(detect.RulePossibleAgent)
		if len(got) != c.want {
			t.Errorf("%s: %d reports, want %d", c.name, len(got), c.want)
			continue
		}
		if c.want > 0 {
			if r := got[0]; r.Severity != "low" || r.Agent.PID != 50 || r.Agent.Confidence != "possible" || h.m.agents[50] != nil || h.tracked[50] {
				t.Errorf("%s: it must be reported and not followed: %+v %+v", c.name, r, r.Agent)
			}
		}
	}
}

// An agent loop that runs everything through a shell: the shell's own tools
// make it diverse.
func TestPossibleAgentThroughShells(t *testing.T) {
	h := behaviourHarness(t, "")
	h.add(50, 1, "worker", "/opt/x/worker", "worker").EnvNames = []string{"ANTHROPIC_API_KEY"}
	inner := []string{"git", "grep", "cat", "curl"}
	for i := 0; i < 20; i++ {
		pid := 100 + 2*i
		h.add(pid, 50, "bash", "/usr/bin/bash", "bash")
		h.m.Handle(sensor.Event{Type: sensor.Exec, PID: pid, PPID: 50})
		h.spawn(pid+1, pid, inner[i%len(inner)])
		delete(h.snap.Procs, pid)
		h.now = h.now.Add(40 * time.Second)
	}
	if got := h.rule(detect.RulePossibleAgent); len(got) != 1 || got[0].Agent.PID != 50 {
		t.Fatalf("%+v", got)
	}
}

func TestBehaviourInMonitor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	h := behaviourHarness(t, path)
	h.m.Seed(h.snap)
	open := func(p string) { h.m.Handle(sensor.Event{Type: sensor.Open, PID: 10, Path: p}) }
	run := func(n int) {
		for i := 0; i < n; i++ {
			pid := 1000 + i
			h.add(pid, 10, "git", "/usr/bin/git", "git")
			h.m.Handle(sensor.Event{Type: sensor.Exec, PID: pid, PPID: 10})
			h.m.Handle(sensor.Event{Type: sensor.Exit, PID: pid})
			delete(h.snap.Procs, pid)
		}
	}
	for d := 0; d < 8; d++ {
		for w := 0; w < 6; w++ {
			h.now = h.now.Add(behaviourStep)
			run(5)
			open("/home/dev/.ssh/id_ed25519")
			open("/work/api/.env")
		}
		h.now = h.now.Add(23 * time.Hour)
	}
	if n := len(h.of(events.Detection)); n != 0 {
		t.Fatalf("%d detections while learning", n)
	}
	// The daemon restarts.
	h.m.SaveBaseline(true)
	old := h
	h = behaviourHarness(t, path)
	h.now = old.now.Add(time.Hour)
	h.m.Seed(h.snap)
	for i := 0; i < 200; i++ {
		open(fmt.Sprintf("/work/api/src/%d.go", i)) // inside the project
		open(fmt.Sprintf("/tmp/scratch/%d", i))
	}
	open("/work/api/.env")
	if n := len(h.of(events.Detection)); n != 0 {
		t.Fatalf("ordinary work was reported: %+v", h.of(events.Detection))
	}
	for i := 0; i < 100; i++ {
		open(fmt.Sprintf("/home/dev/other/%d.txt", i))
	}
	run(100)
	open("/home/dev/.aws/credentials")
	open("/home/dev/.netrc") // a second new one in the same hour
	for rule, want := range map[string]int{detect.RuleBehaviourFiles: 1, detect.RuleBehaviourProcs: 1, detect.RuleBehaviourCred: 2} {
		if got := h.rule(rule); len(got) != want {
			t.Errorf("%s: %d, want %d: %+v", rule, len(got), want, got)
		}
	}
}

func TestProjectFoundLater(t *testing.T) {
	h := behaviourHarness(t, "")
	cwd := "/"
	h.m.deps.Cwd = func(int) string { return cwd }
	h.m.Seed(h.snap)
	h.m.Handle(sensor.Event{Type: sensor.Open, PID: 10, Path: "/etc/x"})
	cwd = "/work/api"
	h.m.Handle(sensor.Event{Type: sensor.Open, PID: 10, Path: "/etc/x"})
	if h.m.project[10] != "/work/api" {
		t.Fatalf("project %q", h.m.project[10])
	}
}

const behaviourStep = 11 * time.Minute

func TestAttackAgentsInMonitor(t *testing.T) {
	h := behaviourHarness(t, "")
	h.m.deps.OnThreat = nil
	h.m.Seed(h.snap)
	exec := func(pid, ppid int, comm, exe string, args ...string) {
		h.add(pid, ppid, comm, exe, args...)
		h.m.Handle(sensor.Event{Type: sensor.Exec, PID: pid, PPID: ppid, Comm: comm, Path: exe})
	}
	// On its own: followed as an agent, at once, and reported once.
	exec(60, 1, "python3", "/usr/bin/python3", "python3", "hexstrike_server.py")
	// As Claude's MCP server: Claude's detection, no agent of its own.
	exec(61, 10, "python3", "/usr/bin/python3", "python3", "/x/hexstrike_mcp.py")
	// By its binary's name.
	exec(62, 1, "pentagi", "/opt/pentagi/bin/pentagi", "pentagi")
	// Not certain: reported by the sweep, not followed.
	h.add(63, 1, "python3", "/usr/bin/python3", "python3", ".venv/bin/cairn", "serve")
	h.m.Reconcile(h.snap, false)
	h.m.Reconcile(h.snap, false)
	got := h.rule(detect.RuleAttackAgent)
	who := map[int]string{}
	for _, r := range got {
		id := ""
		if r.Agent != nil {
			id = r.Agent.ID
		}
		who[r.PID] = id + " " + r.Severity
	}
	want := map[int]string{60: "hexstrike high", 61: "claude-code high", 62: "pentagi high", 63: " medium"}
	if len(got) != len(want) || fmt.Sprint(who) != fmt.Sprint(want) {
		t.Fatalf("%v, want %v (%d records)", who, want, len(got))
	}
	if h.m.agents[60] == nil || h.m.agents[61] != nil || h.m.agents[62] == nil || h.m.agents[63] != nil {
		t.Errorf("agents followed: %v", h.m.agents)
	}
}

// A child is left out only when what is reported above it is as severe, and a
// process that turns high after a medium report is reported again.
func TestAttackAgentSeverityInSweep(t *testing.T) {
	h := behaviourHarness(t, "")
	h.m.deps.OnThreat = nil
	h.m.Seed(h.snap)
	server := []string{"python3", "hexstrike_server.py"}
	// A shell with the variable, and the server it starts.
	h.add(70, 1, "bash", "/usr/bin/bash", "bash").EnvNames = []string{"HEXSTRIKE_PORT"}
	h.add(71, 70, "python3", "/usr/bin/python3", server...).EnvNames = []string{"HEXSTRIKE_PORT"}
	// A process that is only medium at first.
	h.add(72, 1, "bash", "/usr/bin/bash", "bash").EnvNames = []string{"HEXSTRIKE_PORT"}
	// A renamed ARTEX that inherited another agent's variable.
	h.add(73, 1, "web", "/srv/web", "web").EnvNames = []string{"ARTEX_PG_DSN", "HEXSTRIKE_PORT"}
	h.m.Reconcile(h.snap, false)
	h.add(72, 1, "python3", "/usr/bin/python3", server...).EnvNames = []string{"HEXSTRIKE_PORT"}
	h.m.Reconcile(h.snap, false)
	h.m.Reconcile(h.snap, false)
	var got []string
	for _, r := range h.rule(detect.RuleAttackAgent) {
		got = append(got, fmt.Sprintf("%d %s %v", r.PID, r.Severity, r.Agent != nil))
	}
	sort.Strings(got)
	want := []string{"70 medium false", "71 high true", "72 high true", "72 medium false"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%q, want %q", got, want)
	}
	if a := h.rule(detect.RuleARTEX); len(a) != 1 || a[0].PID != 73 || a[0].Severity != detect.High {
		t.Errorf("renamed ARTEX: %+v", a)
	}
}

// What an attack agent leaves running is followed itself once the agent ended,
// with what it runs, and quarantine is asked for it too.
func TestAttackAgentOutlivesItsParent(t *testing.T) {
	h := behaviourHarness(t, "")
	var threats []int
	h.m.deps.OnThreat = func(r events.Record) {
		if r.Agent != nil {
			threats = append(threats, r.Agent.PID)
		}
	}
	h.m.Seed(h.snap)
	start := func(pid, ppid int, comm string, args ...string) {
		h.m.Handle(sensor.Event{Type: sensor.Fork, PID: pid, PPID: ppid})
		h.add(pid, ppid, comm, "/usr/bin/"+comm, args...)
		h.m.Handle(sensor.Event{Type: sensor.Exec, PID: pid, PPID: ppid, Comm: comm, Path: "/usr/bin/" + comm})
	}
	start(80, 1, "python3", "python3", "hexstrike_server.py")
	start(81, 80, "python3", "python3", "hexstrike_server.py")
	start(82, 81, "bash", "bash")
	h.m.Reconcile(h.snap, false)
	if h.m.agents[80] == nil || h.m.agents[81] != nil {
		t.Fatalf("agents followed: %v", h.m.agents)
	}
	h.m.Handle(sensor.Event{Type: sensor.Exit, PID: 80})
	delete(h.snap.Procs, 80)
	h.snap.Procs[81].PPID = 1
	h.m.Reconcile(h.snap, false)
	h.m.Reconcile(h.snap, false)
	if h.m.agents[81] == nil || h.m.agents[82] != nil || fmt.Sprint(threats) != "[80 80 81]" {
		t.Errorf("agents followed: %v, quarantine asked for %v", h.m.agents, threats)
	}
	// Found by one scan, one inside the other: the outer one's.
	h.add(90, 1, "python3", "/usr/bin/python3", "python3", "hexstrike_server.py")
	h.add(89, 90, "bash", "/usr/bin/bash", "bash")
	h.add(88, 89, "cairn", "/usr/bin/cairn", "cairn", "dispatch")
	h.m.Reconcile(h.snap, false)
	if h.m.agents[90] == nil || h.m.agents[88] != nil || h.m.member[88] != 90 {
		t.Errorf("nested: agents followed: %v", h.m.agents)
	}
	start(83, 82, "nmap", "nmap", "10.0.0.0/8")
	if r := h.rule(detect.RuleOffensiveTool); len(r) != 1 || r[0].Agent.PID != 81 {
		t.Errorf("what its shell runs: %+v", r)
	}
}

// Without eBPF there are no events: what a found attack agent starts is taken
// from the next scan, and what it was already running from the scan that finds it.
func TestAttackAgentWhenPolling(t *testing.T) {
	h := behaviourHarness(t, "")
	h.m.deps.OnThreat = func(events.Record) {}
	h.m.Seed(h.snap)
	h.add(80, 1, "python3", "/usr/bin/python3", "python3", "hexstrike_server.py")
	h.add(81, 80, "bash", "/usr/bin/bash", "bash")
	h.add(82, 81, "nmap", "/usr/bin/nmap", "nmap", "10.0.0.1")
	h.m.Reconcile(h.snap, true)
	if r := h.rule(detect.RuleOffensiveTool); len(r) != 1 || r[0].PID != 82 || r[0].Agent.PID != 80 {
		t.Fatalf("already running: %+v", r)
	}
	h.add(83, 81, "sqlmap", "/usr/bin/sqlmap", "sqlmap", "-u", "http://10.0.0.1")
	h.add(84, 1, "nmap", "/usr/bin/nmap", "nmap", "10.0.0.2") // a person's
	h.m.Reconcile(h.snap, true)
	h.m.Reconcile(h.snap, true)
	if r := h.rule(detect.RuleOffensiveTool); len(r) != 2 || r[1].PID != 83 || r[1].Agent.PID != 80 {
		t.Errorf("started later: %+v", r)
	}
	if h.m.member[83] != 80 || h.m.member[84] != 0 {
		t.Errorf("members: %v", h.m.member)
	}
	n := 0
	for _, r := range h.recs {
		if r.Type == events.Process && r.PID == 83 {
			n++
		}
	}
	if n != 1 {
		t.Errorf("logged %d times", n)
	}
}

// An editor is an agent only while it talks to an LLM, and what a person runs
// in its terminal is never the editor's.
func TestEditorTerminalWhenPolling(t *testing.T) {
	h := behaviourHarness(t, "")
	h.m.deps.OnThreat = func(r events.Record) { t.Errorf("reported: %+v", r) }
	h.add(50, 1, "code", "/usr/share/code/code", "/usr/share/code/code")
	h.add(51, 50, "code", "/usr/share/code/code", "/usr/share/code/code", "--type=utility")
	h.snap.Conns = []proc.Conn{{PID: 51, RemoteIP: net.ParseIP("160.79.104.10"), RemotePort: 443}}
	h.m.Seed(h.snap)
	if a := h.m.agents[50]; a == nil || !isEditor(a.Name) {
		t.Fatalf("agents: %v", h.m.agents)
	}
	h.add(60, 50, "bash", "/usr/bin/bash", "bash")
	h.add(61, 60, "nmap", "/usr/bin/nmap", "nmap", "10.0.0.1")
	h.m.Reconcile(h.snap, true)
	h.snap.Conns = nil
	h.m.Reconcile(h.snap, true)
	h.m.Reconcile(h.snap, true)
	if h.m.member[60] != 0 || h.m.member[61] != 0 {
		t.Errorf("members: %v", h.m.member)
	}
}
