package enforce

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/policy"
)

// leftBehind starts goose with a child, lets goose exit and restarts the
// daemon: the child is what is left in goose's group.
func leftBehind(t *testing.T, end func(*Engine), quarantine bool, before, after []string) (*machine, *Engine) {
	t.Helper()
	m := newMachine(t)
	e := m.daemon(t, before...)
	m.cg.in[11] = ""
	e.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
	g := m.cg.in[10]
	m.cg.in[11], m.starts[11] = g, 1111
	if quarantine {
		if _, err := e.Quarantine("goose", 0); err != nil {
			t.Fatal(err)
		}
	}
	delete(m.cg.in, 10)
	delete(m.starts, 10)
	e.Tick()
	end(e)
	return m, m.daemon(t, after...)
}

func heldBy(t *testing.T, what string, e *Engine, pid int, policy string) {
	t.Helper()
	id, _, held := e.Held(pid)
	if held != (policy != "") || id != policy {
		t.Errorf("%s: held %v by %q, want %q", what, held, id, policy)
	}
}

func rulesOf(e *Engine, name string) *NetRules {
	for _, r := range e.Rules() {
		if r.Name == name {
			return &r
		}
	}
	return nil
}

func TestLeftoversKeepTheirRulesAcrossARestart(t *testing.T) {
	ends(t, func(t *testing.T, end func(*Engine)) {
		m, e := leftBehind(t, end, false, []string{gooseEnforce}, []string{gooseEnforce})
		for i := 0; i < 2; i++ {
			heldBy(t, "leftover", e, 11, "goose")
			if r := rulesOf(e, m.cg.in[11]); r == nil || r.Quarantine || r.DefaultAllow {
				t.Errorf("rules: %+v", r)
			}
			m.frozen(t, "leftover", 11, false)
			// Also after another restart, and a sweep.
			e.Tick()
			end(e)
			e = m.daemon(t, gooseEnforce)
		}
	})
}

func TestQuarantinedLeftoversStayFrozenUntilReleased(t *testing.T) {
	ends(t, func(t *testing.T, end func(*Engine)) {
		m, e := leftBehind(t, end, true, []string{gooseEnforce}, []string{gooseEnforce})
		e.Tick()
		m.frozen(t, "after the restart", 11, true)
		if r := rulesOf(e, m.cg.in[11]); r == nil || !r.Quarantine {
			t.Errorf("rules: %+v", r)
		}
		if _, err := e.Release("goose", 0); err != nil {
			t.Fatal(err)
		}
		m.frozen(t, "released", 11, false)
		heldBy(t, "released, still enforced", e, 11, "goose")
		end(e)
		e = m.daemon(t, gooseEnforce)
		e.Tick()
		m.frozen(t, "a release survives too", 11, false)
	})
}

// An agent quarantined by its id after it ended: what it left running is
// frozen at once, not only after the next restart.
func TestQuarantineReachesLeftovers(t *testing.T) {
	m, e := leftBehind(t, (*Engine).Shutdown, false, []string{gooseEnforce}, []string{gooseEnforce})
	for _, restarted := range []bool{true, false} {
		m.frozen(t, "before", 11, false)
		if n, err := e.Quarantine("codex", 0); n != 0 || err != nil {
			t.Fatalf("another agent: %d, %v", n, err)
		}
		m.frozen(t, "another agent", 11, false)
		if n, err := e.Quarantine("goose", 0); n != 1 || err != nil {
			t.Fatalf("quarantined %d, %v", n, err)
		}
		m.frozen(t, "quarantined", 11, true)
		if r := rulesOf(e, m.cg.in[11]); r == nil || !r.Quarantine {
			t.Errorf("rules: %+v", r)
		}
		if n, err := e.Quarantine("goose", 0); n != 0 || err != nil {
			t.Errorf("a second time: %d, %v", n, err)
		}
		if n, err := e.Release("goose", 0); n != 1 || err != nil {
			t.Fatalf("released %d, %v", n, err)
		}
		m.frozen(t, "released", 11, false)
		heldBy(t, "released, still enforced", e, 11, "goose")
		if restarted { // and in the daemon that saw the agent end
			m = newMachine(t)
			e = m.daemon(t, gooseEnforce)
			e.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
			m.cg.in[11] = m.cg.in[10]
			delete(m.cg.in, 10)
			delete(m.starts, 10)
			e.AgentStopped(10)
		}
	}
}

// A quarantine of an agent no policy enforces leaves nothing behind once
// released, and a policy that no longer enforces lifts what it held.
func TestLeftoversFollowThePolicyOfNow(t *testing.T) {
	monitor := strings.Replace(gooseEnforce, "mode: enforce", "mode: monitor", 1)
	for name, after := range map[string][]string{"observes": {monitor}, "removed": nil} {
		t.Run(name, func(t *testing.T) {
			m, e := leftBehind(t, (*Engine).Shutdown, false, []string{gooseEnforce}, after)
			heldBy(t, "lifted", e, 11, "")
			if r := rulesOf(e, m.cg.in[11]); r != nil {
				t.Errorf("rules: %+v", r)
			}
			// Back to enforce, the leftovers are held again.
			e.SetPolicies(setOf(t, gooseEnforce))
			heldBy(t, "enforcing again", e, 11, "goose")

			m, e = leftBehind(t, (*Engine).Shutdown, true, []string{gooseEnforce}, after)
			m.frozen(t, "quarantine outlives the policy", 11, true)
			if _, err := e.Release("goose", 0); err != nil {
				t.Fatal(err)
			}
			heldBy(t, "released", e, 11, "")
		})
	}
	t.Run("broken", func(t *testing.T) {
		_, e := leftBehind(t, (*Engine).Shutdown, false, []string{gooseEnforce},
			[]string{strings.Replace(gooseEnforce, "mode: enforce", "mode: nonsense", 1)})
		heldBy(t, "a broken file lifts nothing", e, 11, "goose")
	})
}

func TestForcedLeftoversStayHeld(t *testing.T) {
	ends(t, func(t *testing.T, end func(*Engine)) {
		monitor := strings.Replace(gooseEnforce, "mode: enforce", "mode: monitor", 1)
		m := newMachine(t)
		e := m.daemon(t, monitor)
		if err := e.Force(10, "goose"); err != nil {
			t.Fatal(err)
		}
		m.cg.in[11] = m.cg.in[10]
		delete(m.cg.in, 10)
		delete(m.starts, 10)
		e.Tick()
		end(e)
		e = m.daemon(t, monitor)
		heldBy(t, "leftover of run --enforce", e, 11, "goose")
		if l := e.Status().Leftovers; len(l) != 1 || l[0].Policy != "goose" || !l[0].Forced || l[0].Group != m.cg.in[11] {
			t.Errorf("status: %+v", l)
		}
		// Without a policy there is nothing to hold it to.
		end(e)
		e = m.daemon(t, codexLoose)
		heldBy(t, "policy removed", e, 11, "")
		if l := e.Status().Leftovers; len(l) != 0 {
			t.Errorf("status: %+v", l)
		}
	})
}

// An agent found again takes its group back: one group, and what it started
// stays with it.
func TestRunningAgentTakesItsGroupBack(t *testing.T) {
	ends(t, func(t *testing.T, end func(*Engine)) {
		m := newMachine(t)
		e := m.daemon(t, gooseEnforce, codexLoose)
		e.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
		name := m.cg.in[10]
		end(e)

		e = m.daemon(t, gooseEnforce, codexLoose)
		m.cg.in[20] = name // started by goose while the daemon was down
		e.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
		e.AgentStarted(events.Agent{ID: "codex", PID: 20}, 10)
		if len(e.retired) != 0 || len(e.groups) != 1 || m.cg.in[10] != name {
			t.Fatalf("groups %v, retired %v, in %v", e.groups, e.retired, m.cg.in)
		}
		heldBy(t, "what it started", e, 20, "goose")
		// The policy stops enforcing: nothing is left held.
		e.SetPolicies(setOf(t, strings.Replace(gooseEnforce, "mode: enforce", "mode: monitor", 1)))
		heldBy(t, "monitor", e, 10, "")
		heldBy(t, "monitor", e, 20, "")
	})
}

// A policy file that is broken when the daemon starts changes nothing: the last
// usable version goes on.
func TestLastUsablePolicySurvivesARestart(t *testing.T) {
	mode := func(m string) string { return strings.Replace(gooseEnforce, "mode: enforce", "mode: "+m, 1) }
	broken, monitor := mode("nonsense"), mode("monitor")
	any := `apiVersion: authsec.ai/v1
kind: AgentPolicy
agent: {id: "*"}
mode: enforce
network: {default: allow}
`
	start := func(m *machine, t *testing.T, docs ...string) *Engine {
		e := m.daemon(t, docs...)
		e.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
		return e
	}
	ends(t, func(t *testing.T, end func(*Engine)) {
		for _, def := range [][]string{nil, {any}, {strings.Replace(any, "mode: enforce", "mode: monitor", 1)}} {
			m := newMachine(t)
			e := start(m, t, append(def, gooseEnforce)...)
			want := rulesOf(e, m.cg.in[10])
			for i := 0; i < 2; i++ { // also after a second restart
				end(e)
				e = start(m, t, append(def, broken)...)
				if got := rulesOf(e, m.cg.in[10]); want == nil || got == nil || !reflect.DeepEqual(got, want) {
					t.Errorf("rules %+v, want %+v", got, want)
				}
				if on, p := e.Enforcing(10, "goose"); !on || p == nil {
					t.Error("not enforced")
				}
			}
			e.SetPolicies(setOf(t, monitor))
			heldBy(t, "monitor", e, 10, "")
			end(e)
			heldBy(t, "monitor before it broke", start(m, t, append(def[:len(def):len(def)], broken)...), 10, "")
		}

		// Removed, then broken: the removed version does not come back.
		m := newMachine(t)
		end(start(m, t, gooseEnforce))
		end(start(m, t))
		heldBy(t, "removed before it broke", start(m, t, broken), 10, "")

		// The same without a restart, with a file that does not parse and may be
		// anybody's policy.
		m = newMachine(t)
		e := start(m, t, gooseEnforce)
		e.SetPolicies(setOf(t))
		e.SetPolicies(policy.NewSet([]*policy.File{{Path: "notes.yaml", Issues: []policy.Issue{{Message: "x"}}}}))
		heldBy(t, "removed, then another file broke", e, 10, "")

		// A release lifts a quarantine of an agent that is only watched.
		m = newMachine(t)
		e = start(m, t, monitor)
		if _, err := e.Quarantine("goose", 0); err != nil {
			t.Fatal(err)
		}
		end(e)
		e = start(m, t, broken)
		if _, err := e.Release("goose", 0); err != nil {
			t.Fatal(err)
		}
		heldBy(t, "released", e, 10, "")
	})
}

// Every field of a policy comes back from the state file.
func TestSavedPolicyIsWhole(t *testing.T) {
	m := newMachine(t)
	doc := gooseEnforce + `filesystem: {read_write: ["{project}"], read_only: ["{home}/x"], deny: ["{home}/.ssh"]}
commands: {default: deny, allow: ["git *", "\nrm *"], ask: ["git push*"], deny: ["sudo *"]}
programs: {mode: rehearse, allow: ["/usr/bin/**"]}
mcp_servers: {default: deny, allow: [github]}
`
	want := m.daemon(t, doc).Policy("goose")
	// A daemon that cannot list the policies keeps what is saved.
	NewEngine(EngineConfig{Cgroups: m.cg, Firewall: &fakeFW{}, StatePath: m.state}).Tick()
	if got := m.daemon(t, strings.Replace(doc, "mode: enforce", "mode: x", 1)).Policy("goose"); got == nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// An agent with a group of its own inside another's keeps the outer policy.
func TestInnerGroupKeepsTheOuterPolicy(t *testing.T) {
	ends(t, func(t *testing.T, end func(*Engine)) {
		m := newMachine(t)
		e := m.daemon(t, gooseEnforce, codexLoose)
		e.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
		m.cg.in[20] = m.cg.in[10]
		e.AgentStarted(events.Agent{ID: "codex", PID: 20}, 10)
		if _, err := e.Quarantine("codex", 0); err != nil {
			t.Fatal(err)
		}
		delete(m.cg.in, 10)
		delete(m.starts, 10)
		e.Tick()
		end(e)

		e = m.daemon(t, gooseEnforce, codexLoose)
		e.AgentStarted(events.Agent{ID: "codex", PID: 20}, 0)
		m.frozen(t, "after the restart", 20, true)
		if _, err := e.Release("codex", 0); err != nil {
			t.Fatal(err)
		}
		heldBy(t, "released", e, 20, "goose")
		if r := rulesOf(e, m.cg.in[20]); r == nil || r.DefaultAllow {
			t.Errorf("rules: %+v", r)
		}
	})
}

// A state file from before groups were saved still loads.
func TestStateWithoutGroups(t *testing.T) {
	m := newMachine(t)
	if err := os.WriteFile(m.state, []byte(`{"quarantined_agents":["codex"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m.cg.groups["goose-10"], m.cg.frozen["goose-10"], m.cg.in[11] = nil, true, "goose-10"
	e := m.daemon(t, gooseEnforce)
	if !e.qAgents["codex"] || m.cg.frozen["goose-10"] || len(e.retired) != 1 {
		t.Errorf("quarantined %v, frozen %v, retired %v", e.qAgents, m.cg.frozen, e.retired)
	}
	heldBy(t, "unknown group", e, 11, "")
}

// A daemon that cannot enforce does not forget what the groups were under.
func TestStateKeptWhileEnforcementIsOff(t *testing.T) {
	m, e := leftBehind(t, (*Engine).Shutdown, false, []string{gooseEnforce}, []string{gooseEnforce})
	e.Shutdown()
	off := NewEngine(EngineConfig{StatePath: m.state})
	off.saveState()
	heldBy(t, "after a start without enforcement", m.daemon(t, gooseEnforce), 11, "goose")
}

// A release while the service runs without enforcement holds: the next daemon
// that enforces must not find the quarantine again.
func TestReleaseWhileEnforcementIsOff(t *testing.T) {
	for _, by := range []struct {
		name  string
		ended bool // the agent ended and left pid 11 running
		id    string
		pid   int
	}{{"id", false, "goose", 0}, {"pid", false, "", 10}, {"id, agent ended", true, "goose", 0}, {"pid, agent ended", true, "", 10}} {
		t.Run(by.name, func(t *testing.T) {
			m := newMachine(t)
			e := m.daemon(t)
			e.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
			if _, err := e.Quarantine(by.id, by.pid); err != nil {
				t.Fatal(err)
			}
			left := 10
			if by.ended {
				left = 11
				m.cg.in[11], m.starts[11] = m.cg.in[10], 1111
				delete(m.cg.in, 10)
				delete(m.starts, 10)
				e.Tick()
			}
			off := NewEngine(EngineConfig{StatePath: m.state, Alive: func(pid int) (uint64, bool) { s, ok := m.starts[pid]; return s, ok }})
			off.SetPolicies(setOf(t))
			if !by.ended {
				off.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
			}
			if n, err := off.Release(by.id, by.pid); n != 1 || err != nil {
				t.Errorf("release: %d, %v", n, err)
			}
			e = m.daemon(t)
			if !by.ended {
				e.AgentStarted(events.Agent{ID: "goose", PID: 10}, 0)
			}
			m.frozen(t, "released", left, false)
			if _, err := e.Release(by.id, by.pid); err != ErrNotQuarantined {
				t.Errorf("a second release: %v", err)
			}
		})
	}
}

// A state file that cannot be read is kept and reported, not overwritten.
func TestBrokenStateIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"quarantined_agents": ["goose"`), 0o600); err != nil {
		t.Fatal(err)
	}
	var log []events.Record
	NewEngine(EngineConfig{StatePath: path, Log: func(r events.Record) { log = append(log, r) }}).SetPolicies(setOf(t))
	if b, _ := os.ReadFile(path + ".broken"); !strings.Contains(string(b), "goose") {
		t.Errorf("kept: %q", b)
	}
	if len(log) != 1 || !strings.Contains(log[0].Note, ".broken") {
		t.Errorf("log: %+v", log)
	}
}
