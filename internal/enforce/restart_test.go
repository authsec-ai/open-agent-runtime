package enforce

import (
	"path/filepath"
	"testing"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
)

// machine is what outlives a daemon: the groups, the state file and the
// running processes (pid -> start time).
type machine struct {
	cg     *kernelCG
	state  string
	starts map[int]uint64
}

func newMachine(t *testing.T) *machine {
	return &machine{cg: &kernelCG{fakeCG: newFakeCG(), in: map[int]string{}},
		state: filepath.Join(t.TempDir(), "state.json"), starts: map[int]uint64{10: 1010, 20: 2020}}
}

func (m *machine) daemon(t *testing.T, docs ...string) *Engine {
	t.Helper()
	e := NewEngine(EngineConfig{Cgroups: m.cg, Firewall: &fakeFW{}, StatePath: m.state,
		GroupOf: func(pid int) string { return m.cg.in[pid] },
		Alive:   func(pid int) (uint64, bool) { s, ok := m.starts[pid]; return s, ok }})
	e.SetPolicies(setOf(t, docs...))
	return e
}

// both ways a daemon ends: stopped, and killed.
func ends(t *testing.T, f func(t *testing.T, end func(*Engine))) {
	t.Run("stopped", func(t *testing.T) { f(t, (*Engine).Shutdown) })
	t.Run("killed", func(t *testing.T) { f(t, func(*Engine) {}) })
}

func (m *machine) frozen(t *testing.T, what string, pid int, want bool) {
	t.Helper()
	if got := m.cg.frozen[m.cg.in[pid]]; got != want {
		t.Errorf("%s: pid %d frozen = %v, want %v", what, pid, got, want)
	}
}

func TestQuarantineSurvivesRestart(t *testing.T) {
	for _, by := range []struct {
		name, id string
		pid      int
	}{{"by id", "codex", 0}, {"by pid", "", 10}} {
		t.Run(by.name, func(t *testing.T) {
			ends(t, func(t *testing.T, end func(*Engine)) {
				m := newMachine(t)
				e := m.daemon(t)
				e.AgentStarted(events.Agent{ID: "codex", PID: 10}, 0)
				if _, err := e.Quarantine(by.id, by.pid); err != nil {
					t.Fatal(err)
				}
				m.frozen(t, "before", 10, true)
				end(e)

				e = m.daemon(t)
				e.AgentStarted(events.Agent{ID: "codex", PID: 10}, 0)
				m.frozen(t, "after the restart", 10, true)
				e.Tick()
				e.Tick()
				m.frozen(t, "after a sweep", 10, true)
				if n, err := e.Release(by.id, by.pid); err != nil || n != 1 {
					t.Fatalf("release: %d, %v", n, err)
				}
				e.Tick()
				m.frozen(t, "released", 10, false)
				end(e)

				e = m.daemon(t)
				e.AgentStarted(events.Agent{ID: "codex", PID: 10}, 0)
				e.Tick()
				m.frozen(t, "a release survives too", 10, false)
			})
		})
	}
}

func TestForcedSurvivesRestart(t *testing.T) {
	ends(t, func(t *testing.T, end func(*Engine)) {
		m := newMachine(t)
		e := m.daemon(t, codexLoose)
		if err := e.Force(10, "goose"); err != nil {
			t.Fatal(err)
		}
		end(e)

		// It is held before anything has recognised it, whatever it is
		// recognised as.
		e = m.daemon(t, codexLoose)
		for _, step := range []func(){func() {}, func() { e.AgentStarted(events.Agent{ID: "codex", PID: 10}, 0) }, e.Tick} {
			step()
			if id, _, held := e.Held(10); !held || id != "goose" {
				t.Fatalf("held %v by %q, want goose", held, id)
			}
		}
	})
}

// A saved pid that now belongs to another process, or to none, is dropped.
func TestSavedPIDsAreTheSameProcess(t *testing.T) {
	m := newMachine(t)
	e := m.daemon(t)
	e.AgentStarted(events.Agent{ID: "codex", PID: 10}, 0)
	if _, err := e.Quarantine("", 10); err != nil {
		t.Fatal(err)
	}
	if err := e.Force(20, "goose"); err != nil {
		t.Fatal(err)
	}
	e.Shutdown()
	m.starts[10] = 9999
	delete(m.starts, 20)
	m.cg.in = map[int]string{}

	e = m.daemon(t)
	e.AgentStarted(events.Agent{ID: "codex", PID: 10}, 0)
	if e.Quarantined("", 10) || len(e.forced) != 0 {
		t.Errorf("another process inherited: quarantined %v, forced %v", e.qPIDs, e.forced)
	}
	if _, _, held := e.Held(10); held {
		t.Error("a new process with an old pid is held")
	}
}
