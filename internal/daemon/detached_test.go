package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authsec-ai/open-agent-runtime/internal/control"
	"github.com/authsec-ai/open-agent-runtime/internal/enforce"
	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/policy"
)

// A process detached from its agent has only init above it. The group it is
// still in says whose it is, so it cannot announce a sandbox either.
func TestDetachedProcessCannotAnnounceASandbox(t *testing.T) {
	in := map[int]string{}
	h := newHarness(t)
	eng := enforce.NewEngine(enforce.EngineConfig{Cgroups: nopCG{}, Firewall: nopFW{},
		GroupOf: func(pid int) string { return in[pid] }})
	eng.SetPolicies(setOfDocs(t, loose))
	eng.AgentStarted(events.Agent{ID: "codex", Name: "Codex", PID: 10}, 0)
	eng.AgentStarted(events.Agent{ID: "cursor", Name: "Cursor (AI features)", PID: 90}, 0)
	c := &caller{h: h, eng: eng, boxes: testSandboxes()}
	groups := map[string]string{}
	for _, g := range eng.Status().Enforced {
		groups[g.Agent.Name] = g.Group
	}
	announce := func(pid int, group string) control.Response {
		h.add(pid, 1, "python3", "/usr/bin/python3")
		in[pid] = group
		return c.call(h.peer(1000, pid), control.Request{Op: control.OpSandbox,
			Sandbox: &control.Sandbox{Name: "authsec-codex-1", Runtime: "openshell", Agent: "codex"}})
	}
	refused := func(what string, r control.Response) {
		t.Helper()
		if r.OK || !strings.Contains(r.Error, "inside an agent") {
			t.Errorf("%s: %+v", what, r)
		}
	}

	codex := groups["Codex"]
	if codex == "" {
		t.Fatalf("no group: %v", groups)
	}
	refused("detached from an enforced agent", announce(60, codex))
	refused("in a group an earlier daemon left", announce(61, "goose-7"))
	eng.SetPolicies(setOfDocs(t, strings.Replace(loose, "mode: enforce", "mode: monitor", 1)))
	refused("in a group that no longer blocks", announce(62, codex))
	if len(c.written) != 0 {
		t.Errorf("logged: %+v", c.written)
	}

	// An editor's group also has the user's own terminals.
	eng.SetPolicies(setOfDocs(t, strings.Replace(loose, "id: codex", `id: "*"`, 1)))
	var editor string
	for _, g := range eng.Status().Enforced {
		if isEditor(g.Agent.Name) {
			editor = g.Group
		}
	}
	if editor == "" {
		t.Fatalf("no editor group: %+v", eng.Status().Enforced)
	}
	if r := announce(63, editor); !r.OK {
		t.Errorf("from an editor's terminal: %+v", r)
	}
}

func setOfDocs(t *testing.T, doc string) policy.Set {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := policy.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewSet(files)
}
