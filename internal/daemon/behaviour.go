package daemon

import (
	"path/filepath"
	"strings"

	"github.com/authsec-ai/open-agent-runtime/internal/detect"
	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/policy"
	"github.com/authsec-ai/open-agent-runtime/internal/proc"
	"github.com/authsec-ai/open-agent-runtime/internal/recognise"
	"github.com/authsec-ai/open-agent-runtime/internal/sensor"
)

// spawned feeds the process-shape rule with a program started outside every
// agent. It only ever reports: the parent is not followed as an agent, so no
// policy or quarantine applies to it.
func (m *Monitor) spawned(p *proc.Process, ev sensor.Event) {
	ppid := ev.PPID
	if ppid <= 1 {
		return
	}
	tool := detect.ToolName(detectProc(p))
	mcp := recognise.IsMCP(p)
	if tool == "" && !mcp {
		return
	}
	now := m.deps.Now()
	// A parent is examined once: what it is, and its variables.
	if !m.shape.Known(ppid) {
		parent, _, ok := m.candidate(ppid)
		if !ok {
			// Run still counts what this shell's tools add to its parent's.
			m.shape.Skip(ppid, now)
		} else {
			for _, n := range parent.EnvNames {
				if recognise.LLMKeyNames[n] {
					m.shape.Hint(ppid, "key", "has LLM key variable "+n+" (name only)", now)
					break
				}
			}
		}
	}
	if mcp {
		m.shape.Hint(ppid, "mcp", "runs an MCP server", now)
	}
	if tool == "" || !m.shape.Run(ppid, ev.PID, tool, now) {
		return
	}
	// Look again: an agent may have been recognised above it since.
	parent, user, ok := m.candidate(ppid)
	if !ok {
		m.shape.Skip(ppid, now)
		return
	}
	alive := func(pid int) bool { _, ok := m.deps.Get(pid); return ok }
	name := clean(parent.Comm, 64)
	if d := m.shape.Report(ppid, name, alive, now); d != nil {
		m.detection(d, &events.Agent{ID: "unknown", Name: name + " (possible agent)", PID: ppid, User: user, Confidence: recognise.Possible})
	}
}

// candidate reports whether a process could be an unrecognised agent: it is
// not one already, nor inside one, nor ordinary machinery.
func (m *Monitor) candidate(pid int) (p *proc.Process, user string, ok bool) {
	lineage := proc.LineageOf(pid, m.deps.Parent)
	if m.member[pid] != 0 || m.Within(lineage) != nil {
		return nil, "", false
	}
	var chain []detect.Process
	for _, id := range lineage {
		q, found := m.deps.Get(id)
		if !found {
			break
		}
		if p == nil {
			if sig, _ := recognise.Match(q.Exe, q.Comm, q.Args); sig != nil || recognise.IsBrowser(q.Comm) {
				return nil, "", false
			}
			p, user = q, q.User
		}
		chain = append(chain, detectProc(q))
	}
	if p == nil || detect.Ordinary(chain) {
		return nil, "", false
	}
	return p, user, true
}

func detectProc(p *proc.Process) detect.Process {
	return detect.Process{PID: p.PID, PPID: p.PPID, Comm: p.Comm, Exe: p.Exe, Args: p.Args}
}

// instance names an agent for the behaviour baseline; ok is false for one
// that has none (editors, which people work in, or detections off).
func (m *Monitor) instance(a *events.Agent) (in detect.Instance, ok bool) {
	if m.baseline == nil || isEditor(a.Name) {
		return in, false
	}
	id := a.ID
	if id == "unknown" {
		id += ":" + a.Name // different programs share the id
	}
	return detect.Instance{PID: a.PID, Key: id + "|" + a.User, Name: a.Name}, true
}

func (m *Monitor) behaviourStart(a *events.Agent, pid int) {
	if in, ok := m.instance(a); ok {
		m.baseline.Started(in, pid, m.deps.Now())
	}
}

func (m *Monitor) behaviourExit(root, pid int) {
	if a := m.agents[root]; a != nil {
		if in, ok := m.instance(a); ok {
			m.detection(m.baseline.Exited(in, pid, m.deps.Now()), a)
		}
	}
}

// behaviourFile feeds the baseline: credential files, and files outside the
// project.
func (m *Monitor) behaviourFile(a *events.Agent, path string) {
	in, ok := m.instance(a)
	if !ok {
		return
	}
	home := ""
	if m.deps.HomeOf != nil {
		// Looked up once: it may ask a directory server, and this runs for
		// every file opened.
		if home, ok = m.homes[a.User]; !ok {
			home = m.deps.HomeOf(a.User)
			m.homes[a.User] = home
		}
	}
	// Looked for until there is one: an agent may still be in "/" or the home
	// folder when it first opens files.
	project := m.project[a.PID]
	if project == "" {
		project = m.projectOf(a.PID, home)
		m.project[a.PID] = project
	}
	now := m.deps.Now()
	if Sensitive(path) {
		// One name for a file in any project, or in any user's home.
		name := path
		if rel, ok := below(project, path); ok {
			name = "{project}/" + rel
		} else if rel, ok := below(home, path); ok {
			name = "~/" + rel
		}
		m.detection(m.baseline.Credential(in, name, now), a)
	}
	if project == "" || strings.HasPrefix(path, "/tmp/") || strings.HasPrefix(path, "/var/tmp/") {
		return
	}
	if _, ok := below(project, path); !ok {
		m.detection(m.baseline.Outside(in, path, now), a)
	}
}

// projectOf is the git project, or else the folder, an agent works in. ""
// when that says nothing: the home folder or above it.
func (m *Monitor) projectOf(pid int, home string) string {
	cwd := m.deps.Cwd(pid)
	if !filepath.IsAbs(cwd) {
		return ""
	}
	dir := policy.GitRoot(filepath.Join(cwd, "x"))
	if dir == "" {
		dir = filepath.Clean(cwd)
	}
	if _, above := below(dir, home); above || dir == home || dir == string(filepath.Separator) {
		return ""
	}
	return dir
}

// below is path relative to dir, when it is inside it.
func below(dir, path string) (string, bool) {
	if dir == "" || path == "" {
		return "", false
	}
	return strings.CutPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// SaveBaseline writes what has been learnt; last closes the open windows
// first.
func (m *Monitor) SaveBaseline(last bool) {
	if m.baseline == nil {
		return
	}
	if last {
		m.baseline.Flush()
	}
	if err := m.baseline.Save(); err != nil {
		m.out(events.Record{Time: m.deps.Now(), Type: events.Sensor, Note: "behaviour baseline not saved: " + err.Error()})
	}
}
