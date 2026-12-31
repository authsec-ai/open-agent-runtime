package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/detect"
	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/proc"
	"github.com/authsec-ai/open-agent-runtime/internal/recognise"
)

const detectionWindow = time.Hour

// detection writes a detection record (once per rule, process and severity
// per hour, so that one which turns high later is still reported)
// and tells the daemon, which may quarantine the agent.
func (m *Monitor) detection(d *detect.Detection, a *events.Agent) {
	if d == nil {
		return
	}
	of := 0
	if a != nil {
		of = a.PID // reported again when it is another agent's: that one may have to be quarantined
	}
	if !m.once(fmt.Sprintf("x|%s|%d|%s|%s|%d", d.Rule, d.PID, d.Key, d.Severity, of), detectionWindow) {
		return
	}
	r := events.Record{Time: m.deps.Now(), Type: events.Detection, Rule: d.Rule, Severity: d.Severity, Agent: a,
		PID: d.PID, Evidence: d.Evidence, Note: d.Title, Threat: true}
	m.out(r)
	if m.deps.OnThreat != nil {
		m.deps.OnThreat(r)
	}
}

// detectProcess checks a program an agent started (an offensive tool).
// It is attributed to the agent only for a process of the agent's user: a
// reused pid or another user's process must never quarantine the agent.
func (m *Monitor) detectProcess(a *events.Agent, p *proc.Process) {
	if a.User != "" && p.User != "" && a.User != p.User {
		return
	}
	if d := attackAgentOf(p); d != nil && d.Severity == detect.High {
		m.detection(d, a)
	}
	m.detectTool(a, p)
}

// detectTool reports an attack tool that runs for an agent.
func (m *Monitor) detectTool(a *events.Agent, p *proc.Process) {
	tool, ok := detect.OffensiveTool(p.Args)
	if !ok && p.Comm != "" && len(p.Args) > 0 {
		// A wrapper script or a link: the kernel's process name is the tool's.
		tool, ok = detect.OffensiveTool(append([]string{p.Comm}, p.Args[1:]...))
	}
	if ok {
		m.detection(&detect.Detection{Rule: detect.RuleOffensiveTool, Severity: detect.High, PID: p.PID, AgentID: a.ID,
			Title:    a.Name + " ran the offensive security tool " + tool,
			Evidence: []string{"program " + tool, "started by agent " + a.Name + " (pid " + strconv.Itoa(a.PID) + ")"}}, a)
	}
}

// detectConnection feeds the fan-out rule (scanning many destinations).
func (m *Monitor) detectConnection(a *events.Agent, ip string, port int) {
	if m.fanout == nil {
		return
	}
	if d := m.fanout.Observe(a.PID, ip, port, m.deps.Now()); d != nil {
		d.AgentID = a.ID
		m.detection(d, a)
	}
}

func attackAgentOf(p *proc.Process) *detect.Detection {
	dp := detectProc(p)
	dp.EnvNames = p.EnvNames
	return detect.AttackAgent(dp)
}

// foundByDetection is the note of an agent a detection found, not a scan.
const foundByDetection = "found by a detection"

// sweepAttackAgents looks for ARTEX and other AI attack agents among all
// processes (a renamed ARTEX is still found by its variables, ports and
// files) and follows each top-most one as an agent.
func (m *Monitor) sweepAttackAgents(snap *proc.Snapshot) {
	listen := map[int][]int{}
	for _, c := range snap.Conns {
		if c.Listen {
			listen[c.PID] = append(listen[c.PID], c.LocalPort)
		}
	}
	found := map[int]*detect.Detection{}
	for pid, p := range snap.Procs {
		dp := detectProc(p)
		dp.EnvNames, dp.Listen = p.EnvNames, listen[pid]
		if d := detect.AttackAgent(dp); d != nil {
			found[pid] = d
			if d.Severity == detect.High {
				continue
			}
			// A medium sign must not hide that it is ARTEX.
		}
		// First without touching the filesystem: only a process that
		// already looks like ARTEX (name, variables, ports, flags) gets its
		// files checked. Ordinary processes are never stat'ed, and files
		// planted next to someone else's binary cannot make it "ARTEX".
		if detect.ARTEXProcess(dp, nil) == nil {
			continue
		}
		if d := detect.ARTEXProcess(dp, ownedFile(p.UID)); d != nil && (found[pid] == nil || d.Severity == detect.High) {
			d.Name = "ARTEX (AI pentest agent)"
			found[pid] = d
		}
	}
	parent := func(pid int) int {
		if p := snap.Procs[pid]; p != nil {
			return p.PPID
		}
		return 0
	}
	pids := make([]int, 0, len(found))
	for pid := range found {
		pids = append(pids, pid)
	}
	// Outer ones first: what they run is theirs.
	sort.Slice(pids, func(i, j int) bool {
		a, b := len(snap.Ancestors(pids[i])), len(snap.Ancestors(pids[j]))
		return a < b || (a == b && pids[i] < pids[j])
	})
	for _, pid := range pids {
		d := found[pid]
		// Its own children inherit its variables: report the top one,
		// and a child only when it is more severe.
		if detect.Covered(pid, found, parent) {
			continue
		}
		m.attackAgent(d, snap.Procs[pid], snap)
	}
}

// attackAgent reports an attack agent. One found for certain is followed as
// an agent; inside another agent (HexStrike as its MCP server) the
// detection is that agent's. snap (nil: it was just started) has what it is
// already running.
func (m *Monitor) attackAgent(d *detect.Detection, p *proc.Process, snap *proc.Snapshot) {
	pid := p.PID
	root, followed := m.member[pid]
	if a := m.agents[root]; followed && (a == nil || (a.User != "" && p.User != "" && a.User != p.User)) {
		// The agent it belonged to ended, or a reused pid of another user:
		// not (or no longer) the agent's process.
		followed = false
		delete(m.member, pid)
	}
	var running []recognise.Child
	if !followed && d.Severity == detect.High {
		if snap != nil {
			for _, c := range snap.Descendants(pid) {
				if m.agents[m.member[c.PID]] == nil && c.User == p.User {
					running = append(running, recognise.Child{PID: c.PID})
				}
			}
		}
		m.start(recognise.Agent{ID: d.AgentID, Name: d.Name, Role: recognise.RoleAgent,
			Confidence: recognise.Known, Threat: true, PID: pid, User: p.User, Exe: p.Exe, Args: recognise.ScrubArgs(p.Args),
			Started: p.Started, Evidence: d.Evidence, Children: running}, foundByDetection)
		root = pid
	}
	m.detection(d, m.agents[root])
	for _, c := range running { // tools that were started before it was found
		m.detectTool(m.agents[root], snap.Procs[c.PID])
	}
}

// containerDetections reports the containers of attack agents (the daemon
// lists them in the background).
func (m *Monitor) containerDetections(cs []detect.Container) {
	if d := detect.ARTEXContainers(cs); d != nil {
		m.detection(d, nil)
	}
	for _, d := range detect.AttackAgentContainers(cs) {
		m.detection(d, nil)
	}
}

// ownedFile checks a file next to a process's binary: it counts only when
// it and its directory belong to the process's user (or root) and the
// directory is not writable by others.
func ownedFile(uid int) func(string) bool {
	return func(path string) bool {
		if !strings.HasPrefix(path, "/") && !strings.Contains(path, `:\`) {
			return false
		}
		st, err := os.Lstat(path)
		if err != nil || !ownedBy(st, uid) {
			return false
		}
		dir, err := os.Lstat(filepath.Dir(path))
		if err != nil || !ownedBy(dir, uid) || dir.Mode().Perm()&0o022 != 0 || dir.Mode()&os.ModeSticky != 0 {
			return false
		}
		return true
	}
}
