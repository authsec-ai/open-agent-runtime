// Package detect finds offensive AI agents: ARTEX (an open-source LLM
// pentest agent, github.com/BaaRai/ARTEX) and others (attackagents.go), agents that run offensive security
// tools, agents that connect to many destinations quickly (scanning),
// possible agents seen by the shape of their process tree (shape.go), and
// agents that leave their usual behaviour (baseline.go).
//
// Rules see names, paths, ports and flag names only. Evidence never carries
// argument values, environment values or file contents.
package detect

import (
	"fmt"
	"strings"
)

// Rule ids.
const (
	RuleARTEX          = "artex_present"
	RuleAttackAgent    = "attack_agent"
	RuleOffensiveTool  = "offensive_tool"
	RuleFanOut         = "connection_fanout"
	RulePossibleAgent  = "possible_agent"
	RuleBehaviourProcs = "behaviour_processes"
	RuleBehaviourFiles = "behaviour_files"
	RuleBehaviourCred  = "behaviour_credential"
)

// Severities.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Detection is one rule match.
type Detection struct {
	Rule     string
	Severity string // high | medium | low
	Title    string
	PID      int
	AgentID  string
	Name     string // the attack agent's name (AttackAgent)
	Evidence []string
	// Key tells apart detections of one rule and process that are not
	// repeats of each other.
	Key string
}

// Covered reports whether the detection of process pid may be left out: one
// of its unbroken line of parents found is for the same agent and at least as
// severe, or is certainly an attack agent and passes its variables on. A child
// that is more severe than what is reported above it counts.
func Covered(pid int, found map[int]*Detection, parent func(int) int) bool {
	rank := map[string]int{High: 2, Medium: 1, Low: 0}
	d := found[pid]
	for i, at := 0, parent(pid); i < len(found) && at != pid; i, at = i+1, parent(at) {
		a := found[at]
		if a == nil {
			return false
		}
		if rank[a.Severity] > rank[d.Severity] || (a.AgentID == d.AgentID && a.Severity == d.Severity) {
			return true
		}
	}
	return false
}

// Process is what a rule sees of one process.
type Process struct {
	PID, PPID int
	Comm, Exe string
	Args      []string // raw argv; only flag names are ever read
	EnvNames  []string // names only, never values
	Listen    []int    // TCP ports it listens on
}

// RuleInfo describes a rule.
type RuleInfo struct {
	ID, Title, Severity, Description string
}

// Rules lists the rules of this package.
func Rules() []RuleInfo {
	return []RuleInfo{
		{ID: RuleARTEX, Title: "ARTEX AI pentest agent present", Severity: High,
			Description: "A process or container of ARTEX, an autonomous LLM penetration testing agent: binary artex, ARTEX_* environment variables, its jwt.key, data/ and skills/ next to the binary, or its compose containers. Listening on 8787 (web UI) or 8788 (traffic proxy) counts only with another indicator."},
		{ID: RuleAttackAgent, Title: "AI attack agent present", Severity: High,
			Description: "PentAGI, HexStrike AI, CyberStrikeAI or Cairn, found by program, variable names, or container name and image. High for its program, script, folder or containers; a variable name alone, which child processes inherit, is medium."},
		{ID: RuleOffensiveTool, Title: "Agent ran an offensive security tool", Severity: High,
			Description: "An AI agent started a scanner, fuzzer, password cracker, exploitation framework or tunnelling tool (nmap, sqlmap, nuclei, ffuf, hydra, msfconsole, chisel and others), directly or through sudo, env, timeout, a shell or an interpreter."},
		{ID: RuleFanOut, Title: "Agent connected to many destinations quickly", Severity: Medium,
			Description: "An AI agent connected to many distinct ip:port destinations within a short window, as a port or host scan does."},
		{ID: RulePossibleAgent, Title: "Possible agent found by its process tree", Severity: Low,
			Description: "A long-lived process that is not a known agent keeps starting short-lived tools, and has an LLM key variable, an MCP server or a connection to a model. Daemon with eBPF only."},
		{ID: RuleBehaviourProcs, Title: "Agent started far more programs than usual", Severity: Low,
			Description: "Short-lived programs within 10 minutes far over the agent's learnt level. Daemon with eBPF only."},
		{ID: RuleBehaviourFiles, Title: "Agent opened far more files outside its project than usual", Severity: Low,
			Description: "Files outside the agent's project within 10 minutes far over its learnt level. Daemon with eBPF only."},
		{ID: RuleBehaviourCred, Title: "Agent used a credential file it had not used before", Severity: Medium,
			Description: "A credential or key file that was not used while the agent's behaviour was learnt. Daemon with eBPF only."},
	}
}

// joinCapped joins up to max items and says how many more there were.
func joinCapped(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:max], ", "), len(items)-max)
}

// baseName returns the last element of a Unix or Windows path, lowercased,
// without a trailing ".exe".
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	p = strings.ToLower(p)
	return strings.TrimSuffix(p, ".exe")
}
