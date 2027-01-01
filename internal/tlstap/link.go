package tlstap

import (
	"slices"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
)

// Confidence of a link (events.ToolLink).
const (
	// Likely: one call was open, and the process that acted was started
	// after the model asked for it.
	Likely = "likely"
	// Weak: one call was open, and the process that acted was already
	// running (the agent itself, an MCP server, a shell kept open).
	Weak = "weak"
	// Ambiguous: more than one call was open, so none is named.
	Ambiguous = "ambiguous"
)

const (
	// MaxWindow ends a call's window when no next request is seen.
	MaxWindow = 2 * time.Minute
	// late is how long an ended window is kept: events of the same moment
	// reach the daemon on two queues and not in order.
	late          = 10 * time.Second
	maxOpen       = 32 // per agent
	maxCandidates = 4
	maxStarted    = 8192
)

type open struct {
	call       Call
	pid        int // the process the reply went to
	start, end time.Time
}

type agentCalls struct {
	calls []open
	// lost: calls were dropped, so one remaining call is not the only one.
	lost time.Time
}

// Linker links actions to tool calls, per agent (by its top pid). It is not
// safe for concurrent use.
type Linker struct {
	agents  map[int]*agentCalls
	started map[int]time.Time // pid -> when it was forked
}

// NewLinker returns an empty linker.
func NewLinker() *Linker {
	return &Linker{agents: map[int]*agentCalls{}, started: map[int]time.Time{}}
}

// Call opens a window: pid, of the agent, was asked to run a tool.
func (l *Linker) Call(agent, pid int, c Call, at time.Time) {
	a := l.agents[agent]
	if a == nil {
		a = &agentCalls{}
		l.agents[agent] = a
	}
	a.prune(at)
	if len(a.calls) >= maxOpen {
		a.lost = a.calls[0].start.Add(MaxWindow)
		a.calls = slices.Delete(a.calls, 0, 1)
	}
	a.calls = append(a.calls, open{call: c, pid: pid, start: at, end: at.Add(MaxWindow)})
}

// Request closes the windows of the calls pid was given before: an agent
// sends the next request with the tools' results, once they have run.
func (l *Linker) Request(agent, pid int, at time.Time) {
	a := l.agents[agent]
	if a == nil {
		return
	}
	for i := range a.calls {
		c := &a.calls[i]
		if c.pid == pid && c.start.Before(at) && at.Before(c.end) {
			c.end = at
		}
	}
}

// Started records that a process was forked at a time.
func (l *Linker) Started(pid int, at time.Time) {
	if len(l.started) >= maxStarted {
		clear(l.started) // later links are Weak, never stronger
	}
	l.started[pid] = at
}

// Exited forgets a process.
func (l *Linker) Exited(pid int) { delete(l.started, pid) }

// Forget drops an agent's calls.
func (l *Linker) Forget(agent int) { delete(l.agents, agent) }

// Match is the link for something pid, of the agent, did at a time (nil:
// no call was open).
func (l *Linker) Match(agent, pid int, at time.Time) *events.ToolLink {
	a := l.agents[agent]
	if a == nil {
		return nil
	}
	a.prune(at)
	var found []open
	for _, c := range a.calls {
		if !at.Before(c.start) && at.Before(c.end) {
			found = append(found, c)
		}
	}
	switch {
	case len(found) == 0:
		return nil
	case len(found) > 1 || at.Before(a.lost):
		out := &events.ToolLink{Confidence: Ambiguous}
		for _, c := range found[:min(len(found), maxCandidates)] {
			out.Candidates = append(out.Candidates, c.call.Tool+" "+c.call.ID)
		}
		return out
	}
	c := found[0]
	out := &events.ToolLink{Confidence: Weak, Tool: c.call.Tool, CallID: c.call.ID}
	if s, ok := l.started[pid]; ok && !s.Before(c.start) && pid != c.pid {
		out.Confidence = Likely
	}
	return out
}

func (a *agentCalls) prune(now time.Time) {
	a.calls = slices.DeleteFunc(a.calls, func(c open) bool { return now.Sub(c.end) > late })
}
