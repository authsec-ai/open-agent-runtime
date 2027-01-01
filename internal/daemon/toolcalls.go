package daemon

// Tool calls read from the agents' TLS library (internal/tlstap, daemon
// --link-tool-calls), and their link to what the agents' processes do.

import (
	"strconv"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/tlstap"
)

// TracedPIDs are the processes whose TLS may be read: the followed agents and
// everything they started. Editors are left out, as for their files.
func (m *Monitor) TracedPIDs() []int {
	out := make([]int, 0, len(m.member))
	for pid, root := range m.member {
		if a := m.agents[root]; a != nil && !isEditor(a.Name) {
			out = append(out, pid)
		}
	}
	return out
}

// HandleTLS takes what the TLS tap saw. Only processes of followed agents
// count.
func (m *Monitor) HandleTLS(ev tlstap.Event) {
	if m.linker == nil {
		return
	}
	root, ok := m.member[ev.PID]
	a := m.agents[root]
	if !ok || a == nil {
		return
	}
	switch ev.Kind {
	case tlstap.Request:
		m.linker.Request(root, ev.PID, ev.Time)
	case tlstap.ToolCall:
		m.linker.Call(root, ev.PID, ev.Call, ev.Time)
		note := "the model asked for the tool " + ev.Call.Tool
		if ev.Call.ID != "" {
			note += " (call " + ev.Call.ID + ")"
		}
		m.out(events.Record{Time: ev.Time, Type: events.ToolRequest, Agent: a, PID: ev.PID, Source: "tls",
			Tool: ev.Call.Tool, CallID: ev.Call.ID, Provider: ev.Call.Provider, Note: note})
	case tlstap.Unreadable:
		if m.once("t|"+strconv.Itoa(root)+"|"+ev.Why, fileWindow) {
			m.out(events.Record{Time: ev.Time, Type: events.Sensor, Agent: a, PID: ev.PID,
				Note: "some tool calls of this agent cannot be read: " + ev.Why})
		}
	}
}

// link is the tool call the kernel event being handled is linked to (nil:
// none), and what tells it apart from others when records are deduplicated:
// the same file is logged again for another call.
func (m *Monitor) link(root, pid int) (*events.ToolLink, string) {
	if m.linker == nil || m.at.IsZero() {
		return nil, ""
	}
	l := m.linker.Match(root, pid, m.at)
	if l == nil {
		return nil, ""
	}
	return l, "|" + l.Confidence + " " + l.CallID
}
