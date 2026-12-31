package daemon

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/proc"
	"github.com/authsec-ai/open-agent-runtime/internal/sensor"
	"github.com/authsec-ai/open-agent-runtime/internal/tlstap"
)

// TestToolCallLink runs a reply through the tap and the monitor: the command,
// the file and the connection that follow are linked to the call, and nothing
// of the arguments reaches any record.
func TestToolCallLink(t *testing.T) {
	const secret = "SECRET-7f3a"
	procs := map[int]*proc.Process{
		100: {PID: 100, PPID: 1, Comm: "claude", Exe: "/usr/bin/claude", Args: []string{"claude"}},
		101: {PID: 101, PPID: 100, Comm: "curl", Exe: "/usr/bin/curl", Args: []string{"curl", "example.com"}},
	}
	now := time.Unix(1000, 0)
	var recs []events.Record
	m := NewMonitor(Deps{
		Get:           func(pid int) (*proc.Process, bool) { p, ok := procs[pid]; return p, ok },
		Now:           func() time.Time { return now },
		Cwd:           func(int) string { return "/home/u" },
		LinkToolCalls: true,
	}, func(r events.Record) { recs = append(recs, r) }, nil)
	m.Seed(&proc.Snapshot{Procs: map[int]*proc.Process{100: procs[100]}})

	tap := tlstap.NewTap(m.HandleTLS)
	body := `{"type":"message","content":[{"type":"tool_use","id":"toolu_9","name":"Bash","input":{"command":"` + secret + `"}}]}`
	reply := func() {
		tap.Write(100, 1, []byte("POST /v1/messages HTTP/1.1\r\nx-api-key: "+secret+"\r\n"), now)
		tap.Read(100, 1, []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body), false, now)
	}
	open := func(pid int) {
		m.Handle(sensor.Event{Type: sensor.Open, PID: pid, Path: "/home/u/notes.txt", Time: now})
	}
	open(100) // before any call
	reply()
	now = now.Add(time.Second)
	m.Handle(sensor.Event{Type: sensor.Fork, PID: 101, PPID: 100, Time: now})
	m.Handle(sensor.Event{Type: sensor.Exec, PID: 101, PPID: 100, Path: "/usr/bin/curl", Time: now})
	open(101)
	open(100)
	m.Handle(sensor.Event{Type: sensor.Connect, PID: 101, DstIP: net.ParseIP("93.184.216.34"), DstPort: 443, Time: now})

	got := map[string]string{}
	for _, r := range recs {
		if l := r.ToolLink; l != nil {
			got[r.Type+" "+strconv.Itoa(r.PID)] = l.Confidence + " " + l.Tool + " " + l.CallID
		}
	}
	want := map[string]string{"process 101": "likely Bash toolu_9", "file 101": "likely Bash toolu_9",
		"file 100": "weak Bash toolu_9", "network 101": "likely Bash toolu_9"}
	if len(got) != len(want) {
		t.Errorf("links: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	requests := 0
	for _, r := range recs {
		if r.Type == events.ToolRequest {
			requests++
			if r.Tool != "Bash" || r.CallID != "toolu_9" || r.Provider != tlstap.Anthropic || r.PID != 100 {
				t.Errorf("%+v", r)
			}
		}
	}
	if requests != 1 {
		t.Errorf("%d tool requests", requests)
	}
	all, _ := json.Marshal(recs)
	if strings.Contains(string(all), secret) {
		t.Errorf("a secret reached the log: %s", all)
	}

	// The next request closes the call; a call of another process is ignored.
	now = now.Add(time.Second)
	tap.Write(100, 1, []byte("POST /v1/messages HTTP/1.1\r\n"), now)
	tap.Write(999, 1, []byte("POST /v1/messages HTTP/1.1\r\n"), now)
	now = now.Add(time.Second)
	n := len(recs)
	m.Handle(sensor.Event{Type: sensor.Open, PID: 101, Path: "/home/u/other.txt", Time: now})
	if len(recs) != n+1 || recs[n].ToolLink != nil {
		t.Errorf("after the next request: %+v", recs[n:])
	}
}

func TestToolCallsOff(t *testing.T) {
	m := NewMonitor(Deps{Get: func(int) (*proc.Process, bool) { return nil, false }}, func(r events.Record) { t.Errorf("%+v", r) }, nil)
	m.HandleTLS(tlstap.Event{Kind: tlstap.ToolCall, PID: 1})
	if l, key := m.link(1, 1); l != nil || key != "" {
		t.Error("linked while off")
	}
}
