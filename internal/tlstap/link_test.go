package tlstap

import (
	"reflect"
	"testing"
	"time"

	"github.com/authsec-ai/open-agent-runtime/internal/events"
)

func TestLinker(t *testing.T) {
	sec := func(n int) time.Time { return at.Add(time.Duration(n) * time.Second) }
	bash, read := Call{Anthropic, "Bash", "t1"}, Call{Anthropic, "Read", "t2"}
	l := NewLinker()
	if l.Match(10, 10, sec(0)) != nil {
		t.Fatal("linked with no call")
	}
	l.Started(11, sec(-5))
	l.Call(10, 10, bash, sec(0))
	l.Started(12, sec(1))
	want := func(name string, got *events.ToolLink, confidence, id string) {
		t.Helper()
		switch {
		case confidence == "" && got == nil:
		case got == nil || got.Confidence != confidence || got.CallID != id:
			t.Errorf("%s: %+v, want %s %s", name, got, confidence, id)
		}
	}
	want("new process", l.Match(10, 12, sec(2)), Likely, "t1")
	want("the agent itself", l.Match(10, 10, sec(2)), Weak, "t1")
	want("an older process", l.Match(10, 11, sec(2)), Weak, "t1")
	want("another agent", l.Match(20, 12, sec(2)), "", "")
	want("before the call", l.Match(10, 12, sec(-1)), "", "")

	l.Call(10, 10, read, sec(3))
	got := l.Match(10, 12, sec(4))
	if !reflect.DeepEqual(got, &events.ToolLink{Confidence: Ambiguous, Candidates: []string{"Bash t1", "Read t2"}}) {
		t.Errorf("two open calls: %+v", got)
	}
	// Another process's request leaves them open; the caller's closes them.
	l.Request(10, 99, sec(5))
	want("other request", l.Match(10, 12, sec(6)), Ambiguous, "")
	l.Request(10, 10, sec(7))
	want("after the next request", l.Match(10, 12, sec(8)), "", "")
	want("late event of before it", l.Match(10, 12, sec(6)), Ambiguous, "")

	l.Call(10, 10, bash, sec(20))
	want("window end", l.Match(10, 12, sec(20).Add(MaxWindow)), "", "")
	l.Call(10, 10, bash, sec(500))
	l.Forget(10)
	want("forgotten", l.Match(10, 12, sec(501)), "", "")

	// Dropped calls never make the one that is left look like the only one.
	for range maxOpen + 1 {
		l.Call(30, 30, bash, sec(600))
	}
	l.Request(30, 30, sec(601))
	l.Call(30, 30, read, sec(602))
	want("after a drop", l.Match(30, 31, sec(603)), Ambiguous, "")
}
