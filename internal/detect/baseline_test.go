package detect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var in = Instance{PID: 100, Key: "claude-code|dev", Name: "Claude Code"}

// run starts n programs that exit at once, within one window, and returns
// the detections.
func runProcs(b *Baseline, n int, now time.Time) (out []*Detection) {
	for i := 0; i < n; i++ {
		b.Started(in, 1000+i, now)
		if d := b.Exited(in, 1000+i, now.Add(time.Second)); d != nil {
			out = append(out, d)
		}
	}
	return out
}

func outside(b *Baseline, n int, now time.Time) (out []*Detection) {
	for i := 0; i < n; i++ {
		if d := b.Outside(in, fmt.Sprintf("/data/f%d", i), now); d != nil {
			out = append(out, d)
		}
	}
	return out
}

// learn gives an agent a week of 20 programs and 10 outside files a window,
// and returns the time after it.
func learn(b *Baseline) time.Time {
	now := t0
	for d := 0; d < 8; d++ {
		for w := 0; w < 6; w++ {
			now = t0.AddDate(0, 0, d).Add(time.Duration(w) * behaviourWindow)
			runProcs(b, 20, now)
			outside(b, 10, now)
			b.Credential(in, "~/.ssh/id_ed25519", now)
		}
	}
	b.Stop(in.PID)
	return now.Add(time.Hour)
}

func TestBaselineLearnsThenFlags(t *testing.T) {
	b, _ := LoadBaseline("", 0)
	// Nothing is reported while learning, whatever happens.
	if len(runProcs(b, 500, t0))+len(outside(b, 500, t0)) != 0 || b.Credential(in, "~/.netrc", t0) != nil {
		t.Fatal("reported while learning")
	}
	b, _ = LoadBaseline("", 0)
	now := learn(b)
	p := b.profiles[in.Key]
	if !p.Learnt || p.Procs != 20 || p.Files != 10 {
		t.Fatalf("profile %+v", p)
	}
	if ds := runProcs(b, procFloor, now); len(ds) != 0 {
		t.Fatalf("at the limit: %+v", ds)
	}
	ds := runProcs(b, 5, now)
	if len(ds) != 1 || ds[0].Rule != RuleBehaviourProcs || ds[0].Severity != Low {
		t.Fatalf("processes: %+v", ds)
	}
	ds = outside(b, fileFloor+5, now)
	if len(ds) != 1 || ds[0].Rule != RuleBehaviourFiles {
		t.Fatalf("files: %+v", ds)
	}
	if b.Credential(in, "~/.ssh/id_ed25519", now) != nil {
		t.Error("a known credential was reported")
	}
	d := b.Credential(in, "~/.aws/credentials", now)
	if d == nil || d.Rule != RuleBehaviourCred || d.Severity != Medium || d.Key == "" || !strings.Contains(d.Evidence[0], ".aws") {
		t.Fatalf("credential: %+v", d)
	}
	n := 0
	for i := 0; i < 50; i++ {
		if b.Credential(in, fmt.Sprintf("/p/%d/.env", i), now) != nil {
			n++
		}
	}
	if n != credPerWindow { // four more by name, then one for the rest
		t.Errorf("%d more credential reports in one window", n)
	}
}

func TestBaselineLongLivedAreNotCounted(t *testing.T) {
	b, _ := LoadBaseline("", 0)
	now := learn(b)
	for i := 0; i < 500; i++ {
		b.Started(in, i, now)
		if b.Exited(in, i, now.Add(2*time.Minute)) != nil {
			t.Fatal("long-lived programs counted")
		}
	}
}

func TestBaselineNeedsActivityAndDays(t *testing.T) {
	b, _ := LoadBaseline("", 0)
	runProcs(b, 20, t0)
	runProcs(b, 20, t0.AddDate(0, 1, 0)) // a month later: little was seen
	b.Stop(in.PID)
	if b.profiles[in.Key].Learnt {
		t.Fatal("learnt from two windows")
	}
}

func TestBaselinePoisoning(t *testing.T) {
	// One wild day while learning does not set the level.
	b, _ := LoadBaseline("", 0)
	runProcs(b, 100000/100, t0.Add(-time.Hour))
	now := learn(b)
	if p := b.profiles[in.Key]; p.Procs != 20 {
		t.Fatalf("one day moved the level to %d", p.Procs)
	}
	// Creeping up day by day, always just under the limit.
	for d := 0; d < 60; d++ {
		p := b.profiles[in.Key]
		top := limit(p.level(p.Procs, func(d day) int { return d.Procs }), procFloor)
		for w := 0; w < 3; w++ {
			runProcs(b, top, now.AddDate(0, 0, d).Add(time.Duration(w)*behaviourWindow))
		}
	}
	now = now.AddDate(0, 0, 61)
	if ds := runProcs(b, 2*overFactor*20+1, now); len(ds) != 1 {
		t.Fatalf("after creeping, the limit is over twice what was learnt: %+v", b.profiles[in.Key])
	}
	// Windows over the limit are never learnt from.
	b, _ = LoadBaseline("", 0)
	now = learn(b)
	for d := 0; d < 30; d++ {
		if len(runProcs(b, 5000, now.AddDate(0, 0, d))) != 1 {
			t.Fatalf("day %d: a flood was learnt", d)
		}
	}
	if len(runProcs(b, procFloor+1, now.AddDate(0, 0, 30))) != 1 {
		t.Fatal("after floods, the usual level rose")
	}
	// A new credential is reported on several days before it is usual.
	b, _ = LoadBaseline("", 0)
	now = learn(b)
	reports := 0
	for i := 0; i < 100; i++ {
		if b.Credential(in, "~/.aws/credentials", now.Add(time.Duration(i)*time.Minute*5)) != nil {
			reports++
		}
		b.Stop(in.PID)
	}
	if reports != 100 {
		t.Fatalf("learnt within a day: %d reports", reports)
	}
	for d := 1; d < credDays; d++ {
		if b.Credential(in, "~/.aws/credentials", now.AddDate(0, 0, d)) == nil {
			t.Fatalf("day %d: not reported", d)
		}
	}
	if b.Credential(in, "~/.aws/credentials", now.AddDate(0, 0, credDays)) != nil {
		t.Fatal("never becomes usual")
	}
}

func TestBaselineRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	b, note := LoadBaseline(path, 0)
	if note != "" {
		t.Fatalf("a missing file: %q", note)
	}
	now := learn(b)
	if err := b.Save(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || (st.Mode().Perm() != 0o600 && os.PathSeparator == '/') {
		t.Fatalf("mode %v %v", st, err)
	}
	if left, _ := filepath.Glob(path + ".tmp*"); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
	b, note = LoadBaseline(path, 0)
	if note != "" || len(runProcs(b, 200, now)) != 1 || b.Credential(in, "~/.ssh/id_ed25519", now) != nil || b.Credential(in, "~/.netrc", now) == nil {
		t.Fatalf("after a restart: %q %+v", note, b.profiles[in.Key])
	}
}

func TestBaselineCorruptFile(t *testing.T) {
	for name, content := range map[string]string{
		"garbage": "\x00\x01not json", "truncated": `{"version":1,"profiles":{"a|b":{`,
		"empty": "", "version": `{"version":9}`, "huge": strings.Repeat(" ", maxState+2),
		"wrong types": `{"version":1,"profiles":[1]}`,
	} {
		path := filepath.Join(t.TempDir(), "baseline.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		b, note := LoadBaseline(path, 0)
		if note == "" || len(b.profiles) != 0 {
			t.Errorf("%s: note %q", name, note)
		}
		if _, err := os.Stat(path + ".corrupt"); err != nil {
			t.Errorf("%s: not kept aside: %v", name, err)
		}
		runProcs(b, 3, t0)
		if err := b.Save(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Entries that are null or oversized are dropped, not crashed on.
	path := filepath.Join(t.TempDir(), "baseline.json")
	os.WriteFile(path, []byte(`{"version":1,"profiles":{"a|b":null,"c|d":{"learnt":true}}}`), 0o600)
	b, _ := LoadBaseline(path, 0)
	if len(b.profiles) != 1 {
		t.Fatalf("profiles %v", b.profiles)
	}
	b.Credential(Instance{PID: 1, Key: "c|d"}, "/x/.env", t0)
	// A directory in its place is left alone.
	dir := t.TempDir()
	if _, note := LoadBaseline(dir, 0); note == "" {
		t.Error("a directory was read")
	}
}

func TestBaselineBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	b, _ := LoadBaseline(path, 0)
	now := learn(b)
	// Many new names cannot push a learnt baseline out, or grow without end.
	for i := 0; i < 500; i++ {
		x := Instance{PID: 2000 + i, Key: fmt.Sprintf("unknown:%d|dev", i)}
		for j := 0; j < 100; j++ {
			b.Credential(x, fmt.Sprintf("/%s/%d/.env", strings.Repeat("d", 400), j), now)
		}
		b.Stop(x.PID)
	}
	if len(b.profiles) != maxProfiles || b.profiles[in.Key] == nil || len(b.profiles["unknown:499|dev"].Creds) > maxCreds {
		t.Fatalf("profiles %d", len(b.profiles))
	}
	if err := b.Save(); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Size() > maxState {
		t.Fatalf("file of %d bytes would be refused", st.Size())
	}
}

// Repeats of one new credential file must not use up the reports of others,
// and one that was not reported must not become usual.
func TestCredentialRepeatsHideNothing(t *testing.T) {
	b, _ := LoadBaseline("", time.Hour)
	in := Instance{PID: 1, Key: "a|dev", Name: "a"}
	b.window(in, t0)
	b.profiles[in.Key].Learnt = true
	for i := 0; i < 50; i++ {
		b.Credential(in, "~/.netrc", t0)
	}
	if b.Credential(in, "~/.aws/credentials", t0) == nil {
		t.Error("a second new credential file was not reported")
	}
}

// Programs that stay, or whose exit was missed, must not stop the counting.
func TestStartedDoesNotFillUp(t *testing.T) {
	b, _ := LoadBaseline("", time.Hour)
	for i := 0; i < maxStarted; i++ {
		b.Started(in, 1000+i, t0)
	}
	now := t0.Add(2 * time.Minute)
	b.Tick(now)
	b.Started(in, 9000, now)
	b.Exited(in, 9000, now.Add(time.Second))
	if b.live[in.PID].procs != 1 {
		t.Fatal("not counted")
	}
}
