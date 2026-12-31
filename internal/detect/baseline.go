package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// The behaviour baseline: per agent and user, what is normal is learnt for a
// while, then clear deviations are reported. It reports only.
//
// Against slow poisoning: the level is the median of daily peaks, so one
// wild day does not move it; after learning it may rise to at most twice
// what was learnt; a window over the limit is never learnt from; and a
// credential file first used after learning is learnt only when it has been
// reported on credDays different days.
const (
	DefaultLearning = 7 * 24 * time.Hour

	behaviourWindow = 10 * time.Minute
	learnWindows    = 36 // active windows (6 hours) needed to finish learning
	learnDays       = 3  // on at least this many days
	overFactor      = 3  // a window over overFactor x normal is a deviation
	procFloor       = 60 // and over this many short-lived programs
	fileFloor       = 40 // or files outside the project
	credDays        = 3
	credPerWindow   = 5

	maxProfiles = 64
	maxDays     = 14
	maxCreds    = 64
	maxPath     = 256
	maxFiles    = 1000 // distinct files counted in one window
	maxStarted  = 1024
	maxState    = 4 << 20
	staleAfter  = 90 * 24 * time.Hour
)

// Baseline is not safe for concurrent use.
type Baseline struct {
	learning time.Duration
	path     string // "": not kept
	profiles map[string]*profile
	live     map[int]*window // agent top pid
	dirty    bool
}

type profile struct {
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Windows int       `json:"windows"`
	Learnt  bool      `json:"learnt"`
	// Procs and Files are the levels when learning ended.
	Procs int   `json:"procs"`
	Files int   `json:"files"`
	Days  []day `json:"days"`
	// Creds: credential files in use, with when each was last used.
	Creds map[string]time.Time `json:"creds"`
	// Pending: new ones, with the days each was reported on.
	Pending map[string][]string `json:"pending"`
}

// day holds a day's busiest window.
type day struct {
	Day   string `json:"day"`
	Procs int    `json:"procs"`
	Files int    `json:"files"`
}

type window struct {
	key       string
	start     time.Time
	procs     int
	files     map[string]bool
	overProcs bool
	overFiles bool
	creds     map[string]bool   // new credential files reported
	started   map[int]time.Time // pid -> when it was started
}

type stateFile struct {
	Version  int                 `json:"version"`
	Profiles map[string]*profile `json:"profiles"`
}

// Instance names a running agent for the baseline.
type Instance struct {
	PID  int    // its top process
	Key  string // agent id and user
	Name string
}

// LoadBaseline reads the baseline at path ("": kept in memory only). A
// missing file starts a new one. A file that cannot be used is moved aside
// and a new one started; the note says so.
func LoadBaseline(path string, learning time.Duration) (b *Baseline, note string) {
	if learning <= 0 {
		learning = DefaultLearning
	}
	b = &Baseline{learning: learning, path: path, profiles: map[string]*profile{}, live: map[int]*window{}}
	if path == "" {
		return b, ""
	}
	err := b.read()
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return b, ""
	}
	b.profiles = map[string]*profile{}
	note = "behaviour baseline " + path + " cannot be used, learning starts again: " + err.Error()
	if st, e := os.Lstat(path); e == nil && st.Mode().IsRegular() {
		if os.Rename(path, path+".corrupt") == nil {
			note += " (kept as " + path + ".corrupt)"
		}
	}
	return b, note
}

func (b *Baseline) read() error {
	st, err := os.Lstat(b.path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	f, err := os.Open(b.path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil {
		return err
	}
	if len(data) > maxState {
		return errors.New("too large")
	}
	var s stateFile
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s.Version != 1 {
		return fmt.Errorf("unknown version %d", s.Version)
	}
	for k, p := range s.Profiles {
		if p == nil || len(b.profiles) >= maxProfiles || len(p.Creds) > maxCreds || len(p.Pending) > maxCreds || len(p.Days) > maxDays {
			continue
		}
		if p.Creds == nil {
			p.Creds = map[string]time.Time{}
		}
		if p.Pending == nil {
			p.Pending = map[string][]string{}
		}
		b.profiles[k] = p
	}
	return nil
}

// Save writes the baseline, if it changed, to a temporary file that then
// replaces the old one. Mode 0600: it names credential files.
func (b *Baseline) Save() error {
	if b.path == "" || !b.dirty {
		return nil
	}
	data, err := json.Marshal(stateFile{Version: 1, Profiles: b.profiles})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(b.path), filepath.Base(b.path)+".tmp*") // 0600
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), b.path)
	}
	if err != nil {
		os.Remove(f.Name())
		return err
	}
	b.dirty = false
	return nil
}

// Started records that an agent started a program.
func (b *Baseline) Started(in Instance, pid int, now time.Time) {
	w := b.window(in, now)
	if w != nil && len(w.started) < maxStarted {
		w.started[pid] = now
	}
}

// Exited counts a program that ran for a short time, and reports an agent
// running far more of them than it usually does.
func (b *Baseline) Exited(in Instance, pid int, now time.Time) *Detection {
	old := b.live[in.PID]
	if old == nil {
		return nil
	}
	at, ok := old.started[pid]
	if !ok {
		return nil
	}
	delete(old.started, pid)
	if now.Sub(at) >= shortLived {
		return nil
	}
	w := b.window(in, now)
	if w == nil {
		return nil
	}
	w.procs++
	p := b.profiles[w.key]
	normal := p.level(p.Procs, func(d day) int { return d.Procs })
	if !p.Learnt || w.overProcs || w.procs <= limit(normal, procFloor) {
		return nil
	}
	w.overProcs = true
	return &Detection{Rule: RuleBehaviourProcs, Severity: Low, PID: in.PID,
		Title: in.Name + " is starting far more programs than usual",
		Evidence: []string{fmt.Sprintf("over %d short-lived programs within %s", limit(normal, procFloor), behaviourWindow),
			fmt.Sprintf("usual busiest: %d", normal)}}
}

// Outside counts a file opened outside the agent's project.
func (b *Baseline) Outside(in Instance, path string, now time.Time) *Detection {
	w := b.window(in, now)
	if w == nil || w.files[path] || len(w.files) >= maxFiles {
		return nil
	}
	w.files[path] = true
	p := b.profiles[w.key]
	normal := p.level(p.Files, func(d day) int { return d.Files })
	if !p.Learnt || w.overFiles || len(w.files) <= limit(normal, fileFloor) {
		return nil
	}
	w.overFiles = true
	return &Detection{Rule: RuleBehaviourFiles, Severity: Low, PID: in.PID,
		Title: in.Name + " is opening far more files outside its project than usual",
		Evidence: []string{fmt.Sprintf("over %d files outside the project within %s", limit(normal, fileFloor), behaviourWindow),
			fmt.Sprintf("usual busiest: %d", normal), "latest: " + clip(path)}}
}

// Credential records a credential file the agent opened, and reports one it
// has not used before.
func (b *Baseline) Credential(in Instance, path string, now time.Time) *Detection {
	w := b.window(in, now)
	if w == nil {
		return nil
	}
	path = clip(path)
	p := b.profiles[w.key]
	if last, ok := p.Creds[path]; ok {
		if now.Sub(last) > time.Hour {
			p.Creds[path], b.dirty = now, true
		}
		return nil
	}
	if !p.Learnt {
		if len(p.Creds) < maxCreds {
			p.Creds[path], b.dirty = now, true
		}
		return nil
	}
	if w.creds[path] || len(w.creds) > credPerWindow {
		return nil
	}
	w.creds[path] = true
	if len(w.creds) > credPerWindow {
		// Not named one by one, so not on the way to being usual either.
		return &Detection{Rule: RuleBehaviourCred, Severity: Medium, PID: in.PID, Key: "more",
			Title:    in.Name + " used many credential files it has not used before",
			Evidence: []string{fmt.Sprintf("over %d within %s", credPerWindow, behaviourWindow), "latest: " + path}}
	}
	today := now.UTC().Format(time.DateOnly)
	days := p.Pending[path]
	if !slices.Contains(days, today) {
		if days == nil && len(p.Pending) >= maxCreds {
			clear(p.Pending) // they start over, and are reported again
		}
		days = append(days, today)
		p.Pending[path], b.dirty = days, true
	}
	if len(days) > credDays {
		delete(p.Pending, path)
		if len(p.Creds) >= maxCreds {
			delete(p.Creds, oldestCred(p.Creds))
		}
		p.Creds[path], b.dirty = now, true
		return nil
	}
	return &Detection{Rule: RuleBehaviourCred, Severity: Medium, PID: in.PID, Key: path,
		Title:    in.Name + " used a credential file it has not used before",
		Evidence: []string{"opened or tried to open " + path}}
}

// Stop closes an exited agent's window.
func (b *Baseline) Stop(pid int) {
	if w := b.live[pid]; w != nil {
		b.close(w)
		delete(b.live, pid)
	}
}

// Tick closes the windows that are over.
func (b *Baseline) Tick(now time.Time) {
	for _, w := range b.live {
		// Long-lived ones, and any whose exit was missed, must not fill it.
		for pid, at := range w.started {
			if now.Sub(at) >= shortLived {
				delete(w.started, pid)
			}
		}
		if now.Sub(w.start) >= behaviourWindow {
			b.close(w)
			b.reset(w, now)
		}
	}
}

// Flush closes every window, before the last Save.
func (b *Baseline) Flush() {
	for pid := range b.live {
		b.Stop(pid)
	}
}

func (b *Baseline) window(in Instance, now time.Time) *window {
	w := b.live[in.PID]
	if w != nil && w.key != in.Key {
		b.Stop(in.PID)
		w = nil
	}
	if w != nil && now.Sub(w.start) >= behaviourWindow {
		b.close(w)
		b.reset(w, now)
	}
	if b.profiles[in.Key] == nil && !b.add(in.Key, now) {
		return nil
	}
	if w == nil {
		w = &window{key: in.Key, started: map[int]time.Time{}}
		b.reset(w, now)
		b.live[in.PID] = w
	}
	b.profiles[in.Key].Last = now
	return w
}

func (b *Baseline) reset(w *window, now time.Time) {
	w.start, w.procs, w.files, w.overProcs, w.overFiles, w.creds = now, 0, map[string]bool{}, false, false, map[string]bool{}
}

// add makes room for a new profile. Learnt ones still in use are never
// dropped, so that new names cannot push an agent's baseline out.
func (b *Baseline) add(key string, now time.Time) bool {
	if len(b.profiles) >= maxProfiles {
		drop, at := "", time.Time{}
		for k, p := range b.profiles {
			if (!p.Learnt || now.Sub(p.Last) > staleAfter) && (drop == "" || p.Last.Before(at)) {
				drop, at = k, p.Last
			}
		}
		if drop == "" {
			return false
		}
		delete(b.profiles, drop)
	}
	b.profiles[key] = &profile{First: now, Last: now, Creds: map[string]time.Time{}, Pending: map[string][]string{}}
	b.dirty = true
	return true
}

// close learns from a window.
func (b *Baseline) close(w *window) {
	p := b.profiles[w.key]
	if p == nil || (w.procs == 0 && len(w.files) == 0) {
		return
	}
	today := w.start.UTC().Format(time.DateOnly)
	if len(p.Days) == 0 || p.Days[len(p.Days)-1].Day != today {
		p.Days = append(p.Days, day{Day: today})
		if len(p.Days) > maxDays {
			p.Days = p.Days[1:]
		}
	}
	d := &p.Days[len(p.Days)-1]
	if !w.overProcs {
		d.Procs = max(d.Procs, w.procs)
	}
	if !w.overFiles {
		d.Files = max(d.Files, len(w.files))
	}
	b.dirty = true
	if p.Learnt {
		return
	}
	p.Windows++
	if w.start.Sub(p.First) >= b.learning && p.Windows >= learnWindows && len(p.Days) >= learnDays {
		p.Procs = median(p.Days, func(d day) int { return d.Procs })
		p.Files = median(p.Days, func(d day) int { return d.Files })
		p.Learnt = true
	}
}

// level is what is normal now: the recent median, never under what was
// learnt nor over twice that.
func (p *profile) level(learnt int, of func(day) int) int {
	return min(max(median(p.Days, of), learnt), 2*learnt)
}

func limit(normal, floor int) int { return max(overFactor*normal, floor) }

func median(days []day, of func(day) int) int {
	if len(days) == 0 {
		return 0
	}
	v := make([]int, len(days))
	for i, d := range days {
		v[i] = of(d)
	}
	slices.Sort(v)
	return v[len(v)/2]
}

func oldestCred(m map[string]time.Time) string {
	key, at := "", time.Time{}
	for k, t := range m {
		if key == "" || t.Before(at) {
			key, at = k, t
		}
	}
	return key
}

func clip(s string) string {
	if len(s) > maxPath {
		return s[:maxPath]
	}
	return s
}
