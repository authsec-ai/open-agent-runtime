//go:build linux

package fileguard

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/authsec-ai/open-agent-runtime/internal/execguard"
)

//go:embed bpf/fileguard.o
var object []byte

// hooks are the programs attached for good.
var hooks = []string{"BPF_file_open", "BPF_path_mknod", "BPF_path_mkdir", "BPF_path_symlink", "BPF_path_unlink",
	"BPF_path_rmdir", "BPF_path_link", "BPF_path_rename", "BPF_path_truncate", "BPF_path_chmod", "BPF_path_chown"}

// Map layouts (fileguard.c).
type agentVal struct{ Slot, Mode, Confined, Pad uint32 }

type learnerID struct {
	NsDev, NsIno uint64
	TID, Pad     uint32
}

type pidNS struct{ Dev, Ino uint64 }

type rawKey struct {
	Ident Ident
	Slot  uint32
	Pad   uint32
	Name  [MaxName + 1]byte
}

type rawRefusal struct {
	Cgroup                                uint64
	Slot, Mode, PID, Write, Denied, Whole uint32
	Comm                                  [16]byte
	Path                                  [256]byte
	Names                                 [12][64]byte
}

// Guard is the loaded check.
type Guard struct {
	c     *ebpf.Collection
	links []link.Link
	rd    *ringbuf.Reader
	out   chan Refusal

	mu    sync.Mutex
	slots map[uint32]map[Key]Rule // as in the map
	learn sync.Mutex
}

// Open loads the guard and attaches it. Nothing is checked until an agent's
// cgroup is given rules (SetAgent).
func Open() (*Guard, error) {
	if err := execguard.Available(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	_ = rlimit.RemoveMemlock()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("file guard: %w", err)
	}
	c, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("file guard: load (it needs Linux 5.17 or later): %w", err)
	}
	g := &Guard{c: c, out: make(chan Refusal, 256), slots: map[uint32]map[Key]Rule{}}
	var ns unix.Stat_t
	if unix.Stat("/proc/self/ns/pid", &ns) == nil {
		_ = c.Maps["reporter"].Put(uint32(0), pidNS{Dev: ns.Dev, Ino: ns.Ino})
	}
	for _, h := range hooks {
		l, err := link.AttachLSM(link.LSMOptions{Program: c.Programs[h]})
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("file guard: attach %s: %w", h, err)
		}
		g.links = append(g.links, l)
	}
	if g.rd, err = ringbuf.NewReader(c.Maps["refusals"]); err != nil {
		g.Close()
		return nil, fmt.Errorf("file guard: %w", err)
	}
	go g.read()
	return g, nil
}

// Close detaches the check: nothing is refused after it.
func (g *Guard) Close() error {
	var errs []error
	for _, l := range g.links {
		errs = append(errs, l.Close())
	}
	if g.rd != nil {
		_ = g.rd.Close()
	}
	g.c.Close()
	return errors.Join(errs...)
}

// Refusals delivers what the check refused or would have.
func (g *Guard) Refusals() <-chan Refusal { return g.out }

// Lost counts refusals the kernel could not report (full buffer).
func (g *Guard) Lost() uint64 {
	var n uint64
	_ = g.c.Maps["lost"].Lookup(uint32(0), &n)
	return n
}

// Identify learns how the kernel identifies files and folders: it opens them
// from one thread while the learn hook is attached. Links are followed.
// Anything else (a device, a socket) is left out, with an error.
func (g *Guard) Identify(paths []string) (map[string]Ident, map[string]error) {
	ids, errs := map[string]Ident{}, map[string]error{}
	if len(paths) == 0 {
		return ids, errs
	}
	fail := func(err error) (map[string]Ident, map[string]error) {
		for _, p := range paths {
			errs[p] = fmt.Errorf("learn: %w", err)
		}
		return ids, errs
	}
	g.learn.Lock()
	defer g.learn.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	l, err := link.AttachLSM(link.LSMOptions{Program: g.c.Programs["learn_open"]})
	if err != nil {
		return fail(err)
	}
	defer l.Close()
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &ns); err != nil {
		return fail(err)
	}
	learner, learned := g.c.Maps["learner"], g.c.Maps["learned"]
	if err := learner.Put(uint32(0), learnerID{NsDev: ns.Dev, NsIno: ns.Ino, TID: uint32(unix.Gettid())}); err != nil {
		return fail(err)
	}
	defer learner.Put(uint32(0), learnerID{})
	for _, p := range paths {
		if ids[p], err = identify(learned, p); err != nil {
			delete(ids, p)
			errs[p] = err
		}
	}
	return ids, errs
}

func identify(learned *ebpf.Map, p string) (id Ident, err error) {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return id, err
	}
	if t := st.Mode & unix.S_IFMT; t != unix.S_IFREG && t != unix.S_IFDIR {
		return id, errors.New("not a file or folder") // opening a device can do things
	}
	if err := learned.Put(uint32(0), Ident{}); err != nil {
		return id, err
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return id, err
	}
	_ = unix.Close(fd)
	if err := learned.Lookup(uint32(0), &id); err != nil || id.Ino == 0 {
		return Ident{}, errors.New("the kernel did not report the file")
	}
	return id, nil
}

func raw(slot uint32, k Key) (rawKey, error) {
	r := rawKey{Ident: k.Ident, Slot: slot}
	if len(k.Name) > MaxName {
		return r, fmt.Errorf("name too long for a rule: %s", k.Name)
	}
	copy(r.Name[:], k.Name)
	return r, nil
}

// SetRules makes a slot hold exactly these rules. New rules are in place
// before old ones go, and a rule that could not be stored is an error.
func (g *Guard) SetRules(slot uint32, rules map[Key]Rule) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := g.c.Maps["rules"]
	have := g.slots[slot]
	now := map[Key]Rule{}
	var errs []error
	for k, r := range rules {
		if have[k] != r {
			rk, err := raw(slot, k)
			if err == nil {
				err = m.Put(rk, uint32(r))
			}
			if err != nil {
				errs = append(errs, err)
				if old, ok := have[k]; ok {
					now[k] = old
				}
				continue
			}
		}
		now[k] = r
	}
	for k := range have {
		if _, ok := now[k]; !ok {
			if rk, err := raw(slot, k); err == nil {
				_ = m.Delete(rk)
			}
		}
	}
	g.slots[slot] = now
	return errors.Join(errs...)
}

// DropRules forgets a slot.
func (g *Guard) DropRules(slot uint32) {
	_ = g.SetRules(slot, nil)
	g.mu.Lock()
	delete(g.slots, slot)
	g.mu.Unlock()
}

// SetAgent checks a cgroup's file accesses by a slot's rules. confined denies
// what no rule names.
func (g *Guard) SetAgent(cgroup uint64, slot uint32, mode Mode, confined bool) error {
	v := agentVal{Slot: slot, Mode: uint32(mode)}
	if confined {
		v.Confined = 1
	}
	return g.c.Maps["agents"].Put(cgroup, v)
}

// RemoveAgent stops checking a cgroup.
func (g *Guard) RemoveAgent(cgroup uint64) { _ = g.c.Maps["agents"].Delete(cgroup) }

func (g *Guard) read() {
	defer close(g.out)
	for {
		rec, err := g.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		var r rawRefusal
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &r); err != nil {
			continue
		}
		g.out <- Refusal{Time: time.Now(), Cgroup: r.Cgroup, Slot: r.Slot, Mode: Mode(r.Mode), PID: int(r.PID),
			Write: r.Write != 0, Denied: r.Denied != 0, Comm: cstr(r.Comm[:]), Path: r.path()}
	}
}

// path is the path of an open as the daemon sees it. For other accesses it is
// the place in the file's filesystem, "..." standing for what was left out.
func (r *rawRefusal) path() string {
	if p := cstr(r.Path[:]); p != "" {
		return p
	}
	p := ""
	for i := range r.Names {
		if n := cstr(r.Names[i][:]); n != "" {
			p = "/" + n + p
		}
	}
	if r.Whole == 0 {
		p = "..." + p
	}
	return p
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
