//go:build linux

package tlstap

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/authsec-ai/open-agent-runtime/internal/sensor"
)

// The objects are built from bpf/tls.c by `make bpf`.
//
//go:embed bpf
var programs embed.FS

type objects struct {
	Write    *ebpf.Program `ebpf:"tls_write"`
	Read     *ebpf.Program `ebpf:"tls_read"`
	ReadEx   *ebpf.Program `ebpf:"tls_read_ex"`
	ReadDone *ebpf.Program `ebpf:"tls_read_done"`
	Free     *ebpf.Program `ebpf:"tls_free"`
	Conns    *ebpf.Map     `ebpf:"conns"`
	Reads    *ebpf.Map     `ebpf:"reads"`
	Events   *ebpf.Map     `ebpf:"tls_events"`
}

func (o *objects) close() {
	for _, c := range []interface{ Close() error }{o.Write, o.Read, o.ReadEx, o.ReadDone, o.Free, o.Conns, o.Reads, o.Events} {
		c.Close()
	}
}

// Bounds, and how often a process is looked at again: libssl is often loaded
// well after the program starts.
const (
	maxProbed  = 128 // processes
	maxFiles   = 512 // files whose symbols are remembered
	closeWait  = 5 * time.Second
	soon       = 250 * time.Millisecond
	soonFor    = 5 * time.Second
	later      = 5 * time.Second
	eventQueue = 256
)

type target struct {
	first, next time.Time
	files       map[string]bool // dev:inode already probed
	links       []io.Closer
}

// fileID is one version of a file. Its owner can set the modification time
// back, but not the change time.
type fileID struct {
	dev, ino     uint64
	size         int64
	mtime, ctime unix.Timespec
}

type tracer struct {
	objs    objects
	rd      *ringbuf.Reader
	events  chan Event
	targets chan []int
	done    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once

	mu  sync.Mutex // tap
	tap *Tap

	// Owned by the manage goroutine.
	procs map[int]*target
	cache map[fileID]map[string]uint64

	uprobe   uint32 // the kernel's event source for uprobes
	retprobe uint64 // the configuration bit of a return probe
}

// Start loads the programs. It needs the eBPF sensor: processes outside its
// tracked set are ignored in the kernel.
func Start(s sensor.Sensor) (Source, error) {
	m, ok := s.(interface{ TrackedMap() *ebpf.Map })
	if !ok {
		return nil, errors.New("reading tool calls needs the eBPF sensor")
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return nil, err
	}
	if release := unix.ByteSliceToString(u.Release[:]); retprobeUnsafe(runtime.GOARCH, release) {
		return nil, fmt.Errorf("on x86-64 kernel %s a return probe may kill a sandboxed process (fixed in 6.14)", release)
	}
	object, err := programs.ReadFile("bpf/tls_" + runtime.GOARCH + ".o")
	if err != nil {
		return nil, errors.New("this binary was built without the TLS programs (run 'make bpf', then build)")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("load TLS programs: %w", err)
	}
	source, bit, err := uprobeSource()
	if err != nil {
		return nil, err
	}
	t := &tracer{uprobe: source, retprobe: 1 << bit, events: make(chan Event, eventQueue), targets: make(chan []int, 1), done: make(chan struct{}),
		procs: map[int]*target{}, cache: map[fileID]map[string]uint64{}}
	if err := spec.LoadAndAssign(&t.objs, &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{"tracked": m.TrackedMap()}}); err != nil {
		return nil, fmt.Errorf("load TLS programs: %w", err)
	}
	if t.rd, err = ringbuf.NewReader(t.objs.Events); err != nil {
		t.objs.close()
		return nil, fmt.Errorf("TLS ring buffer: %w", err)
	}
	t.tap = NewTap(func(e Event) {
		select {
		case t.events <- e:
		default: // never hold the reader
		}
	})
	t.wg.Add(2)
	go t.read()
	go t.manage()
	return t, nil
}

func (t *tracer) Events() <-chan Event { return t.events }

// Targets never blocks: a list not yet taken is replaced.
func (t *tracer) Targets(pids []int) {
	for {
		select {
		case t.targets <- pids:
			return
		default:
		}
		select {
		case <-t.targets:
		default:
		}
	}
}

func (t *tracer) Close() {
	t.once.Do(func() {
		close(t.done)
		t.rd.Close()
		// An agent's file on a file system that never answers must not keep
		// the service from stopping; the kernel removes the probes with it.
		stopped := make(chan struct{})
		go func() { t.wg.Wait(); close(stopped) }()
		select {
		case <-stopped:
			t.objs.close()
		case <-time.After(closeWait):
		}
	})
}

func (t *tracer) read() {
	defer t.wg.Done()
	boot := sensor.BootWallTime()
	var rec ringbuf.Record
	for {
		if err := t.rd.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		r, ok := decodeRecord(rec.RawSample)
		if ok {
			at, pid := boot.Add(time.Duration(r.ts)), int(r.pid)
			t.mu.Lock()
			switch r.kind {
			case recWrite:
				if !t.tap.Write(pid, r.ssl, r.data, at) {
					// struct conn_key
					_ = t.objs.Conns.Delete(struct {
						PID, Pad uint32
						SSL      uint64
					}{PID: r.pid, SSL: r.ssl})
				}
			case recRead:
				t.tap.Read(pid, r.ssl, r.data, r.lost, at)
			case recFree:
				t.tap.Free(pid, r.ssl)
			}
			t.mu.Unlock()
		}
		// The whole sample, also what was reserved and not used.
		clear(rec.RawSample[:cap(rec.RawSample)])
	}
}

func (t *tracer) manage() {
	defer t.wg.Done()
	tick := time.NewTicker(soon)
	defer tick.Stop()
	defer func() {
		for pid := range t.procs {
			t.detach(pid)
		}
	}()
	for {
		select {
		case <-t.done:
			return
		case pids := <-t.targets:
			now := time.Now()
			for pid := range t.procs {
				if !slices.Contains(pids, pid) {
					t.detach(pid)
				}
			}
			for _, pid := range pids {
				if t.procs[pid] == nil && len(t.procs) < maxProbed && isProcess(pid) {
					t.procs[pid] = &target{first: now, next: now, files: map[string]bool{}}
				}
			}
		case now := <-tick.C:
			for pid, p := range t.procs {
				if now.Before(p.next) {
					continue
				}
				p.next = now.Add(later)
				if now.Sub(p.first) < soonFor {
					p.next = now
				}
				t.attach(pid, p)
			}
		}
	}
}

func (t *tracer) detach(pid int) {
	for _, l := range t.procs[pid].links {
		l.Close()
	}
	delete(t.procs, pid)
	t.mu.Lock()
	t.tap.Forget(pid)
	t.mu.Unlock()
}

// attach probes the libssl a process has mapped, or its own program when that
// carries OpenSSL. A failure leaves the process as it was.
func (t *tracer) attach(pid int, p *target) {
	dir := "/proc/" + strconv.Itoa(pid)
	maps, err := os.Open(dir + "/maps")
	if err != nil {
		return
	}
	libs := libraries(maps)
	maps.Close()
	paths := []string{dir + "/exe"}
	for _, l := range libs {
		// map_files is the mapped file itself, also inside a container or
		// after it was replaced.
		paths = append(paths, dir+"/map_files/"+l.rng)
	}
	for _, path := range paths {
		t.attachFile(pid, p, path)
	}
}

// attachFile opens the file once: a process may become another program at any
// moment, and what was looked at must be what is probed and remembered.
func (t *tracer) attachFile(pid int, p *target, path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return
	}
	id := fileID{uint64(st.Dev), st.Ino, st.Size, st.Mtim, st.Ctim}
	key := fmt.Sprintf("%d:%d", id.dev, id.ino)
	if p.files[key] {
		return
	}
	p.files[key] = true
	off, ok := t.cache[id]
	if !ok {
		if len(t.cache) >= maxFiles {
			clear(t.cache)
		}
		off = offsets(f)
		t.cache[id] = off
	}
	if off == nil {
		return
	}
	if links, err := t.probe(pid, f, off); err == nil {
		p.links = append(p.links, links...)
	}
}

// isProcess: pid is a running process, not one of a process's threads, which
// the sensor reports too. Probes cover all of a process's threads.
func isProcess(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	return err == nil && threadGroup(b) == pid
}

// probe attaches to one file for one process: all of it or nothing.
func (t *tracer) probe(pid int, f *os.File, off map[string]uint64) ([]io.Closer, error) {
	var out []io.Closer
	for _, p := range []struct {
		symbol string
		prog   *ebpf.Program
		ret    bool
	}{
		// Return probes first: an entry without its return is harmless.
		{"SSL_read", t.objs.ReadDone, true},
		{"SSL_read_ex", t.objs.ReadDone, true},
		{"SSL_read", t.objs.Read, false},
		{"SSL_read_ex", t.objs.ReadEx, false},
		{"SSL_free", t.objs.Free, false},
		{"SSL_write_ex", t.objs.Write, false},
		{"SSL_write", t.objs.Write, false},
	} {
		if off[p.symbol] == 0 {
			continue
		}
		l, err := t.attachProbe(pid, f, off[p.symbol], p.prog, p.ret)
		if err != nil {
			for _, l := range out {
				l.Close()
			}
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// perfProbe is a probe; closing it removes the probe.
type perfProbe int

func (p perfProbe) Close() error { return unix.Close(int(p)) }

// attachProbe does what link.Executable does in cilium/ebpf, but on an open
// file, and without that package reading the agent's file with debug/elf.
func (t *tracer) attachProbe(pid int, f *os.File, off uint64, prog *ebpf.Program, ret bool) (io.Closer, error) {
	path, err := unix.BytePtrFromString(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return nil, err
	}
	attr := unix.PerfEventAttr{Type: t.uprobe, Ext1: uint64(uintptr(unsafe.Pointer(path))), Ext2: off}
	attr.Size = uint32(unsafe.Sizeof(attr))
	if ret {
		attr.Config = t.retprobe
	}
	fd, err := unix.PerfEventOpen(&attr, pid, -1, -1, unix.PERF_FLAG_FD_CLOEXEC)
	runtime.KeepAlive(path)
	if err != nil {
		return nil, err
	}
	if err = unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, prog.FD()); err == nil {
		err = unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return perfProbe(fd), nil
}

// uprobeSource reads how this kernel names uprobes to perf_event_open.
func uprobeSource() (source uint32, retprobe uint, err error) {
	const dir = "/sys/bus/event_source/devices/uprobe"
	b, err := os.ReadFile(filepath.Join(dir, "type"))
	if err != nil {
		return 0, 0, fmt.Errorf("this kernel has no uprobes: %w", err)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("uprobe type: %w", err)
	}
	if b, err = os.ReadFile(filepath.Join(dir, "format/retprobe")); err != nil {
		return 0, 0, fmt.Errorf("this kernel has no return probes: %w", err)
	}
	bit, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(string(b)), "config:"), 10, 6)
	if err != nil {
		return 0, 0, fmt.Errorf("return probe bit: %w", err)
	}
	return uint32(n), uint(bit), nil
}
