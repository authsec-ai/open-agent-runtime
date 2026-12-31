//go:build linux

package tlstap

import (
	"bytes"
	"debug/elf"
	"embed"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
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
	maxProbed  = 128     // processes
	maxFiles   = 512     // files whose symbols are remembered
	maxELF     = 1 << 28 // larger files are not read
	soon       = 250 * time.Millisecond
	soonFor    = 5 * time.Second
	later      = 5 * time.Second
	eventQueue = 256
)

type target struct {
	first, next time.Time
	files       map[string]bool // dev:inode already probed
	links       []link.Link
}

type fileID struct {
	dev, ino uint64
	size     int64
	mtime    int64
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
	t := &tracer{events: make(chan Event, eventQueue), targets: make(chan []int, 1), done: make(chan struct{}),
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
		t.wg.Wait()
		t.objs.close()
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
				if t.procs[pid] == nil && len(t.procs) < maxProbed {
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
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		id := fileID{uint64(sys.Dev), sys.Ino, st.Size(), st.ModTime().UnixNano()}
		key := fmt.Sprintf("%d:%d", id.dev, id.ino)
		if p.files[key] {
			continue
		}
		off := t.symbols(path, id)
		if off == nil {
			p.files[key] = true
			continue
		}
		p.files[key] = true
		links, err := t.probe(pid, path, off)
		if err != nil {
			continue
		}
		p.links = append(p.links, links...)
	}
}

func (t *tracer) symbols(path string, id fileID) (out map[string]uint64) {
	if v, ok := t.cache[id]; ok {
		return v
	}
	if len(t.cache) >= maxFiles {
		clear(t.cache)
	}
	// The file is the agent's: a broken one must not stop the daemon.
	defer func() {
		if recover() != nil {
			out = nil
		}
		t.cache[id] = out
	}()
	if id.size > maxELF {
		return nil
	}
	f, err := elf.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	return offsets(f)
}

// probe attaches to one file for one process: all of it or nothing.
func (t *tracer) probe(pid int, path string, off map[string]uint64) ([]link.Link, error) {
	ex, err := link.OpenExecutable(path)
	if err != nil {
		return nil, err
	}
	var out []link.Link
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
		attach := ex.Uprobe
		if p.ret {
			attach = ex.Uretprobe
		}
		l, err := attach(p.symbol, p.prog, &link.UprobeOptions{Address: off[p.symbol], PID: pid})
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
