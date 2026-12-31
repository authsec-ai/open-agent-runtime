package tlstap

// The parts of attaching that need no kernel: which files of a process hold
// OpenSSL, where its functions are, and what a kernel record says.

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"path"
	"strconv"
	"strings"
)

// The functions probed. SSL_read and SSL_write must both be there.
var symbols = []string{"SSL_write", "SSL_write_ex", "SSL_read", "SSL_read_ex", "SSL_free"}

// library is an executable mapping of libssl: its address range names it
// under /proc/<pid>/map_files.
type library struct{ rng, path string }

// libraries finds libssl in the text of /proc/<pid>/maps.
func libraries(maps io.Reader) []library {
	var out []library
	seen := map[string]bool{}
	sc := bufio.NewScanner(maps)
	for sc.Scan() {
		// address perms offset dev inode path
		f := strings.Fields(sc.Text())
		if len(f) < 6 || !strings.Contains(f[1], "x") {
			continue
		}
		p := strings.Join(f[5:], " ")
		base := path.Base(strings.TrimSuffix(p, " (deleted)"))
		// libssl.so.3, libssl.so.1.1, and the hashed names Python wheels
		// bundle (libssl-1a2b3c4d.so.3).
		if !strings.HasPrefix(base, "libssl.so") && !(strings.HasPrefix(base, "libssl-") && strings.Contains(base, ".so")) {
			continue
		}
		key := f[3] + " " + f[4]
		if !seen[key] {
			seen[key] = true
			out = append(out, library{rng: f[0], path: p})
		}
	}
	return out
}

// offsets returns the file offsets of the probed functions an ELF file
// defines, or nil without both SSL_write and SSL_read.
func offsets(f *elf.File) map[string]uint64 {
	dyn, _ := f.DynamicSymbols()
	out := defined(dyn, f.Progs)
	if out == nil {
		// Programs that carry OpenSSL inside may list it only here.
		all, _ := f.Symbols()
		out = defined(all, f.Progs)
	}
	return out
}

func defined(syms []elf.Symbol, progs []*elf.Prog) map[string]uint64 {
	out := map[string]uint64{}
	for _, s := range syms {
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Section == elf.SHN_UNDEF || !contains(symbols, s.Name) {
			continue
		}
		for _, p := range progs {
			if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && s.Value >= p.Vaddr && s.Value < p.Vaddr+p.Memsz {
				out[s.Name] = s.Value - p.Vaddr + p.Off
				break
			}
		}
	}
	if out["SSL_write"] == 0 || out["SSL_read"] == 0 {
		return nil
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// retprobeUnsafe: on x86-64 kernels from 6.11, a return probe makes the
// process use a system call that its own seccomp filter may answer by killing
// it. Fixed in 6.14 (and in some stable releases, which cannot be told apart
// by version). Such a process is not probed.
func retprobeUnsafe(arch, release string, status []byte) bool {
	if arch != "amd64" {
		return false
	}
	major, rest, _ := strings.Cut(release, ".")
	minor, _, _ := strings.Cut(rest, ".")
	ma, err1 := strconv.Atoi(major)
	mi, err2 := strconv.Atoi(strings.TrimRightFunc(minor, func(r rune) bool { return r < '0' || r > '9' }))
	if err1 == nil && err2 == nil && (ma != 6 || mi < 11 || mi >= 14) {
		return false
	}
	for _, line := range bytes.Split(status, []byte("\n")) {
		if v, ok := bytes.CutPrefix(line, []byte("Seccomp:")); ok {
			return string(bytes.TrimSpace(v)) != "0"
		}
	}
	return false
}

// Kinds of a kernel record (enum kind in bpf/tls.c).
const (
	recWrite = 1
	recRead  = 2
	recFree  = 3
)

const headerSize = 32 // struct header in bpf/tls.c

type record struct {
	kind, pid uint32
	ssl, ts   uint64
	lost      bool
	data      []byte // within the sample
}

func decodeRecord(b []byte) (record, bool) {
	if len(b) < headerSize {
		return record{}, false
	}
	le := binary.LittleEndian
	r := record{kind: le.Uint32(b), pid: le.Uint32(b[4:]), ssl: le.Uint64(b[8:]), ts: le.Uint64(b[16:]), lost: le.Uint32(b[28:]) != 0}
	n := le.Uint32(b[24:])
	if uint64(n) > uint64(len(b)-headerSize) {
		return record{}, false
	}
	r.data = b[headerSize : headerSize+int(n)]
	return r, true
}
