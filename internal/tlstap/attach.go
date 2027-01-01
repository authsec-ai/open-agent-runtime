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

// What is read of an ELF file at most. Node, the largest program known to
// carry OpenSSL, has about 100,000 dynamic symbols.
const (
	maxHeaderTable = 4096 // program headers, and section headers
	maxSymbols     = 1 << 20
	maxNameTable   = 64 << 20
	maxNames       = 64 // places the probed names are at
	maxCode        = 16 // executable segments (a real file has one or two)
	symbolPage     = 64 << 10
)

// offsets returns the file offsets of the probed functions a 64-bit
// little-endian ELF file exports, or nil without both SSL_write and SSL_read.
//
// The file is the agent's, so it may be made to hurt whoever reads it. Package
// debug/elf copies every section's and symbol's name and decompresses
// sections, which lets a small file use all of the daemon's memory. This reads
// the tables in fixed pages and only compares names.
func offsets(f io.ReaderAt) map[string]uint64 {
	le := binary.LittleEndian
	var h [64]byte
	if _, err := f.ReadAt(h[:], 0); err != nil || string(h[:4]) != elf.ELFMAG ||
		elf.Class(h[4]) != elf.ELFCLASS64 || elf.Data(h[5]) != elf.ELFDATA2LSB {
		return nil
	}
	phoff, shoff := le.Uint64(h[32:]), le.Uint64(h[40:])
	phsize, phnum, shsize, shnum := le.Uint16(h[54:]), le.Uint16(h[56:]), le.Uint16(h[58:]), le.Uint16(h[60:])
	if phsize != 56 || shsize != 64 || phnum > maxHeaderTable || shnum > maxHeaderTable {
		return nil
	}
	progs := table(f, phoff, int(phnum)*56)
	sections := table(f, shoff, int(shnum)*64)
	if progs == nil || sections == nil {
		return nil
	}
	var code []byte // the program headers of executable segments
	for p := progs; len(p) >= 56; p = p[56:] {
		if elf.ProgType(le.Uint32(p)) == elf.PT_LOAD && elf.ProgFlag(le.Uint32(p[4:]))&elf.PF_X != 0 {
			if code = append(code, p[:56]...); len(code) > maxCode*56 {
				return nil
			}
		}
	}
	var syms, names []byte // their section headers
	for s := sections; len(s) >= 64; s = s[64:] {
		if elf.SectionType(le.Uint32(s[4:])) == elf.SHT_DYNSYM {
			if link := le.Uint32(s[40:]); link < uint32(shnum) {
				syms, names = s[:64], sections[link*64:][:64]
			}
			break
		}
	}
	// A compressed table is no table a loader reads.
	if syms == nil || (le.Uint64(syms[8:])|le.Uint64(names[8:]))&uint64(elf.SHF_COMPRESSED) != 0 || le.Uint64(syms[56:]) != 24 {
		return nil
	}
	symOff, count := le.Uint64(syms[24:]), le.Uint64(syms[32:])/24
	nameOff, nameSize := le.Uint64(names[24:]), le.Uint64(names[32:])
	if count > maxSymbols || nameSize > maxNameTable || symOff > 1<<62 || nameOff > 1<<62 {
		return nil
	}
	found := nameOffsets(f, nameOff, nameSize)
	if len(found) == 0 {
		return nil
	}
	out := map[string]uint64{}
	page := make([]byte, symbolPage/24*24)
	for done := uint64(0); done < count; {
		n := min(count-done, uint64(len(page)/24))
		if _, err := f.ReadAt(page[:n*24], int64(symOff+done*24)); err != nil {
			return nil
		}
		for s := page[:n*24]; len(s) > 0; s = s[24:] {
			name, value := uint64(le.Uint32(s)), le.Uint64(s[8:])
			if elf.ST_TYPE(s[4]) != elf.STT_FUNC || elf.SectionIndex(le.Uint16(s[6:])) == elf.SHN_UNDEF {
				continue
			}
			sym := found[name]
			if sym == "" {
				continue
			}
			for p := code; len(p) >= 56; p = p[56:] {
				off, vaddr, memsz := le.Uint64(p[8:]), le.Uint64(p[16:]), le.Uint64(p[40:])
				if value >= vaddr && value-vaddr < memsz {
					out[sym] = value - vaddr + off
					break
				}
			}
		}
		done += n
	}
	if out["SSL_write"] == 0 || out["SSL_read"] == 0 {
		return nil
	}
	return out
}

func table(f io.ReaderAt, off uint64, size int) []byte {
	b := make([]byte, size)
	if size == 0 || off > 1<<62 {
		return nil
	}
	if _, err := f.ReadAt(b, int64(off)); err != nil {
		return nil
	}
	return b
}

// nameOffsets finds where the probed functions' names are in a string table.
// One name may end another, and hostile tables repeat it, so the places are
// bounded too.
func nameOffsets(f io.ReaderAt, off, size uint64) map[uint64]string {
	const keep = 16 // longer than any name and its end
	out := map[uint64]string{}
	buf := make([]byte, symbolPage)
	for at := uint64(0); at < size; at += symbolPage - keep {
		b := buf[:min(size-at, symbolPage)]
		if _, err := f.ReadAt(b, int64(off+at)); err != nil {
			return nil
		}
		for from := 0; ; {
			i := bytes.Index(b[from:], []byte("SSL_"))
			if i < 0 {
				break
			}
			from += i
			for _, s := range symbols {
				if rest := b[from:]; len(rest) > len(s) && rest[len(s)] == 0 && string(rest[:len(s)]) == s {
					if out[at+uint64(from)] = s; len(out) > maxNames {
						return nil
					}
				}
			}
			from++
		}
	}
	return out
}

// retprobeUnsafe: on x86-64 kernels from 6.11, a return probe makes the
// process use a system call that a seccomp filter may answer by killing it,
// also a filter installed after the probe. Fixed in 6.14 and in some stable
// releases, which cannot be told apart by version, so on 6.11 to 6.13 (and on
// a version that cannot be read) nothing is probed.
func retprobeUnsafe(arch, release string) bool {
	if arch != "amd64" {
		return false
	}
	major, rest, _ := strings.Cut(release, ".")
	minor, _, _ := strings.Cut(rest, ".")
	ma, err1 := strconv.Atoi(major)
	mi, err2 := strconv.Atoi(strings.TrimRightFunc(minor, func(r rune) bool { return r < '0' || r > '9' }))
	return err1 != nil || err2 != nil || ma == 6 && mi >= 11 && mi < 14
}

// Kinds of a kernel record (enum kind in bpf/tls.c).
const (
	recWrite = 1
	recRead  = 2
	recFree  = 3
)

// threadGroup is the process a thread belongs to, from the text of
// /proc/<tid>/status (0: not there).
func threadGroup(status []byte) int {
	_, rest, _ := strings.Cut(string(status), "\nTgid:")
	line, _, _ := strings.Cut(rest, "\n")
	n, _ := strconv.Atoi(strings.TrimSpace(line))
	return n
}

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
