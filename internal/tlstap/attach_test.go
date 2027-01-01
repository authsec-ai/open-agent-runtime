package tlstap

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestLibraries(t *testing.T) {
	maps := `7f00-7f01 r--p 00000000 08:01 11 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f01-7f02 r-xp 00001000 08:01 11 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f02-7f03 r-xp 00002000 08:01 11 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f03-7f04 r-xp 00000000 08:01 12 /venv/x.libs/libssl-1a2b.so.3 (deleted)
7f04-7f05 r-xp 00000000 08:01 13 /opt/my dir/libssl.so.1.1
7f05-7f06 r-xp 00000000 08:01 14 /usr/lib/libcrypto.so.3
7f06-7f07 r-xp 00000000 08:01 15 /usr/lib/libssl3.so
7f07-7f08 r-xp 00000000 00:00 0
`
	want := []library{{"7f01-7f02", "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
		{"7f03-7f04", "/venv/x.libs/libssl-1a2b.so.3 (deleted)"}, {"7f04-7f05", "/opt/my dir/libssl.so.1.1"}}
	if got := libraries(strings.NewReader(maps)); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

type testSym struct {
	name    string
	value   uint64
	section elf.SectionIndex
}

// testELF is a 64-bit ELF file with one executable segment and the dynamic
// symbols syms, whose names follow pad in the string table.
func testELF(pad string, syms []testSym) []byte {
	le := binary.LittleEndian
	names, table := []byte("\x00"+pad), make([]byte, 24)
	for _, s := range syms {
		b := make([]byte, 24)
		le.PutUint32(b, uint32(len(names)))
		b[4] = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)
		le.PutUint16(b[6:], uint16(s.section))
		le.PutUint64(b[8:], s.value)
		names, table = append(append(names, s.name...), 0), append(table, b...)
	}
	h := make([]byte, 64+56+3*64)
	copy(h, elf.ELFMAG+"\x02\x01\x01")
	le.PutUint64(h[32:], 64)
	le.PutUint64(h[40:], 64+56)
	le.PutUint16(h[54:], 56)
	le.PutUint16(h[56:], 1)
	le.PutUint16(h[58:], 64)
	le.PutUint16(h[60:], 3)
	p := h[64:]
	le.PutUint32(p, uint32(elf.PT_LOAD))
	le.PutUint32(p[4:], uint32(elf.PF_R|elf.PF_X))
	le.PutUint64(p[8:], 0x1000)
	le.PutUint64(p[16:], 0x5000)
	le.PutUint64(p[40:], 0x1000)
	dynsym, dynstr := h[64+56+64:], h[64+56+128:]
	le.PutUint32(dynsym[4:], uint32(elf.SHT_DYNSYM))
	le.PutUint64(dynsym[24:], uint64(len(h)))
	le.PutUint64(dynsym[32:], uint64(len(table)))
	le.PutUint32(dynsym[40:], 2)
	le.PutUint64(dynsym[56:], 24)
	le.PutUint32(dynstr[4:], uint32(elf.SHT_STRTAB))
	le.PutUint64(dynstr[24:], uint64(len(h)+len(table)))
	le.PutUint64(dynstr[32:], uint64(len(names)))
	return append(append(h, table...), names...)
}

func TestSymbolOffsets(t *testing.T) {
	good := []testSym{{"SSL_write", 0x5100, 1}, {"main", 0x5300, 1}, {"SSL_read", 0x5200, 1}, {"SSL_free", 0, elf.SHN_UNDEF}, {"SSL_read_ex", 0x9000, 1}}
	want := map[string]uint64{"SSL_write": 0x1100, "SSL_read": 0x1200}
	// Names anywhere in the table, also across the pages it is read in.
	for _, pad := range []int{0, 100, symbolPage - 30, symbolPage - 20, symbolPage - 16, symbolPage - 10, symbolPage - 1, symbolPage, 3*symbolPage - 50} {
		if got := offsets(bytes.NewReader(testELF(strings.Repeat("x", pad), good))); !reflect.DeepEqual(got, want) {
			t.Errorf("pad %d: %+v", pad, got)
		}
	}
	// A program that only calls them defines nothing to probe.
	if got := offsets(bytes.NewReader(testELF("", []testSym{{"SSL_write", 0, elf.SHN_UNDEF}, {"SSL_read", 0x5200, 1}}))); got != nil {
		t.Errorf("%+v", got)
	}
	// Broken files: cut anywhere, or with any one byte of the headers changed.
	whole := testELF("", good)
	for n := range whole {
		offsets(bytes.NewReader(whole[:n]))
	}
	for i := 0; i < 64+56+3*64; i++ {
		for _, v := range []byte{0, 1, 0x7f, 0xff} {
			b := bytes.Clone(whole)
			b[i] = v
			offsets(bytes.NewReader(b))
		}
	}
}

// Allocated while f runs.
func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// 2000 symbols that all have one long name: debug/elf copies it 2000 times.
func TestHostileELFUsesLittleMemory(t *testing.T) {
	syms := make([]testSym, 2000)
	for i := range syms {
		syms[i] = testSym{"SSL_write", 0x5100, 1}
	}
	b := testELF(strings.Repeat("x", 100_000), syms)
	le := binary.LittleEndian
	for i := 0; i < len(syms); i++ {
		le.PutUint32(b[64+56+3*64+24+i*24:], 1)
	}
	if n := allocated(func() { offsets(bytes.NewReader(b)) }); n > 1<<20 {
		t.Errorf("%d bytes allocated", n)
	}
}

// A file with more executable segments than any real one is refused, so that
// looking up each of its symbols stays quick.
func TestManySegments(t *testing.T) {
	le := binary.LittleEndian
	for n, want := range map[int]bool{1: true, maxCode: true, maxCode + 1: false, maxHeaderTable: false} {
		b := testELF("", []testSym{{"SSL_write", 0x5100, 1}, {"SSL_read", 0x5200, 1}})
		p := append([]byte{}, b[64:64+56]...)
		le.PutUint64(b[32:], uint64(len(b)))
		le.PutUint16(b[56:], uint16(n))
		if got := offsets(bytes.NewReader(append(b, bytes.Repeat(p, n)...))) != nil; got != want {
			t.Errorf("%d segments: %v", n, got)
		}
	}
}

func TestThreadGroup(t *testing.T) {
	if n := threadGroup([]byte("Name:\tnode\nUmask:\t0022\nState:\tS\nTgid:\t41\nNgid:\t0\nPid:\t42\n")); n != 41 {
		t.Error(n)
	}
	if n := threadGroup(nil); n != 0 {
		t.Error(n)
	}
}

func TestRetprobeUnsafe(t *testing.T) {
	for _, c := range []struct {
		arch, release string
		want          bool
	}{
		{"amd64", "6.11.0-19-generic", true},
		{"amd64", "6.13.4", true},
		{"amd64", "6.8.0-45-generic", false},
		{"amd64", "6.14.0", false},
		{"amd64", "5.15.0", false},
		{"amd64", "nonsense", true},
		{"arm64", "6.11.0", false},
	} {
		if got := retprobeUnsafe(c.arch, c.release); got != c.want {
			t.Errorf("%s %s: %v", c.arch, c.release, got)
		}
	}
}

func TestDecodeRecord(t *testing.T) {
	le := binary.LittleEndian
	b := make([]byte, headerSize+1024)
	le.PutUint32(b, recRead)
	le.PutUint32(b[4:], 42)
	le.PutUint64(b[8:], 7)
	le.PutUint64(b[16:], 9)
	le.PutUint32(b[24:], 3)
	le.PutUint32(b[28:], 1)
	copy(b[headerSize:], "abcdef")
	r, ok := decodeRecord(b)
	if !ok || r.kind != recRead || r.pid != 42 || r.ssl != 7 || r.ts != 9 || !r.lost || string(r.data) != "abc" {
		t.Errorf("%+v %v", r, ok)
	}
	le.PutUint32(b[24:], 1<<31)
	if _, ok := decodeRecord(b); ok {
		t.Error("a length past the record was taken")
	}
	if _, ok := decodeRecord(b[:10]); ok {
		t.Error("a short record was taken")
	}
}
