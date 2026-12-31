package tlstap

import (
	"debug/elf"
	"encoding/binary"
	"reflect"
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

func TestSymbolOffsets(t *testing.T) {
	progs := []*elf.Prog{{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_X | elf.PF_R, Vaddr: 0x5000, Off: 0x1000, Memsz: 0x1000}}}
	fn := func(name string, value uint64, section elf.SectionIndex) elf.Symbol {
		return elf.Symbol{Name: name, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC), Value: value, Section: section}
	}
	got := defined([]elf.Symbol{fn("SSL_write", 0x5100, 1), fn("SSL_read", 0x5200, 1), fn("SSL_free", 0, elf.SHN_UNDEF), fn("main", 0x5300, 1)}, progs)
	if !reflect.DeepEqual(got, map[string]uint64{"SSL_write": 0x1100, "SSL_read": 0x1200}) {
		t.Errorf("%+v", got)
	}
	// A program that only calls them defines nothing to probe.
	if got := defined([]elf.Symbol{fn("SSL_write", 0, elf.SHN_UNDEF), fn("SSL_read", 0x5200, 1)}, progs); got != nil {
		t.Errorf("%+v", got)
	}
}

func TestRetprobeUnsafe(t *testing.T) {
	filtered, open := []byte("Name:\tx\nSeccomp:\t2\nSeccomp_filters:\t1\n"), []byte("Seccomp:\t0\n")
	for _, c := range []struct {
		arch, release string
		status        []byte
		want          bool
	}{
		{"amd64", "6.11.0-19-generic", filtered, true},
		{"amd64", "6.13.4", filtered, true},
		{"amd64", "6.13.4", open, false},
		{"amd64", "6.8.0-45-generic", filtered, false},
		{"amd64", "6.14.0", filtered, false},
		{"amd64", "nonsense", filtered, true},
		{"arm64", "6.11.0", filtered, false},
	} {
		if got := retprobeUnsafe(c.arch, c.release, c.status); got != c.want {
			t.Errorf("%s %s %q: %v", c.arch, c.release, c.status, got)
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
