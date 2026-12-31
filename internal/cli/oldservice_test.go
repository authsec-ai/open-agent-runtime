package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const oldUnit = `[Service]
ExecStart=/usr/local/bin/authsec-cli daemon run --log /var/lib/authsec/events.jsonl --policies /etc/authsec/policies --siem "webhook+https://h/p?a=1&b=$$X%%" --quarantine-threats
EnvironmentFile=-/etc/authsec/siem.env
`

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOldServiceKeepsItsOptions(t *testing.T) {
	dir := t.TempDir()
	if s, err := findOldService(dir); s != nil || err != nil {
		t.Fatalf("no old unit: %v %v", s, err)
	}
	path := filepath.Join(dir, oldUnitName)
	writeFile(t, path, oldUnit)
	s, err := findOldService(dir)
	if err != nil || !s.parsed || s.logPath != "/var/lib/authsec/events.jsonl" {
		t.Fatalf("%+v %v", s, err)
	}
	// The options are already quoted for systemd: they go over unchanged.
	u := unit(installPath, s.logPath, s.tail)
	if !strings.Contains(u, `ExecStart=/usr/local/bin/open-agent-runtime daemon run --log /var/lib/authsec/events.jsonl --policies /etc/authsec/policies --siem "webhook+https://h/p?a=1&b=$$X%%" --quarantine-threats`+"\n") {
		t.Errorf("unit:\n%s", u)
	}
	writeFile(t, path, strings.Replace(oldUnit, " --siem", "-elsewhere --siem", 1))
	if s, err = findOldService(dir); err != nil || s == nil || s.parsed {
		t.Errorf("a unit changed by hand: %+v %v", s, err)
	}
}

func TestOldServiceIsReplaced(t *testing.T) {
	for _, broken := range []bool{false, true} {
		dir, keep := t.TempDir(), t.TempDir()
		path, unitFile := filepath.Join(dir, oldUnitName), filepath.Join(dir, unitName)
		writeFile(t, path, oldUnit)
		writeFile(t, unitFile, "new")
		var calls []string
		var out bytes.Buffer
		s, _ := findOldService(dir)
		err := s.replace(&out, keep, func(args ...string) error {
			c := strings.Join(args, " ")
			calls = append(calls, c)
			if broken && c == "restart "+unitName {
				return errors.New("did not start")
			}
			return nil
		})
		_, oldThere := os.Stat(path)
		_, newThere := os.Stat(unitFile)
		got := strings.Join(calls, "; ")
		// One daemon at a time: the old one stops before the new one starts.
		if want := "disable --now " + oldUnitName + "; daemon-reload; enable " + unitName + "; restart " + unitName; !strings.HasPrefix(got, want) {
			t.Errorf("broken=%v: calls %s", broken, got)
		}
		if !broken {
			if err != nil || oldThere == nil || newThere != nil || !strings.Contains(out.String(), "replaced "+oldUnitName) {
				t.Errorf("err %v, old unit %v, new unit %v, output %q", err, oldThere, newThere, out.String())
			}
			if b, _ := os.ReadFile(filepath.Join(keep, oldUnitName+".old")); string(b) != oldUnit {
				t.Errorf("the old unit was not kept: %q", b)
			}
			continue
		}
		// The machine is not left without a daemon.
		if err == nil || !strings.Contains(err.Error(), oldUnitName+" runs again") || oldThere != nil || newThere == nil || !strings.HasSuffix(got, "enable --now "+oldUnitName) {
			t.Errorf("err %v, old unit %v, new unit %v, calls %s", err, oldThere, newThere, got)
		}
	}
}

// 'enable --now' leaves a running service as it is, with its old options.
func TestInstallRestartsTheService(t *testing.T) {
	var calls []string
	if err := startService(func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(calls, "; "), "daemon-reload; enable "+unitName+"; restart "+unitName; got != want {
		t.Errorf("calls %q, want %q", got, want)
	}
}

func TestOldCommandBecomesALink(t *testing.T) {
	dir := t.TempDir()
	old, bin := filepath.Join(dir, "authsec-cli"), filepath.Join(dir, "open-agent-runtime")
	writeFile(t, bin, "new")
	if err := linkOldCommand(old, bin); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(old); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a link was made where the old command was never installed: %v", err)
	}
	writeFile(t, old, "old")
	for range 2 { // a second time it is a link already
		if err := linkOldCommand(old, bin); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(old); err != nil || string(b) != "new" {
			t.Errorf("%q %v", b, err)
		}
	}
}
