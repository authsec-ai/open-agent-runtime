package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// Before v0.2.0 this program was authsec-cli, the "AuthSec Agent Kit". A
// machine set up then has a service, a command and a Claude Code hook under
// that name; installing the service moves them over. The folders
// (/etc/authsec, /var/lib/authsec, /run/authsec) did not change, so policies,
// the event log and the console connection stay where they are.
const (
	oldUnitName    = "authsec-agent-kit.service"
	oldInstallPath = "/usr/local/bin/authsec-cli"
)

// oldService is an installed authsec-agent-kit.service.
type oldService struct {
	path    string
	parsed  bool   // logPath and tail were read from it
	logPath string // --log
	tail    string // its options after --policies, already quoted for systemd
}

var oldExecStart = regexp.MustCompile(`(?m)^ExecStart=\S+ daemon run --log (\S+) --policies /etc/authsec/policies(| .*)$`)

// findOldService reads the old unit in dir, nil when there is none.
func findOldService(dir string) (*oldService, error) {
	s := &oldService{path: filepath.Join(dir, oldUnitName)}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if m := oldExecStart.FindSubmatch(b); m != nil {
		s.parsed, s.logPath, s.tail = true, string(m[1]), string(m[2])
	}
	return s, nil
}

// replace stops the old service and starts the new one, whose unit is already
// written. Only one daemon can run, so the old one stops first; when the new
// one does not start, the old one is started again, so the machine is not left
// without enforcement. The old unit file is kept in keepDir.
func (s *oldService) replace(w io.Writer, keepDir string, systemctl func(...string) error) error {
	if err := systemctl("disable", "--now", oldUnitName); err != nil {
		return err
	}
	kept := filepath.Join(keepDir, oldUnitName+".old")
	if err := moveFile(s.path, kept); err != nil {
		return errors.Join(err, systemctl("enable", "--now", oldUnitName))
	}
	err := systemctl("daemon-reload")
	if err == nil {
		err = systemctl("enable", "--now", unitName)
	}
	if err != nil {
		_ = systemctl("disable", "--now", unitName)
		_ = os.Remove(filepath.Join(filepath.Dir(s.path), unitName))
		if back := errors.Join(moveFile(kept, s.path), systemctl("daemon-reload"), systemctl("enable", "--now", oldUnitName)); back != nil {
			return fmt.Errorf("%w; and %s could not be started again, so nothing is enforced now: %v", err, oldUnitName, back)
		}
		return fmt.Errorf("%w; %s runs again", err, oldUnitName)
	}
	fmt.Fprintf(w, "replaced %s (kept as %s)\n", oldUnitName, kept)
	if !s.parsed {
		fmt.Fprintf(w, "note: its command line was changed by hand and its options were not taken over; compare %s\n", kept)
	}
	if _, err := os.Stat(s.path + ".d"); err == nil {
		fmt.Fprintf(w, "note: %s.d is not used by the new service; copy what you need to %s.d\n", s.path, filepath.Join(filepath.Dir(s.path), unitName))
	}
	return nil
}

// linkOldCommand makes an installed authsec-cli a link to the new binary: a
// Claude Code hook written before v0.2.0 runs that path, and it blocks every
// tool call when it cannot run.
func linkOldCommand(old, binary string) error {
	if fi, err := os.Lstat(old); err != nil || !fi.Mode().IsRegular() {
		return nil // not installed, or a link already
	}
	tmp := old + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Base(binary), tmp); err != nil {
		return err
	}
	return os.Rename(tmp, old)
}

// moveFile moves a file, also between file systems.
func moveFile(src, dst string) error {
	if err := copyFile(src, dst, 0o644); err != nil {
		return err
	}
	return os.Remove(src)
}
