package daemon

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/authsec-ai/open-agent-runtime/internal/enforce"
	"github.com/authsec-ai/open-agent-runtime/internal/proc"
)

// fileContext describes an agent's process to its file rules.
func fileContext(top int) enforce.FileContext {
	dir := fmt.Sprintf("/proc/%d", top)
	var c enforce.FileContext
	// An unreadable root is that of a process that is ending.
	if own, err := os.Stat("/"); err == nil {
		if its, err := os.Stat(dir + "/root/"); err == nil && !os.SameFile(own, its) {
			c.Foreign = true
			return c
		}
	}
	c.Cwd, _ = os.Readlink(dir + "/cwd")
	if exe, err := os.Readlink(dir + "/exe"); err == nil && filepath.IsAbs(exe) {
		c.Program = append(c.Program, exe)
	}
	// A script: `node /opt/agent/cli.js`.
	if p, ok := proc.Get(top); ok && len(p.Args) > 1 && filepath.IsAbs(p.Args[1]) {
		if real, err := filepath.EvalSymlinks(p.Args[1]); err == nil {
			if st, err := os.Stat(real); err == nil && st.Mode().IsRegular() {
				c.Program = append(c.Program, real)
			}
		}
	}
	return c
}
