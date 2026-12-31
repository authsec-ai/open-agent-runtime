// Package fileguard is the kernel side of a policy's file rules for agents
// that are already running: BPF LSM checks on opening, making, removing,
// renaming and changing files, applied in the cgroups of agents the daemon
// enforces. (`run --enforce` confines an agent it starts with Landlock, which
// a process can only apply to itself.)
//
// A file is judged by its place in its filesystem, never by the path the
// agent used, so links, renames and mounts of its own do not help it.
//
// Limits: a file the agent had open before stays open, and one on a
// filesystem mounted after the rules were made is judged by the default until
// they are made again.
package fileguard

import (
	"errors"
	"time"
)

// Mode is what the kernel does with an access that is not allowed.
type Mode uint32

const (
	Rehearse Mode = 1 // report it
	Enforce  Mode = 2 // refuse it (EPERM) and report it
)

// Rule is what a policy says about a folder (and all in it) or a file.
type Rule uint32

const (
	Deny      Rule = 1
	ReadWrite Rule = 2
	ReadOnly  Rule = 4
	// Hold: a folder on the way to a denied path. It may not be renamed or
	// removed. It says nothing about the files in it.
	Hold Rule = 8
)

// Ident is a file or folder as the kernel identifies it.
type Ident struct {
	Dev uint32 // kernel dev_t (major << 20 | minor)
	Gen uint32
	Ino uint64
}

// MaxName is the longest name a Key can hold.
const MaxName = 63

// Key is what a rule names: a file or folder itself, or a name in a folder.
type Key struct {
	Ident Ident
	Name  string
}

// Refusal is an access the guard refused (enforce) or would have (rehearse).
type Refusal struct {
	Time   time.Time
	Cgroup uint64
	Slot   uint32
	Mode   Mode
	PID    int // in the daemon's PID namespace (0: not in it)
	Write  bool
	Denied bool // by a deny rule, not because nothing allows it
	Comm   string
	Path   string // "" when the kernel could not name it
}

// ErrUnavailable: this kernel cannot run the guard.
var ErrUnavailable = errors.New("file guard unavailable")
