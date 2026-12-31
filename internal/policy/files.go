package policy

// Files of a running agent, checked by the kernel. filesystem.mode takes the
// same steps as programs.mode (see programs.go): observe, the default, only
// logs; rehearse logs what would be refused; enforce refuses it. An agent
// started with `run --enforce` is confined whatever the mode.

// FilesMode is the mode the kernel applies to a running agent's files. Like
// ProgramsMode it is never more than rehearse for a policy in monitor mode.
func (p *Policy) FilesMode() string {
	switch p.Filesystem.Mode {
	case ProgramsRehearse:
		return ProgramsRehearse
	case ProgramsEnforce:
		if p.Mode == Enforce {
			return ProgramsEnforce
		}
		return ProgramsRehearse
	}
	return ProgramsObserve
}

// Confined reports whether paths the policy does not list are denied: it has
// read_write or read_only lists.
func (p *Policy) Confined() bool {
	return p.confined || len(p.Filesystem.ReadWrite) > 0 || len(p.Filesystem.ReadOnly) > 0
}

func (p *Policy) validateFilesMode(add func(warn bool, field string, path []any, format string, a ...any)) {
	at := []any{"filesystem", "mode"}
	switch m := p.Filesystem.Mode; m {
	case "", ProgramsObserve:
	case ProgramsRehearse, ProgramsEnforce:
		if !p.Confined() && len(p.Filesystem.Deny) == 0 {
			add(true, "filesystem.mode", at, "no path is listed, so no file is checked")
		}
		if m == ProgramsEnforce && p.Mode != Enforce {
			add(true, "filesystem.mode", at, "the policy is in monitor mode, which blocks nothing: files are rehearsed, not refused")
		}
	default:
		add(false, "filesystem.mode", at, "%q is not a mode; use %q, %q or %q", m, ProgramsObserve, ProgramsRehearse, ProgramsEnforce)
	}
}
