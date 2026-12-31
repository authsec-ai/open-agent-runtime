package enforce

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Machine-wide hook files of HookAgents. They belong to root, so an agent's
// user cannot edit them, and may already hold an administrator's own
// settings: those are kept.

const hookSeconds = 30

// toolHookMark finds this program's hooks among others in a file.
const toolHookMark = " hook tool-call --agent "

// HookFile is one file 'enforce tools' writes for an agent.
type HookFile struct {
	Path string
	// edit returns the content with this program's hook (command "" removes
	// it); nil means nothing is left and the file can go.
	edit func(old []byte, command string) ([]byte, error)
}

// HookFiles are an agent's files on goos; none where it is not supported.
func HookFiles(agent, goos string) []HookFile {
	mac := goos == "darwin"
	if !mac && goos != "linux" {
		return nil
	}
	pick := func(linux, darwin string) string {
		if mac {
			return darwin
		}
		return linux
	}
	switch agent {
	case "codex":
		return []HookFile{
			{Path: "/etc/codex/hooks.json", edit: groupedHooks("PreToolUse", func(cmd string) map[string]any {
				return map[string]any{"type": "command", "command": cmd, "timeout": hookSeconds, "onFailure": "block"}
			})},
			// Keeps a user from switching hooks off, or adding one that
			// changes a call after it was checked.
			{Path: "/etc/codex/requirements.toml", edit: codexRequirements},
		}
	case "gemini-cli":
		return []HookFile{{Path: pick("/etc/gemini-cli/settings.json", "/Library/Application Support/GeminiCli/settings.json"),
			edit: groupedHooks("BeforeTool", func(cmd string) map[string]any {
				return map[string]any{"type": "command", "name": "open-agent-runtime", "command": cmd, "timeout": hookSeconds * 1000}
			})}}
	case "copilot":
		return []HookFile{{Path: "/etc/github-copilot/policy.d/50-authsec.json", edit: flatHooks([]string{"PreToolUse", "permissionRequest"}, func(_, cmd string) map[string]any {
			return map[string]any{"type": "command", "bash": cmd, "timeoutSec": hookSeconds}
		})}}
	case "cursor":
		return []HookFile{{Path: pick("/etc/cursor/hooks.json", "/Library/Application Support/Cursor/hooks.json"),
			edit: flatHooks([]string{"beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "preToolUse"}, func(_, cmd string) map[string]any {
				return map[string]any{"command": cmd, "timeout": hookSeconds, "failClosed": true}
			})}}
	}
	return nil
}

// ToolHookCommand is the shell command of a hook. Agents let a call through
// when a hook dies, is killed or is missing, so the shell answers for it.
// Codex and Gemini CLI also need the reason on stderr.
func ToolHookCommand(bin, agent, dir string) string {
	return bin + toolHookMark + agent + " --dir " + dir +
		" || { echo 'Open Agent Runtime could not check this tool call, so it is blocked' >&2; exit 2; }"
}

// Content is the file as it will be; nil when it should not exist.
func (f HookFile) Content(command string) ([]byte, error) {
	old, err := os.ReadFile(f.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	b, err := f.edit(old, command)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	return b, nil
}

// Fresh is the file with nothing but this program's settings.
func (f HookFile) Fresh(command string) []byte {
	b, _ := f.edit(nil, command)
	return b
}

// Installed reports whether the file holds this program's hook.
func (f HookFile) Installed() bool {
	b, err := os.ReadFile(f.Path)
	return err == nil && ours(b)
}

func ours(b []byte) bool {
	return bytes.Contains(b, []byte(toolHookMark)) || bytes.HasPrefix(b, []byte(requirementsMark))
}

// Apply writes the file, or removes it when nothing is left in it.
func (f HookFile) Apply(command string) (changed bool, err error) {
	if command == "" {
		// A file with nothing of ours is not parsed, rewritten or removed.
		old, err := os.ReadFile(f.Path)
		if errors.Is(err, fs.ErrNotExist) || (err == nil && !ours(old)) {
			return false, nil
		}
	}
	b, err := f.Content(command)
	if err != nil {
		return false, err
	}
	old, err := os.ReadFile(f.Path)
	switch {
	case b == nil && errors.Is(err, fs.ErrNotExist), err == nil && bytes.Equal(old, b) && b != nil:
		return false, nil
	case b == nil:
		return true, os.Remove(f.Path)
	}
	mode := os.FileMode(0o644) // the agents' users read it
	if st, err := os.Stat(f.Path); err == nil {
		mode = st.Mode().Perm()
	}
	if err := MkdirReadable(filepath.Dir(f.Path)); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".authsec-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), f.Path)
}

// MkdirReadable is os.MkdirAll for folders the agents' users read: those it
// creates are 0755 whatever the umask. Existing folders are not changed.
func MkdirReadable(dir string) error {
	st, err := os.Stat(dir)
	if err == nil && st.IsDir() {
		return nil
	}
	if parent := filepath.Dir(dir); errors.Is(err, fs.ErrNotExist) && parent != dir {
		if err := MkdirReadable(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		// Made by someone else meanwhile (theirs to set), or not a folder.
		return os.MkdirAll(dir, 0o755)
	}
	return os.Chmod(dir, 0o755)
}

// WriteReadable is os.WriteFile for a file the agents' users read: it is
// 0644 whatever the umask.
func WriteReadable(path string, b []byte) error {
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return err
	}
	return os.Chmod(path, 0o644)
}

// groupedHooks edits {"hooks": {EVENT: [{"matcher", "hooks": [HOOK]}]}}.
func groupedHooks(event string, hook func(cmd string) map[string]any) func([]byte, string) ([]byte, error) {
	return hooksFile(nil, []string{event}, func(_, cmd string) any {
		return map[string]any{"matcher": "*", "hooks": []any{hook(cmd)}}
	})
}

// flatHooks edits {"version": 1, "hooks": {EVENT: [HOOK]}}.
func flatHooks(evs []string, hook func(event, cmd string) map[string]any) func([]byte, string) ([]byte, error) {
	return hooksFile(map[string]any{"version": json.Number("1")}, evs, func(e, cmd string) any { return hook(e, cmd) })
}

func hooksFile(base map[string]any, evs []string, entry func(event, cmd string) any) func([]byte, string) ([]byte, error) {
	return func(old []byte, command string) ([]byte, error) {
		doc := map[string]any{}
		if len(bytes.TrimSpace(old)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(old))
			dec.UseNumber()
			if err := dec.Decode(&doc); err != nil || dec.More() {
				return nil, errors.New("this file is not plain JSON (comments?), so it is left as it is; add the hook that 'enforce tools show' prints by hand")
			}
		}
		hooks, ok := doc["hooks"].(map[string]any)
		if doc["hooks"] != nil && !ok {
			return nil, errors.New(`"hooks" is not an object, so the file is left as it is`)
		}
		if hooks == nil {
			hooks = map[string]any{}
		}
		for _, e := range evs {
			list, ok := hooks[e].([]any)
			if hooks[e] != nil && !ok {
				return nil, fmt.Errorf("hooks.%s is not a list, so the file is left as it is", e)
			}
			var kept []any
			for _, x := range list {
				if x = withoutOurs(x); x != nil {
					kept = append(kept, x)
				}
			}
			if command != "" {
				kept = append(kept, entry(e, command))
			}
			if len(kept) > 0 {
				hooks[e] = kept
			} else {
				delete(hooks, e)
			}
		}
		doc["hooks"] = hooks
		if len(hooks) == 0 {
			delete(doc, "hooks")
		}
		if command == "" && onlyBase(doc, base) {
			return nil, nil
		}
		for k, v := range base {
			if doc[k] == nil {
				doc[k] = v
			}
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		err := enc.Encode(doc)
		return b.Bytes(), err
	}
}

func onlyBase(doc, base map[string]any) bool {
	for k := range doc {
		if _, ok := base[k]; !ok {
			return false
		}
	}
	return true
}

// withoutOurs is a hook entry without this program's hooks, nil when there
// is nothing else in it.
func withoutOurs(x any) any {
	m, ok := x.(map[string]any)
	if !ok {
		return x
	}
	for _, k := range []string{"command", "bash"} {
		if s, _ := m[k].(string); strings.Contains(s, toolHookMark) {
			return nil
		}
	}
	list, ok := m["hooks"].([]any)
	if !ok {
		return m
	}
	var kept []any
	for _, h := range list {
		if h = withoutOurs(h); h != nil {
			kept = append(kept, h)
		}
	}
	if len(kept) == 0 && len(list) > 0 {
		return nil
	}
	m["hooks"] = kept
	return m
}

const (
	requirementsMark = "# Written by open-agent-runtime"
	requirementsBody = "allow_managed_hooks_only = true\n\n[features]\nhooks = true\n"
)

// ErrOwnFile: an administrator's own file has to be edited by hand.
var ErrOwnFile = errors.New("an administrator's file is there already and is left as it is; make sure it has:\n\n" + requirementsBody)

func codexRequirements(old []byte, command string) ([]byte, error) {
	ours := len(old) == 0 || bytes.HasPrefix(old, []byte(requirementsMark))
	switch {
	case !ours && command == "":
		return old, nil
	case !ours:
		return nil, ErrOwnFile
	case command == "":
		return nil, nil
	}
	return []byte(requirementsMark + " ('enforce tools'): it is replaced, and removed by 'enforce tools uninstall'.\n" + requirementsBody), nil
}
