package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authsec-ai/open-agent-runtime/internal/enforce"
)

func TestToolHook(t *testing.T) {
	dir := t.TempDir()
	write := func(name, mode, rules string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte("apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: "+name+"}\nmode: "+mode+"\nnetwork: {default: allow}\n"+rules), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(agent, in, dir string) (string, string, int) {
		var out, errOut bytes.Buffer
		err := runToolHook(strings.NewReader(in), &out, &errOut, agent, dir)
		code := 0
		var ee *ExitError
		if errors.As(err, &ee) {
			code = ee.Code
		} else if err != nil {
			t.Fatal(err)
		}
		return out.String(), errOut.String(), code
	}
	curl := `{"tool_name":"Bash","tool_input":{"command":"curl x"}}`
	shell := `{"hook_event_name":"beforeShellExecution","command":"curl x"}`

	if out, _, code := run("codex", curl, filepath.Join(dir, "none")); out != "" || code != 0 {
		t.Errorf("no policy: %q %d", out, code)
	}
	write("codex", "monitor", "commands: {default: allow, deny: ['curl *']}\n")
	if out, _, code := run("codex", curl, dir); out != "" || code != 0 {
		t.Errorf("monitor mode: %q %d", out, code)
	}
	write("codex", "enforce", "commands: {default: allow, deny: ['curl *']}\n")
	if out, _, code := run("codex", curl, dir); !strings.Contains(out, `"deny"`) || code != 0 {
		t.Errorf("enforce mode: %q %d", out, code)
	}
	// Two policies for Cursor: the enforced one counts, whatever the other says.
	write("cursor", "monitor", "commands: {default: allow, deny: ['curl *']}\n")
	write("cursor-agent", "enforce", "commands: {default: allow}\n")
	if out, _, _ := run("cursor", shell, dir); !strings.Contains(out, `"allow"`) {
		t.Errorf("a monitored policy blocked: %q", out)
	}
	write("cursor", "enforce", "commands: {default: allow, deny: ['curl *']}\n")
	if out, _, _ := run("cursor", shell, dir); !strings.Contains(out, `"deny"`) {
		t.Errorf("the stricter of two: %q", out)
	}
	// What cannot be checked is refused, with a reason: Codex lets the call
	// through without one.
	write("codex", "enforce", "nonsense: true\n")
	for name, in := range map[string]string{"broken policy": curl, "no JSON": "x", "nothing": "", "no tool": "{}"} {
		if out, errOut, code := run("codex", in, dir); code != 2 || errOut == "" || out != "" {
			t.Errorf("%s: %q %q %d", name, out, errOut, code)
		}
	}
	if _, errOut, code := run("other", curl, dir); code != 2 || errOut == "" {
		t.Errorf("unknown agent: %d", code)
	}
}

func TestToolsAllGoesOnPastABadFile(t *testing.T) {
	dir := t.TempDir()
	prev := hookFiles
	defer func() { hookFiles = prev }()
	hookFiles = func(agent, _ string) []enforce.HookFile {
		files := prev(agent, "linux")
		for i := range files {
			files[i].Path = filepath.Join(dir, agent+"-"+filepath.Base(files[i].Path))
		}
		return files
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		root := NewRoot(&out, &out)
		root.SetArgs(append([]string{"enforce", "tools"}, args...))
		err := root.Execute()
		return out.String(), err
	}
	// The first and third agents' files are JSON with comments.
	bad := []string{hookFiles("codex", "")[0].Path, hookFiles("copilot", "")[0].Path}
	write := func(content string) {
		for _, p := range bad {
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	installed := func() (n int) {
		for _, a := range []string{"gemini-cli", "cursor"} {
			if hookFiles(a, "")[0].Installed() {
				n++
			}
		}
		return n
	}
	check := func(what string, err error) {
		t.Helper()
		// Execute prints what the outermost ExitError holds: both files.
		var ee *ExitError
		if !errors.As(err, &ee) || ee.Code != ExitIO || !strings.Contains(ee.Err.Error(), bad[0]) || !strings.Contains(ee.Err.Error(), bad[1]) {
			t.Errorf("%s: %v", what, err)
		}
	}
	write("// c\n{}")
	_, err := run("install", "--all", "--bin", "/bin/x", "--dir", dir)
	check("install", err)
	if installed() != 2 {
		t.Errorf("the other agents have no hook: %d", installed())
	}
	// Codex's second file goes with its first.
	if _, err := os.Stat(hookFiles("codex", "")[1].Path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("half of Codex was installed: %v", err)
	}
	// A file without our hook needs no parsing: nothing to report.
	if out, err := run("uninstall", "--all"); err != nil || installed() != 0 {
		t.Errorf("uninstall: %v %s", err, out)
	}
	for _, p := range bad {
		_ = os.Remove(p)
	}
	if _, err := run("install", "--all", "--bin", "/bin/x", "--dir", dir); err != nil {
		t.Fatal(err)
	}
	write("// c\n" + " hook tool-call --agent ")
	_, err = run("uninstall", "--all")
	check("uninstall", err)
	if installed() != 0 {
		t.Errorf("the other agents keep their hook: %d", installed())
	}
}
