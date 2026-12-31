package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
