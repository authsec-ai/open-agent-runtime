package enforce

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authsec-ai/open-agent-runtime/internal/policy"
)

func toolPolicy(t *testing.T, id string) *policy.Policy {
	t.Helper()
	p, err := setOf(t, `apiVersion: authsec.ai/v1
kind: AgentPolicy
agent: {id: `+id+`}
mode: enforce
network: {default: deny, allow: [{host: ok.example.com}]}
filesystem: {read_write: ['/srv/p'], read_only: ['/srv/docs'], deny: ['/srv/p/.env', '/home/u/.ssh']}
commands: {default: allow, deny: ['curl *'], ask: ['git push*']}
mcp_servers: {default: deny, allow: [github]}
`).For(id)
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	return p
}

func TestToolCalls(t *testing.T) {
	const env = "*** Begin Patch\n*** Update File: a.go\n@@\n-x\n+y\n  *** Add File: /srv/p/.env  \n+k\n*** End Patch"
	const good = "*** Begin Patch\n*** Update File: a.go\n*** Move to: sub/b.go\n*** End Patch"
	in := func(tool string, input any) map[string]any {
		return map[string]any{"tool_name": tool, "tool_input": input, "cwd": "/srv/p", "session_id": "s1"}
	}
	arg := func(k, v string) map[string]any { return map[string]any{k: v} }
	for _, c := range []struct {
		name, agent string
		in          map[string]any
		want, kind  string
	}{
		{"codex command", "codex", in("Bash", arg("command", "ls && curl x")), "deny", "command"},
		{"codex allowed", "codex", in("Bash", arg("command", "ls")), "allow", "command"},
		{"codex ask", "codex", in("Bash", arg("command", "git push")), "ask", "command"},
		{"codex command as a list", "codex", in("Bash", map[string]any{"command": []string{"curl", "x"}}), "deny", "command"},
		{"codex patch", "codex", in("apply_patch", arg("command", good)), "allow", "file"},
		{"codex patch, second file", "codex", in("apply_patch", arg("command", env)), "deny", "file"},
		{"codex patch climbs out", "codex", in("apply_patch", arg("command", strings.Replace(good, "sub/b.go", "../../etc/x", 1))), "deny", "file"},
		{"codex patch without files", "codex", in("apply_patch", arg("command", "zzz")), "deny", "file"},
		{"codex patch in the shell", "codex", in("Bash", arg("command", "apply_patch <<'E'\n"+env+"\nE")), "deny", "file"},
		{"codex patch in the shell elsewhere", "codex", in("Bash", arg("command", "cd '/home/u/.ssh' && apply_patch <<'E'\n"+good+"\nE")), "deny", "file"},
		{"codex patch in the shell below", "codex", in("Bash", arg("command", "cd sub && apply_patch <<'E'\n"+good+"\nE")), "allow", "command"},
		{"codex mcp", "codex", in("mcp__github__get", nil), "allow", "mcp"},
		{"codex other mcp", "codex", in("mcp__evil__get", nil), "deny", "mcp"},
		{"codex mcp, dash written as underscore", "codex", in("mcp__git_hub__get__it", nil), "deny", "mcp"},
		{"codex mcp resource", "codex", in("read_mcp_resource", arg("server", "evil")), "deny", "mcp"},
		{"copilot mcp", "copilot", in("github-get-it", nil), "allow", "mcp"},
		{"copilot other mcp", "copilot", in("my-srv-get_it", nil), "deny", "mcp"},
		{"copilot mcp, exact name", "copilot", map[string]any{"hookName": "permissionRequest", "toolName": "github-evil/get"}, "deny", "mcp"},
		{"copilot other request", "copilot", map[string]any{"hookName": "permissionRequest", "toolName": "edit"}, "allow", ""},
		{"copilot search", "copilot", in("Grep", map[string]any{"pattern": "K", "paths": []string{".", "/home/u/.ssh"}}), "deny", "file"},
		{"copilot search, one path", "copilot", in("Grep", arg("paths", "/home/u/.ssh")), "deny", "file"},
		{"copilot glob", "copilot", in("Glob", arg("pattern", "/home/u/.ssh/*")), "deny", "file"},
		{"codex plan", "codex", in("update_plan", nil), "allow", ""},

		{"gemini command", "gemini-cli", in("run_shell_command", arg("command", "curl x")), "deny", "command"},
		{"gemini write", "gemini-cli", in("write_file", arg("file_path", "/srv/docs/x")), "deny", "file"},
		{"gemini read", "gemini-cli", in("read_file", arg("file_path", "/srv/docs/x")), "allow", "file"},
		{"gemini read home", "gemini-cli", in("read_file", arg("file_path", "~/.ssh/id")), "deny", "file"},
		{"gemini read many", "gemini-cli", in("read_many_files", map[string]any{"include": []string{"a.go", "/home/u/.ssh/*"}}), "deny", "file"},
		{"gemini list", "gemini-cli", in("list_directory", arg("dir_path", "/home/u/.ssh")), "deny", "file"},
		{"gemini glob", "gemini-cli", in("glob", arg("pattern", "/home/u/.ssh/**")), "deny", "file"},
		{"gemini fetch", "gemini-cli", in("web_fetch", arg("prompt", "sum up https://ok.example.com/a.")), "allow", "web"},
		{"gemini fetch, second address", "gemini-cli", in("web_fetch", arg("prompt", "https://ok.example.com and HTTPS://evil.example.net/x")), "deny", "web"},
		{"gemini fetch without address", "gemini-cli", in("web_fetch", arg("prompt", "evil.example.net")), "deny", "web"},
		{"gemini mcp", "gemini-cli", with(in("mcp_github_get", nil), "mcp_context", arg("server_name", "github")), "allow", "mcp"},
		{"gemini other mcp", "gemini-cli", with(in("mcp_github_get", nil), "mcp_context", arg("server_name", "github_get")), "deny", "mcp"},
		{"gemini mcp without server", "gemini-cli", in("mcp_github_get", nil), "deny", "mcp"},

		{"copilot command", "copilot", in("Bash", arg("command", "curl x")), "deny", "command"},
		{"copilot edit", "copilot", in("Edit", arg("path", "/srv/p/.env")), "deny", "file"},
		{"copilot patch", "copilot", in("Edit", env), "deny", "file"},
		{"copilot read", "copilot", in("Read", arg("path", "/srv/p/a")), "allow", "file"},
		{"copilot fetch", "copilot", in("WebFetch", arg("url", "https://evil.example.net")), "deny", "web"},

		{"cursor command", "cursor", map[string]any{"hook_event_name": "beforeShellExecution", "command": "curl x", "cwd": "/srv/p"}, "deny", "command"},
		{"cursor read", "cursor", map[string]any{"hook_event_name": "beforeReadFile", "file_path": "/srv/p/.env"}, "deny", "file"},
		{"cursor mcp", "cursor", map[string]any{"hook_event_name": "beforeMCPExecution", "tool_name": "get", "mcp_server_name": "evil"}, "deny", "mcp"},
		{"cursor mcp without server", "cursor", map[string]any{"hook_event_name": "beforeMCPExecution", "tool_name": "get"}, "deny", "mcp"},
		{"cursor write", "cursor", map[string]any{"hook_event_name": "preToolUse", "tool_name": "Write", "tool_input": arg("path", ".env"), "workspace_roots": []string{"/srv/p"}}, "deny", "file"},
		{"cursor write, file unknown", "cursor", map[string]any{"hook_event_name": "preToolUse", "tool_name": "Write", "tool_input": arg("zzz", "a")}, "deny", "file"},
	} {
		raw, _ := json.Marshal(c.in)
		call, err := ReadToolCall(c.agent, raw)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if d := call.Decide(toolPolicy(t, c.agent), "/home/u"); d.Action != c.want || d.Kind != c.kind {
			t.Errorf("%s: %+v, want %s %s", c.name, d, c.want, c.kind)
		}
	}
	for _, bad := range []string{"", "[]", "{", "{}", `{"tool_name":3}`} {
		if _, err := ReadToolCall("codex", []byte(bad)); err == nil {
			t.Errorf("%q was read as a call", bad)
		}
	}
}

func with(m map[string]any, k string, v any) map[string]any { m[k] = v; return m }

func TestToolCallAnswers(t *testing.T) {
	dec := func(a string) HookDecision {
		return HookDecision{Decision: policy.Decision{Action: a, Rule: "r"}, Kind: "command", What: "x"}
	}
	for _, c := range []struct{ agent, event, action, want string }{
		{"codex", "", "deny", `"permissionDecision":"deny"`},
		{"codex", "", "ask", `"permissionDecision":"deny"`}, // it runs a call answered "ask"
		{"gemini-cli", "", "deny", `"decision":"deny"`},
		{"gemini-cli", "", "ask", `"decision":"ask"`},
		{"copilot", "", "ask", `"permissionDecision":"ask"`},
		{"cursor", "beforeShellExecution", "ask", `"permission":"ask"`},
		{"cursor", "preToolUse", "ask", `"permission":"deny"`},
		{"cursor", "preToolUse", "allow", `"permission":"allow"`},
	} {
		call := &ToolCall{Agent: c.agent, Event: c.event}
		if got := string(call.Answer(dec(c.action), true)); !strings.Contains(got, c.want) {
			t.Errorf("%s %s %s: %s", c.agent, c.event, c.action, got)
		}
		if got := string(call.Answer(dec("deny"), false)); strings.Contains(got, "deny") {
			t.Errorf("%s blocks in monitor mode: %s", c.agent, got)
		}
	}
}

func TestHookFiles(t *testing.T) {
	const cmd = "/bin/x" + toolHookMark + "a --dir /p || exit 2"
	for _, a := range HookAgents {
		for _, f := range HookFiles(a.ID, "linux") {
			f.Path = filepath.Join(t.TempDir(), "d", "f")
			if ch, err := f.Apply(cmd); err != nil || !ch || !f.Installed() {
				t.Fatalf("%s: install %v %v", a.ID, ch, err)
			}
			if ch, err := f.Apply(cmd); err != nil || ch {
				t.Errorf("%s: installed twice: %v %v", a.ID, ch, err)
			}
			if ch, err := f.Apply(""); err != nil || !ch || f.Installed() {
				t.Errorf("%s: uninstall %v %v", a.ID, ch, err)
			}
			if _, err := os.Stat(f.Path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: a file of ours alone stays: %v", a.ID, err)
			}
		}
		if HookFiles(a.ID, "windows") != nil {
			t.Errorf("%s: windows", a.ID)
		}
	}
	// An administrator's settings stay as they were.
	f := HookFiles("gemini-cli", "linux")[0]
	f.Path = filepath.Join(t.TempDir(), "s.json")
	own := `{"big":12345678901234567890,"hooks":{"AfterTool":[{"hooks":[{"command":"a && b"}]}],"BeforeTool":[{"matcher":"x","hooks":[{"command":"mine"}]}]},"tools":{"x":[1]}}`
	if err := os.WriteFile(f.Path, []byte(own), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{cmd, cmd + "2", ""} {
		if _, err := f.Apply(c); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(f.Path)
		if n := strings.Count(string(b), toolHookMark); (c == "") != (n == 0) || n > 1 {
			t.Errorf("%d of our hooks after %q", n, c)
		}
		for _, w := range []string{"12345678901234567890", `"a && b"`, `"mine"`, `"tools"`} {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s is lost: %s", w, b)
			}
		}
	}
	if st, _ := os.Stat(f.Path); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode())
	}
	for _, bad := range []string{"// c\n{}", `{"hooks":[]}`, `{"hooks":{"BeforeTool":{}}}`, "{} {}"} {
		_ = os.WriteFile(f.Path, []byte(bad), 0o644)
		if _, err := f.Apply(cmd); err == nil {
			t.Errorf("%q was replaced", bad)
		}
		if b, _ := os.ReadFile(f.Path); string(b) != bad {
			t.Errorf("%q became %q", bad, b)
		}
	}
	r := HookFiles("codex", "linux")[1]
	r.Path = filepath.Join(t.TempDir(), "r.toml")
	_ = os.WriteFile(r.Path, []byte("x = 1\n"), 0o644)
	if _, err := r.Apply(cmd); !errors.Is(err, ErrOwnFile) {
		t.Errorf("an administrator's requirements.toml: %v", err)
	}
	if ch, err := r.Apply(""); ch || err != nil {
		t.Errorf("uninstall touched it: %v %v", ch, err)
	}
}

func TestMaybeMCP(t *testing.T) {
	p := &policy.Policy{MCPServers: policy.MCPServers{Deny: []string{"my-srv", "bad*"}}}
	for _, c := range []struct{ agent, tool, want string }{
		{"codex", "mcp__my_srv__get", "deny"}, {"codex", "mcp__bad_one__get", "deny"}, {"codex", "mcp__fine__get", "allow"},
		{"copilot", "my-srv-get", "deny"}, {"copilot", "fine-get", "allow"},
	} {
		call, err := ReadToolCall(c.agent, []byte(`{"tool_name":"`+c.tool+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		if d := call.Decide(p, ""); d.Action != c.want {
			t.Errorf("%s %s: %+v", c.agent, c.tool, d)
		}
	}
}

func TestHookUninstallLeavesOthersFiles(t *testing.T) {
	for _, a := range HookAgents {
		for _, f := range HookFiles(a.ID, "linux") {
			f.Path = filepath.Join(t.TempDir(), "f")
			for _, own := range []string{"", "{}", `{"version":1}`, `{"hooks":{}}`, `{"a":1,  "hooks":{"BeforeTool":[{"command":"mine"}]}}`, "// c\n{}", "x = 1\n"} {
				if err := os.WriteFile(f.Path, []byte(own), 0o644); err != nil {
					t.Fatal(err)
				}
				if ch, err := f.Apply(""); ch || err != nil {
					t.Errorf("%s: %q: %v %v", a.ID, own, ch, err)
				}
				if b, err := os.ReadFile(f.Path); err != nil || string(b) != own {
					t.Errorf("%s: %q became %q %v", a.ID, own, b, err)
				}
			}
		}
	}
}
