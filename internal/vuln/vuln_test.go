package vuln

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/authsec-ai/open-agent-runtime/internal/finding"
	"github.com/authsec-ai/open-agent-runtime/internal/recognise"
)

func write(t *testing.T, path, text string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFromLaunch(t *testing.T) {
	for _, c := range []struct{ launcher, pkg, eco, name, ver string }{
		{"npx", "@scope/server@1.2.3", NPM, "@scope/server", "1.2.3"},
		{"npx", "@scope/server", NPM, "@scope/server", ""},
		{"bunx", "server@latest", NPM, "server", ""},
		{"pnpm dlx", "server@^1.2.3", NPM, "server", ""},
		{"npx", "server@1", NPM, "server", ""}, // any 1.x
		{"npx", "github:me/private", "", "", ""},
		{"uvx", "mcp_server.git==2025.1.1", PyPI, "mcp-server-git", "2025.1.1"},
		{"uvx", "server[extra]@1.0", PyPI, "server", "1.0"},
		{"pipx", "server>=1.0", "", "", ""},
		{"uvx", "git+https://host/me/private@v1", "", "", ""},
		{"docker", "image:1.0", "", "", ""},
	} {
		if got := fromLaunch(c.launcher, c.pkg); got.Ecosystem != c.eco || got.Package != c.name || got.Version != c.ver {
			t.Errorf("%s %s = %+v", c.launcher, c.pkg, got)
		}
	}
}

func TestComponents(t *testing.T) {
	dir := t.TempDir()
	nm := filepath.Join(dir, "lib", "node_modules")
	gemini := write(t, filepath.Join(nm, "@google", "gemini-cli", "dist", "index.js"), "")
	write(t, filepath.Join(nm, "@google", "gemini-cli", "package.json"), `{"name":"@google/gemini-cli","version":"0.9.0"}`)
	// A dependency inside the agent's folder is not the agent.
	dep := write(t, filepath.Join(nm, "@google", "gemini-cli", "node_modules", "dep", "x.js"), "")
	write(t, filepath.Join(nm, "@google", "gemini-cli", "node_modules", "dep", "package.json"), `{"name":"dep","version":"7.7.7"}`)
	server := write(t, filepath.Join(nm, "files-server", "index.js"), "")
	write(t, filepath.Join(nm, "files-server", "package.json"), `{"name":"files-server","version":"1.0.0"}`)
	odd := write(t, filepath.Join(nm, "odd", "index.js"), "")
	write(t, filepath.Join(nm, "odd", "package.json"), "{\"name\":\"odd\",\"version\":\"1.0.0\\u001b[2J\"}")
	py := write(t, filepath.Join(dir, "venv[1]", "bin", "aider"), "")
	info := filepath.Join(dir, "venv[1]", "lib", "python3.12", "site-packages", "aider_chat-0.80.1.dist-info")
	write(t, filepath.Join(info, "entry_points.txt"), "[console_scripts]\naider = aider.main:main\n")

	mcp := func(name string, attrs map[string]any) finding.Finding {
		return finding.Finding{Name: name, Path: "settings.json", Attrs: attrs}
	}
	got := Components(Found{
		Running: []recognise.Agent{
			{ID: "gemini-cli", Name: "Gemini CLI", Exe: "/opt/homebrew/Cellar/node/25.1.0/bin/node", Args: []string{"node", dep, gemini},
				Children: []recognise.Child{{Role: "mcp_server", Name: "files", Args: []string{"node", server}}, {Role: "process", Name: "sh", Args: []string{dep}}}},
			{ID: "claude-code", Name: "Claude Code", Exe: "/home/u/.local/share/claude/versions/2.1.3"},
			{ID: "copilot", Name: "GitHub Copilot", Exe: "/opt/homebrew/Caskroom/copilot-cli/1.0.125/copilot"},
			{ID: "unknown", Name: "my own agent", Args: []string{"python", "agent.py"}},
			{ID: "pentagi", Name: "attack tool", Threat: true},
		},
		MCPServers: []finding.Finding{
			mcp("docs", map[string]any{"command": "npx", "args": []string{"docs"}, "launcher": "npx", "package": "docs@1.1.1"}),
			mcp("docs2", map[string]any{"launcher": "npx", "package": "docs@1.1.1"}),
			mcp("local", map[string]any{"command": "node", "args": []string{server}}),
			mcp("odd", map[string]any{"command": "node", "args": []string{odd}}),
			mcp("off", map[string]any{"launcher": "npx", "package": "off@1.1.1", "disabled": true}),
			mcp("web", map[string]any{"url": "https://host"}),
		},
		LookPath: func(n string) string {
			if n == "aider" {
				return py
			}
			return ""
		},
	})
	var lines []string
	for _, c := range got {
		lines = append(lines, strings.Join(c.Names, ",")+" "+c.Package+" "+c.Version)
	}
	want := []string{"Claude Code @anthropic-ai/claude-code 2.1.3", "GitHub Copilot @github/copilot 1.0.125",
		"Gemini CLI @google/gemini-cli 0.9.0", "Aider aider-chat 0.80.1", "docs,docs2 docs 1.1.1", "files,local files-server 1.0.0",
		"my own agent  ", "odd  "}
	if runtime.GOOS == "windows" { // those paths are not absolute there
		t.Skip(lines)
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func check(t *testing.T, h http.HandlerFunc, c Component) (Component, int) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	client, err := NewClient(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	list := []Component{c}
	failed := client.Check(context.Background(), list)
	return list[0], failed
}

func TestCheck(t *testing.T) {
	pages := 0
	got, failed := check(t, func(w http.ResponseWriter, r *http.Request) {
		var q map[string]any
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || len(q) != 3 || q["version"] != "1.0.0" {
			t.Errorf("sent %v", q)
		}
		pages++
		if q["page_token"] == "" {
			_, _ = w.Write([]byte(`{"next_page_token":"two","vulns":[
			{"id":"GHSA-1","aliases":["CVE-1"],"summary":"one\u001b[2J\nline","database_specific":{"severity":"MODERATE"},"affected":[
			 {"package":{"ecosystem":"PyPI","name":"Other"},"ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"1.0.1"}]}]},
			 {"package":{"ecosystem":"PyPI","name":"My_Server"},"ranges":[{"type":"GIT","events":[{"fixed":"9abc"}]},{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.9"},{"introduced":"1.0"},{"fixed":"1.10.0"},{"introduced":"2"},{"fixed":"2.1"}]}]}]},
			{"id":"GHSA-gone","withdrawn":"2026-01-01T00:00:00Z"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[{"id":"PYSEC-1","aliases":["CVE-1","GHSA-1"],"details":"dup"},
			{"id":"GHSA-2","summary":"two","database_specific":{"severity":"CRITICAL"}},{"id":"GHSA-3","database_specific":{"severity":7}}]}`))
	}, Component{Ecosystem: PyPI, Package: "my-server", Version: "1.0.0"})
	if failed != 0 || !got.Checked || pages != 2 || len(got.Vulnerabilities) != 3 {
		t.Fatalf("failed %d, pages %d, %+v", failed, pages, got)
	}
	if v := got.Vulnerabilities[0]; v.ID != "GHSA-2" || v.Severity != Critical || v.FixedIn != "" {
		t.Errorf("first: %+v", v)
	}
	if v := got.Vulnerabilities[1]; v != (Vulnerability{ID: "CVE-1", Advisory: "GHSA-1", Severity: Medium, Summary: "one[2J line", FixedIn: "1.10.0"}) {
		t.Errorf("merged: %+v", v)
	}
	if v := got.Vulnerabilities[2]; v.Severity != Unknown {
		t.Errorf("no severity: %+v", v)
	}
}

// Anything but an answer is "not checked", never "nothing known".
func TestCheckFailures(t *testing.T) {
	answer := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); _, _ = w.Write([]byte(body)) }
	}
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("followed a redirect") }))
	defer elsewhere.Close()
	for name, h := range map[string]http.HandlerFunc{
		"error":   answer(500, "{}"),
		"page":    answer(200, "<html>sign in</html>"),
		"null":    answer(200, "null"),
		"endless": answer(200, `{"next_page_token":"again"}`),
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
		},
	} {
		if got, failed := check(t, h, Component{Ecosystem: NPM, Package: "x", Version: "1.0.0"}); failed != 1 || got.Checked || got.Error == "" {
			t.Errorf("%s: failed %d, %+v", name, failed, got)
		}
	}
	if got, failed := check(t, answer(200, "{}"), Component{Ecosystem: NPM, Package: "x", Version: "1.0.0"}); failed != 0 || !got.Checked {
		t.Errorf("nothing known: failed %d, %+v", failed, got)
	}
	got, failed := check(t, func(http.ResponseWriter, *http.Request) { t.Error("looked up without a version") }, Component{Ecosystem: NPM, Package: "x"})
	if failed != 0 || got.Checked {
		t.Errorf("no version: failed %d, %+v", failed, got)
	}
}

func TestNewClient(t *testing.T) {
	for api, ok := range map[string]bool{"https://osv.example": true, "http://127.0.0.1:80": true, "http://localhost:1": true, "http://[::1]:1": true,
		"http://osv.example": false, "osv.example": false, "file:///etc": false, "https://u:p@osv.example": false, "http://localhost.example": false, "": false} {
		if _, err := NewClient(api); (err == nil) != ok {
			t.Errorf("%q: %v", api, err)
		}
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.10.0", "1.9.0", 1}, {"1.0", "1.0.0", 0}, {"1.0.0-beta.1", "1.0.0", -1}, {"1.0.post1", "1.0", 1}, {"1.0", "1.0.post1", -1}, {"2025.7.1", "0.6.2", 1}, {"1.0.0+x", "1.0.0", 0}} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %s) = %d", c.a, c.b, got)
		}
	}
}
