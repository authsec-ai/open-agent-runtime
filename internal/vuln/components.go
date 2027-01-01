// Package vuln finds the versions of the agents and MCP servers on this machine
// and looks them up in the OSV database of known vulnerabilities. It only
// reports: nothing is changed, blocked or run.
package vuln

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/authsec-ai/open-agent-runtime/internal/finding"
	"github.com/authsec-ai/open-agent-runtime/internal/fsread"
	"github.com/authsec-ai/open-agent-runtime/internal/recognise"
)

// Ecosystems, as OSV names them.
const (
	NPM  = "npm"
	PyPI = "PyPI"
)

// Component is one agent or MCP server, by the package it comes from.
type Component struct {
	Names     []string `json:"names"` // what it is called on this machine
	Ecosystem string   `json:"ecosystem,omitempty"`
	Package   string   `json:"package,omitempty"`
	Version   string   `json:"version,omitempty"` // "" when it could not be told
	Where     []string `json:"where"`
	UpdateTo  string   `json:"update_to,omitempty"` // the lowest version free of all that have a fix
	// Checked: the database answered for this version.
	Checked         bool            `json:"checked"`
	Error           string          `json:"error,omitempty"` // why it was not checked
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

// agentPackages are the packages the known agents are published as.
var agentPackages = map[string]Component{
	"claude-code": {Ecosystem: NPM, Package: "@anthropic-ai/claude-code"},
	"codex":       {Ecosystem: NPM, Package: "@openai/codex"},
	"gemini-cli":  {Ecosystem: NPM, Package: "@google/gemini-cli"},
	"copilot":     {Ecosystem: NPM, Package: "@github/copilot"},
	"opencode":    {Ecosystem: NPM, Package: "opencode-ai"},
	"openclaw":    {Ecosystem: NPM, Package: "openclaw"},
	"amp":         {Ecosystem: NPM, Package: "@sourcegraph/amp"},
	"qwen-code":   {Ecosystem: NPM, Package: "@qwen-code/qwen-code"},
	"aider":       {Ecosystem: PyPI, Package: "aider-chat"},
}

// brewNames are the agents' Homebrew names, which follow the same versions.
var brewNames = map[string]string{
	"claude-code": "@anthropic-ai/claude-code", "codex": "@openai/codex", "gemini-cli": "@google/gemini-cli",
	"copilot-cli": "@github/copilot", "opencode": "opencode-ai", "qwen-code": "@qwen-code/qwen-code", "aider": "aider-chat",
}

var (
	npmName     = regexp.MustCompile(`^(@[a-z0-9~][a-z0-9._~-]*/)?[a-zA-Z0-9~][a-zA-Z0-9._~-]{0,213}$`)
	pyName      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,100}[A-Za-z0-9])?$`)
	version     = regexp.MustCompile(`^[0-9][0-9A-Za-z.+!_-]{0,63}$`)
	npmExact    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)
	claudeBuild = regexp.MustCompile(`[/\\](?:claude[/\\]versions[/\\]|anthropic\.claude-code-)([0-9]+\.[0-9]+\.[0-9]+)`)
	brewBuild   = regexp.MustCompile(`/(?:Caskroom|Cellar)/([a-z-]+)/([0-9]+\.[0-9]+\.[0-9]+)(?:_[0-9]+)?/`)
	pyRuns      = regexp.MustCompile(`[-_.]+`)
	interpreter = regexp.MustCompile(`^(node|nodejs|bun|deno|pythonw?[0-9.]*)$`)
)

// runners only start what their arguments name. Their own version says nothing
// about the server, so a server started by one has no known package.
var runners = map[string]bool{
	"npm": true, "npx": true, "pnpm": true, "yarn": true, "bun": true, "corepack": true, "tsx": true, "ts-node": true,
	"ts-node-dev": true, "vite-node": true, "nodemon": true, "pm2": true, "cross-env": true, "dotenv-cli": true,
	"dotenvx": true, "@dotenvx/dotenvx": true, "concurrently": true,
	"uv": true, "pipx": true, "poetry": true, "pdm": true, "hatch": true, "uvicorn": true, "gunicorn": true,
	"hypercorn": true, "debugpy": true, "mcp": true, "fastmcp": true,
}

// scriptValueFlags are the interpreters' options whose value is the next argument.
var scriptValueFlags = map[string]bool{
	"-r": true, "--require": true, "--import": true, "--loader": true, "--experimental-loader": true, "--preload": true,
	"--env-file": true, "-C": true, "--conditions": true, "--title": true, "--config": true, "--cwd": true,
	"--import-map": true, "-W": true, "-X": true,
}

// programOf is the file that command and args run: for an interpreter its
// script, "" when it is given code or a module's name instead.
func programOf(command string, args []string) string {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(command, `\`, "/")))
	if !interpreter.MatchString(strings.TrimSuffix(base, ".exe")) {
		return command
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-e" || a == "--eval" || a == "-p" || a == "--print" || a == "-c" || a == "-m":
			return ""
		case scriptValueFlags[a]:
			i++
		case strings.HasPrefix(a, "-"):
		case a == "run" && (strings.HasPrefix(base, "bun") || strings.HasPrefix(base, "deno")):
		default:
			return a
		}
	}
	return ""
}

// serverFrom is the package of the MCP server that command and args run.
func serverFrom(command string, args []string) Component {
	c := fromPaths(Component{}, []string{programOf(command, args)})
	if runners[c.Package] {
		return Component{}
	}
	return c
}

// Found is what a machine was seen to have.
type Found struct {
	Running    []recognise.Agent
	MCPServers []finding.Finding
	// LookPath finds an agent's command ("" when there is none).
	LookPath func(name string) string
}

// Components lists the agents and MCP servers of f. Versions are read from the
// package's own files beside the program; no program is run.
func Components(f Found) []Component {
	l := &list{at: map[string]int{}}
	for _, a := range f.Running {
		if a.Threat {
			continue
		}
		l.add(fromPaths(agentPackages[a.ID], append([]string{a.Exe}, a.Args...)), a.Name, "running")
		for _, c := range a.Children {
			if c.Role == "mcp_server" && len(c.Args) > 0 {
				l.add(serverFrom(c.Args[0], c.Args[1:]), c.Name, "running, started by "+a.Name)
			}
		}
	}
	if f.LookPath != nil {
		for _, s := range recognise.Signatures {
			pkg, ok := agentPackages[s.ID]
			if !ok {
				continue
			}
			for _, exe := range s.Exe {
				if p := f.LookPath(exe); p != "" {
					l.add(fromPaths(pkg, []string{p}), s.Name, p)
					break
				}
			}
		}
	}
	for _, m := range f.MCPServers {
		launcher, _ := m.Attrs["launcher"].(string)
		pkg, _ := m.Attrs["package"].(string)
		command, _ := m.Attrs["command"].(string)
		args, _ := m.Attrs["args"].([]string)
		if off, _ := m.Attrs["disabled"].(bool); off {
			continue
		}
		switch {
		case launcher != "":
			l.add(fromLaunch(launcher, pkg), m.Name, m.Path)
		case command != "": // one reached by URL runs elsewhere
			l.add(serverFrom(command, args), m.Name, m.Path)
		}
	}
	// What can be looked up comes first.
	sort.SliceStable(l.out, func(i, j int) bool {
		a, b := l.out[i], l.out[j]
		if (a.Version == "") != (b.Version == "") {
			return b.Version == ""
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.Version < b.Version
	})
	return l.out
}

type list struct {
	out []Component
	at  map[string]int
}

func (l *list) add(c Component, name, where string) {
	key := c.Ecosystem + "|" + c.Package + "|" + c.Version
	if c.Package == "" {
		key += name
	}
	i, ok := l.at[key]
	if !ok {
		i = len(l.out)
		l.at[key] = i
		c.Vulnerabilities = []Vulnerability{}
		l.out = append(l.out, c)
	}
	l.out[i].Names = appendNew(l.out[i].Names, name)
	l.out[i].Where = appendNew(l.out[i].Where, where)
}

func appendNew(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// fromPaths finds the package one of paths belongs to. want names it when the
// agent is known; it is returned without a version when no path tells.
func fromPaths(want Component, paths []string) Component {
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			continue
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		if m := claudeBuild.FindStringSubmatch(p); m != nil && want.Package == "@anthropic-ai/claude-code" {
			want.Version = m[1]
			return want
		}
		if m := brewBuild.FindStringSubmatch(p); m != nil && want.Package != "" && brewNames[m[1]] == want.Package &&
			(m[1] != "copilot-cli" || strings.Contains(p, "/Caskroom/")) { // the formula of that name is AWS's
			want.Version = m[2]
			return want
		}
		c, ok := npmPackageOf(p, want.Package)
		if !ok {
			c, ok = pythonPackageOf(p)
		}
		if ok && (want.Package == "" || c.Package == want.Package) {
			return c
		}
	}
	return want
}

// npmPackageOf is the npm package the file p is part of: want where one of p's
// node_modules folders has it, else the outermost (a package's dependencies are
// inside its own folder).
func npmPackageOf(p, want string) (Component, bool) {
	const nm = "/node_modules/"
	s := filepath.ToSlash(p)
	for from := 0; ; {
		i := strings.Index(s[from:], nm)
		if i < 0 {
			return Component{}, false
		}
		from += i + len(nm)
		root, name := filepath.FromSlash(s[:from-1]), want
		if name == "" {
			parts := strings.SplitN(s[from:], "/", 3)
			name = parts[0]
			if strings.HasPrefix(name, "@") && len(parts) > 1 {
				name += "/" + parts[1]
			}
		}
		if !npmName.MatchString(name) {
			continue
		}
		f, err := fsread.New(root).ReadFile(filepath.Join(root, filepath.FromSlash(name), "package.json"))
		if err != nil {
			continue
		}
		var pkg struct{ Name, Version string }
		if json.Unmarshal(f.Data, &pkg) == nil && pkg.Name == name && npmExact.MatchString(pkg.Version) && len(pkg.Version) <= 64 {
			return Component{Ecosystem: NPM, Package: name, Version: pkg.Version}, true
		}
	}
}

// pythonPackageOf is the Python package that installed the command p
// (<environment>/bin/<command>): the one whose entry points name it.
func pythonPackageOf(p string) (Component, bool) {
	dir, cmd := filepath.Split(p)
	env := filepath.Dir(filepath.Clean(dir))
	if b := filepath.Base(filepath.Clean(dir)); b != "bin" && b != "Scripts" {
		return Component{}, false
	}
	for _, glob := range []string{"lib/python3*/site-packages", "lib/python3*/dist-packages", "Lib/site-packages"} {
		infos, _ := filepath.Glob(filepath.Join(globQuote(env), filepath.FromSlash(glob), "*.dist-info"))
		for _, info := range infos {
			name, ver, ok := strings.Cut(strings.TrimSuffix(filepath.Base(info), ".dist-info"), "-")
			if !ok || !pyName.MatchString(name) || !version.MatchString(ver) {
				continue
			}
			f, err := fsread.New(info).ReadFile(filepath.Join(info, "entry_points.txt"))
			if err != nil {
				continue
			}
			commands := false
			for _, line := range strings.Split(string(f.Data), "\n") {
				if line = strings.TrimSpace(line); strings.HasPrefix(line, "[") {
					commands = line == "[console_scripts]" || line == "[gui_scripts]"
				}
				if k, _, ok := strings.Cut(line, "="); ok && commands && strings.TrimSpace(k) == strings.TrimSuffix(cmd, ".exe") {
					return Component{Ecosystem: PyPI, Package: pypiName(name), Version: ver}, true
				}
			}
		}
	}
	return Component{}, false
}

// globQuote keeps a folder's own name from being read as a pattern.
func globQuote(p string) string {
	if filepath.Separator == '\\' {
		return p // "\" is the separator there and can't quote
	}
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(p)
}

func pypiName(n string) string { return strings.ToLower(pyRuns.ReplaceAllString(n, "-")) }

// fromLaunch is the package an MCP server's settings fetch at each start. Its
// version is known only when the settings fix one.
func fromLaunch(launcher, pkg string) Component {
	switch launcher {
	case "npx", "bunx", "pnpm dlx", "yarn dlx":
		name, ver := pkg, ""
		if i := strings.LastIndex(pkg, "@"); i > 0 {
			name, ver = pkg[:i], pkg[i+1:]
		}
		if !npmName.MatchString(name) || runners[name] {
			return Component{}
		}
		if !npmExact.MatchString(ver) || len(ver) > 64 {
			ver = ""
		}
		return Component{Ecosystem: NPM, Package: name, Version: ver}
	case "uvx", "pipx":
		name, ver, ok := strings.Cut(pkg, "==")
		if !ok {
			name, ver, _ = strings.Cut(pkg, "@")
		}
		name, _, _ = strings.Cut(strings.TrimSpace(name), "[")
		if !pyName.MatchString(name) || runners[pypiName(name)] {
			return Component{} // a path, a URL or a range, or only a runner
		}
		if ver = strings.TrimSpace(ver); !version.MatchString(ver) {
			ver = ""
		}
		return Component{Ecosystem: PyPI, Package: pypiName(name), Version: ver}
	}
	return Component{}
}
