package detect

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// The process-shape rule: a long-lived parent that keeps starting
// short-lived tool programs, as an agent's loop does, and that shows some
// other sign of being one. It reports only.
const (
	shapeWindow  = 30 * time.Minute
	shapeRuns    = 12              // tool programs started within the window
	shapeTools   = 4               // different ones
	shapeMinutes = 4               // in different minutes
	shapeSpan    = 5 * time.Minute // first to last: a script's burst is shorter
	shapeParents = 256             // parents remembered
	shapeKids    = 16              // children remembered of each
	shortLived   = time.Minute
)

// tools are the programs an agent's tool calls run.
var tools = words(`sh bash zsh dash git gh grep egrep rg ag find fd ls cat head tail sed awk jq yq cut sort
	uniq wc diff patch cp mv rm mkdir touch chmod stat which tar unzip xargs tee curl wget
	python node ruby perl go gofmt gcc g++ cc clang javac rustc tsc make npm npx pip cargo
	pytest jest kubectl docker terraform`)

// ordinaryParents start tools as their job. Only the parent itself is
// matched: agents run below shells, terminals, tmux, sshd and services.
var ordinaryParents = words(`sh bash zsh fish dash ksh tcsh csh ash busybox nu pwsh powershell cmd
	login su sudo doas systemd init launchd upstart runsv runit s6-supervise supervisord supervisor
	sshd sshd-session dropbear mosh-server tmux screen zellij byobu gnome-terminal-server konsole
	xterm alacritty kitty wezterm-gui foot tilix terminator xfce4-terminal iterm2 terminal
	ghostty gnome-shell plasmashell dbus-daemon xfce4-session explorer
	dockerd containerd runc crun podman conmon kubelet crio lxc-start lxd buildkitd
	open-agent-runtime authsec-cli`)

// machinery is matched on the parent and everything above it: whatever
// these start is building, testing, scheduling, watching or monitoring.
var machinery = words(`make gmake ninja cargo go bazel buck cmake ctest meson scons msbuild dotnet gradle
	gradlew mvn maven ant sbt just task rake npm npm-cli pnpm yarn lerna nx turbo webpack vite
	rollup esbuild jest vitest pytest tox nox mocha rspec
	gitlab-runner runner.listener runner.worker actions-runner buildkite-agent drone-agent
	drone-runner circleci-agent teamcity-agent act_runner woodpecker-agent
	cron crond anacron atd fcron
	git pre-commit husky lefthook
	watch watchexec entr inotifywait fswatch nodemon reflex air watchman
	datadog-agent dd-agent process-agent telegraf node_exporter zabbix_agentd zabbix_agent2 nrpe
	nagios icinga2 collectd netdata consul vector fluentd fluent-bit filebeat metricbeat
	auditbeat heartbeat newrelic-infra sensu-agent monit check_mk_agent osqueryd wazuh-agentd
	wazuh-modulesd amazon-ssm-agent walinuxagent waagent google_guest_agent
	ansible ansible-playbook puppet chef-client salt-minion cloud-init
	apt apt-get dpkg dnf yum rpm apk snapd packagekitd unattended-upgr unattended-upgrade`)

// editorNames are editors and language servers' hosts. What they start
// directly is theirs; a shell in between is a person's terminal.
var editorNames = words(`code code-insiders cursor windsurf zed zed-editor vim nvim emacs idea pycharm
	goland webstorm clion rider rubymine phpstorm studio sublime_text helix hx kate gedit`)

// languageServers start compilers and linters.
var languageServers = words(`gopls rust-analyzer clangd pyright pyright-langserver pylsp tsserver
	typescript-language-server jdtls solargraph metals sourcekit-lsp omnisharp eslintserver`)

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// names are what a process can be known by: its binary, its short name, and
// for an interpreter the script or module it runs.
func names(p Process) []string {
	var out []string
	add := func(s string) {
		if s = stripScriptExt(baseName(s)); s != "" {
			for _, x := range []string{".js", ".cjs", ".mjs", ".exe"} {
				s = strings.TrimSuffix(s, x)
			}
			out = append(out, s)
		}
	}
	add(p.Comm)
	add(p.Exe)
	if len(p.Args) == 0 {
		return out
	}
	// A process title such as "npm run build" or "tmux: server".
	if f := strings.Fields(p.Args[0]); len(f) > 0 {
		add(strings.TrimSuffix(strings.TrimPrefix(f[0], "-"), ":"))
	}
	if !slices.ContainsFunc(out, isInterpreter) {
		return out
	}
	for i := 1; i < len(p.Args); i++ {
		a := p.Args[i]
		if a == "-m" && i+1 < len(p.Args) {
			add(p.Args[i+1])
			break
		}
		if a == "-jar" || strings.HasPrefix(a, "-") {
			continue
		}
		add(a)
		if strings.HasSuffix(a, "/agent.jar") || a == "agent.jar" || strings.HasSuffix(a, "slave.jar") || strings.HasSuffix(a, "remoting.jar") {
			out = append(out, "actions-runner") // a Jenkins agent
		}
		break
	}
	return out
}

func isInterpreter(n string) bool {
	return n == "node" || n == "java" || n == "ruby" || n == "perl" || strings.HasPrefix(n, "python")
}

// Ordinary reports whether a parent (chain[0], followed by its own parents)
// is machinery whose job is to start programs.
func Ordinary(chain []Process) bool {
	if len(chain) == 0 {
		return true
	}
	shell := false
	for i, p := range chain {
		for _, n := range names(p) {
			switch {
			case i == 0 && (ordinaryParents[n] || strings.HasPrefix(n, "tmux") || strings.HasPrefix(n, "containerd-shim") || strings.HasPrefix(n, "gnome-terminal")):
				return true
			case machinery[n] || languageServers[n] || strings.HasSuffix(n, "-language-server") || strings.HasSuffix(n, "-langserver") || strings.HasSuffix(n, "-lsp"):
				return true
			case !shell && editorNames[n]:
				return true
			}
			if i > 0 && (n == "bash" || n == "zsh" || n == "fish" || n == "sh") {
				shell = true
			}
		}
	}
	return false
}

// ToolName is the tool a child process is, "" when it is not one.
func ToolName(p Process) string {
	for _, n := range names(p) {
		if strings.HasPrefix(n, "python") {
			n = "python"
		}
		if tools[n] {
			return n
		}
	}
	return ""
}

// Shape keeps what each parent started. It is not safe for concurrent use.
type Shape struct {
	parents map[int]*shapeParent
	kids    map[int]int // child pid -> parent pid
}

type shapeParent struct {
	seen     time.Time
	minutes  map[int64]int        // unix minute -> runs
	tools    map[string]time.Time // tool -> last run
	hints    map[string]string    // other signs of an agent, by kind
	kids     []shapeKid
	ordinary bool
	fired    bool
}

type shapeKid struct {
	pid int
	at  time.Time
}

// NewShape returns an empty Shape.
func NewShape() *Shape { return &Shape{parents: map[int]*shapeParent{}, kids: map[int]int{}} }

// Known reports whether a parent is remembered.
func (s *Shape) Known(pid int) bool { return s.parents[pid] != nil }

// Skip remembers that a parent is ordinary.
func (s *Shape) Skip(pid int, now time.Time) { s.parent(pid, now).ordinary = true }

// Forget drops a parent: its pid now runs another program, or exited.
func (s *Shape) Forget(pid int) {
	if p := s.parents[pid]; p != nil {
		for _, k := range p.kids {
			delete(s.kids, k.pid)
		}
		delete(s.parents, pid)
	}
}

// Hint records another sign that a process, or the parent of a child that
// is remembered, is an agent. kind is "model", "mcp" or "key".
func (s *Shape) Hint(pid int, kind, what string, now time.Time) {
	if parent, ok := s.kids[pid]; ok && s.parents[parent] != nil {
		s.parents[parent].hints[kind] = what
	}
	s.parent(pid, now).hints[kind] = what
}

// Run records that parent started the tool (in process child). It reports
// whether the parent now has the shape and a sign of an agent.
func (s *Shape) Run(parent, child int, tool string, now time.Time) bool {
	// What a shell of the parent's runs adds to the parent's tools.
	if gp, ok := s.kids[parent]; ok && s.parents[gp] != nil {
		s.parents[gp].tools[tool] = now
	}
	p := s.parent(parent, now)
	if p.ordinary {
		return false
	}
	for m := range p.minutes {
		if now.Unix()/60-m >= int64(shapeWindow/time.Minute) {
			delete(p.minutes, m)
		}
	}
	if len(p.minutes) == 0 {
		p.fired = false
	}
	for t, at := range p.tools {
		if now.Sub(at) >= shapeWindow {
			delete(p.tools, t)
		}
	}
	p.tools[tool] = now
	if s.kids[child] != parent { // a second exec of one process is one run
		p.minutes[now.Unix()/60]++
		s.kids[child] = parent
		p.kids = slices.DeleteFunc(append(p.kids, shapeKid{child, now}), func(k shapeKid) bool {
			if now.Sub(k.at) < shapeWindow {
				return false
			}
			delete(s.kids, k.pid)
			return true
		})
		// Keep the oldest half, which tell whether children are short-lived.
		if len(p.kids) > shapeKids {
			delete(s.kids, p.kids[shapeKids/2].pid)
			p.kids = slices.Delete(p.kids, shapeKids/2, shapeKids/2+1)
		}
	}
	runs, span := p.runs(now)
	return !p.fired && len(p.hints) > 0 && runs >= shapeRuns && len(p.tools) >= shapeTools &&
		len(p.minutes) >= shapeMinutes && span >= shapeSpan
}

// runs counts the runs in the window and how long they are spread over.
func (p *shapeParent) runs(now time.Time) (n int, span time.Duration) {
	first := now.Unix() / 60
	for m, c := range p.minutes {
		n, first = n+c, min(first, m)
	}
	return n, now.Sub(time.Unix(first*60, 0))
}

// Report returns the detection for a parent for which Run said true, or nil
// when its children are not short-lived. alive says whether a process is
// still running.
func (s *Shape) Report(pid int, name string, alive func(int) bool, now time.Time) *Detection {
	p := s.parents[pid]
	if p == nil {
		return nil
	}
	old, gone := 0, 0
	for _, k := range p.kids {
		if now.Sub(k.at) >= shortLived {
			old++
			if !alive(k.pid) {
				gone++
			}
		}
	}
	if old == 0 || gone*4 < old*3 {
		return nil
	}
	p.fired = true
	runs, span := p.runs(now)
	var names, hints []string
	for n := range p.tools {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, h := range p.hints {
		hints = append(hints, h)
	}
	sort.Strings(hints)
	ev := []string{fmt.Sprintf("%s started %d short-lived tool programs over %s", name, runs, span.Round(time.Minute)),
		"tools: " + joinCapped(names, 8)}
	return &Detection{Rule: RulePossibleAgent, Severity: Low, PID: pid,
		Title: "Possible agent: " + name + " keeps starting tools", Evidence: append(ev, hints...)}
}

// Sweep forgets parents that started nothing for a window.
func (s *Shape) Sweep(now time.Time) {
	for pid, p := range s.parents {
		if now.Sub(p.seen) >= shapeWindow {
			s.Forget(pid)
		}
	}
}

func (s *Shape) parent(pid int, now time.Time) *shapeParent {
	p := s.parents[pid]
	if p == nil {
		if len(s.parents) >= shapeParents {
			// Ordinary ones go first: a busy build must not push a possible
			// agent out.
			oldest, last := 0, (*shapeParent)(nil)
			for id, q := range s.parents {
				if last == nil || (q.ordinary && !last.ordinary) || (q.ordinary == last.ordinary && q.seen.Before(last.seen)) {
					oldest, last = id, q
				}
			}
			s.Forget(oldest)
		}
		p = &shapeParent{minutes: map[int64]int{}, tools: map[string]time.Time{}, hints: map[string]string{}}
		s.parents[pid] = p
	}
	p.seen = now
	return p
}
