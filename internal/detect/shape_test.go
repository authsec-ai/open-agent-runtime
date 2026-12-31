package detect

import (
	"strings"
	"testing"
	"time"
)

var agentTools = []string{"bash", "git", "grep", "cat", "curl", "go"}

// drive runs n tools of parent 100, one every step, and returns whether the
// shape was ever complete and the time it ended.
func drive(s *Shape, n int, step time.Duration, tools []string) (ready bool, now time.Time) {
	now = t0
	for i := 0; i < n; i++ {
		now = t0.Add(time.Duration(i) * step)
		if s.Run(100, 1000+i, tools[i%len(tools)], now) {
			ready = true
		}
	}
	return ready, now
}

func TestShape(t *testing.T) {
	for _, c := range []struct {
		name  string
		n     int
		step  time.Duration
		tools []string
		hint  bool
		want  bool
	}{
		{"an agent loop", 14, 40 * time.Second, agentTools, true, true},
		{"no sign of an agent", 40, 40 * time.Second, agentTools, false, false},
		{"a burst, as a script's", 200, time.Second, agentTools, true, false},
		{"one tool over and over", 40, 40 * time.Second, []string{"curl"}, true, false},
		{"three tools", 40, 40 * time.Second, []string{"curl", "grep", "cat"}, true, false},
		{"too few runs", 11, time.Minute, agentTools, true, false},
		{"too slow", 40, 4 * time.Minute, agentTools, true, false},
	} {
		s := NewShape()
		if c.hint {
			s.Hint(100, "key", "has LLM key variable", t0)
		}
		if got, _ := drive(s, c.n, c.step, c.tools); got != c.want {
			t.Errorf("%s: ready %v, want %v", c.name, got, c.want)
		}
	}
}

func TestShapeReport(t *testing.T) {
	s := NewShape()
	s.Run(100, 999, "git", t0)
	s.Hint(999, "model", "connects to api.openai.com", t0) // a child's connection counts
	ready, now := drive(s, 14, 40*time.Second, agentTools)
	if !ready {
		t.Fatal("not ready")
	}
	if d := s.Report(100, "worker", func(int) bool { return true }, now); d != nil {
		t.Fatalf("children that stay are not tools: %+v", d)
	}
	d := s.Report(100, "worker", func(int) bool { return false }, now)
	if d == nil || d.Rule != RulePossibleAgent || d.Severity != Low || !strings.Contains(strings.Join(d.Evidence, ";"), "api.openai.com") {
		t.Fatalf("detection %+v", d)
	}
	if s.Run(100, 5000, "git", now.Add(time.Minute)) {
		t.Error("reported again while still active")
	}
}

func TestShapeBounded(t *testing.T) {
	s := NewShape()
	for i := 0; i < 5000; i++ {
		s.Run(10+i%1000, 100000+i, "git", t0.Add(time.Duration(i)*time.Second))
	}
	if len(s.parents) > shapeParents || len(s.kids) > shapeParents*shapeKids {
		t.Fatalf("parents %d kids %d", len(s.parents), len(s.kids))
	}
	s.Sweep(t0.Add(24 * time.Hour))
	if len(s.parents) != 0 || len(s.kids) != 0 {
		t.Fatalf("after sweep: %d %d", len(s.parents), len(s.kids))
	}
}

func TestOrdinary(t *testing.T) {
	p := func(comm string, args ...string) Process { return Process{Comm: comm, Args: args} }
	init, shell := p("systemd"), p("bash")
	worker := p("python3", "python3", "worker.py")
	for _, c := range []struct {
		name  string
		chain []Process
		want  bool
	}{
		{"a script from a shell", []Process{worker, shell, p("sshd"), init}, false},
		{"a service", []Process{p("mydaemon"), init}, false},
		{"a script in tmux", []Process{worker, shell, p("tmux: server", "tmux"), init}, false},
		{"a script in an editor's terminal", []Process{worker, shell, p("code"), init}, false},
		{"a script in a container", []Process{worker, p("containerd-shim"), init}, false},
		{"interactive shell", []Process{shell, p("gnome-terminal-")}, true},
		{"login shell", []Process{p("zsh", "-zsh"), p("login")}, true},
		{"terminal", []Process{p("alacritty"), init}, true},
		{"tmux", []Process{p("tmux: server", "tmux"), init}, true},
		{"sshd", []Process{p("sshd-session"), p("sshd"), init}, true},
		{"cron", []Process{p("cron"), init}, true},
		{"a cron job's script", []Process{worker, shell, p("cron"), init}, true},
		{"systemd", []Process{init}, true},
		{"make", []Process{p("make"), shell}, true},
		{"a tool under make", []Process{worker, p("make"), shell}, true},
		{"ninja", []Process{p("ninja"), shell}, true},
		{"cargo", []Process{p("cargo"), shell}, true},
		{"npm", []Process{p("npm run build", "npm run build"), shell}, true},
		{"npm by script", []Process{p("node", "node", "/usr/lib/node_modules/npm/bin/npm-cli.js", "ci"), shell}, true},
		{"vite", []Process{p("node", "node", "/w/node_modules/.bin/vite"), shell}, true},
		{"pytest", []Process{p("python3", "python3", "-m", "pytest"), shell}, true},
		{"github runner", []Process{worker, shell, p("Runner.Worker"), init}, true},
		{"gitlab runner", []Process{p("gitlab-runner"), init}, true},
		{"jenkins agent", []Process{p("java", "java", "-jar", "/var/agent.jar"), init}, true},
		{"editor", []Process{p("code"), init}, true},
		{"an editor's extension", []Process{p("node", "node", "ext.js"), p("code"), init}, true},
		{"language server", []Process{p("gopls"), p("code")}, true},
		{"language server by name", []Process{p("yaml-language-server"), init}, true},
		{"dockerd", []Process{p("dockerd"), init}, true},
		{"containerd-shim", []Process{p("containerd-shim"), init}, true},
		{"monitoring", []Process{p("telegraf"), init}, true},
		{"a monitoring plugin", []Process{worker, p("datadog-agent"), init}, true},
		{"watch", []Process{p("watch"), shell}, true},
		{"nodemon", []Process{p("node", "node", "/x/bin/nodemon.js"), shell}, true},
		{"git", []Process{p("git"), shell}, true},
		{"git hook", []Process{worker, shell, p("git"), shell}, true},
		{"pre-commit", []Process{p("python3", "python3", "/usr/bin/pre-commit"), shell}, true},
		{"ansible", []Process{p("python3", "python3", "/usr/bin/ansible-playbook", "x.yml"), shell}, true},
	} {
		if got := Ordinary(c.chain); got != c.want {
			t.Errorf("%s: ordinary %v, want %v", c.name, got, c.want)
		}
	}
}

func TestShapeKeepsWorkerThroughABuild(t *testing.T) {
	s := NewShape()
	s.Hint(100, "key", "has LLM key variable", t0)
	for i := 0; i < 3*shapeParents; i++ {
		s.Skip(1000+i, t0.Add(time.Second))
	}
	if !s.Known(100) {
		t.Fatal("ordinary parents pushed a possible agent out")
	}
}
