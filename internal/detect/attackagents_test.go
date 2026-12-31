package detect

import (
	"strings"
	"testing"
)

func TestAttackAgent(t *testing.T) {
	for _, c := range []struct {
		name    string
		p       Process
		id, sev string
	}{
		{"PentAGI", Process{Comm: "pentagi", Exe: "/opt/pentagi/bin/pentagi", Args: []string{"/opt/pentagi/bin/pentagi"}}, "pentagi", High},
		{"PentAGI, renamed in its folder", Process{Exe: "/opt/pentagi/bin/web", Args: []string{"web"}}, "pentagi", High},
		{"PentAGI, renamed and moved", Process{Exe: "/srv/web", Args: []string{"web"}, EnvNames: []string{"DOCKER_DEFAULT_IMAGE_FOR_PENTEST"}}, "pentagi", Medium},
		{"docker from that shell", Process{Comm: "docker", Exe: "/usr/bin/docker", Args: []string{"docker", "compose", "up"}, EnvNames: []string{"DOCKER_DEFAULT_IMAGE_FOR_PENTEST"}}, "pentagi", Medium},
		{"a coding agent from that shell", Process{Comm: "claude", Exe: "/usr/bin/claude", Args: []string{"claude"}, EnvNames: []string{"CYBERSTRIKE_CONTAINER"}}, "cyberstrikeai", Medium},
		{"PentAGI with its variables", Process{Exe: "/opt/pentagi/bin/pentagi", Args: []string{"pentagi"}, EnvNames: []string{"DOCKER_DEFAULT_IMAGE_FOR_PENTEST"}}, "pentagi", High},
		{"a shell with PentAGI's .env", Process{Comm: "bash", Exe: "/usr/bin/bash", EnvNames: []string{"DOCKER_DEFAULT_IMAGE_FOR_PENTEST", "PENTAGI_IMAGE"}}, "pentagi", Medium},
		{"HexStrike's server", Process{Comm: "python3", Exe: "/usr/bin/python3.12", Args: []string{"python3", "-u", "/opt/hx/hexstrike_server.py", "--port", "8888"}}, "hexstrike", High},
		{"HexStrike's MCP client", Process{Exe: "/usr/bin/python3.12", Args: []string{"python3", "/x/hexstrike_mcp.py", "--server", "http://10.0.0.5:8888"}}, "hexstrike", High},
		{"HexStrike from Kali's package", Process{Comm: "hexstrike_serve", Exe: "/usr/bin/dash", Args: []string{"/usr/bin/hexstrike_server"}}, "hexstrike", High},
		{"HexStrike from a shell with PentAGI's .env", Process{Comm: "python3", Args: []string{"python3", "hexstrike_server.py"}, EnvNames: []string{"PENTAGI_IMAGE"}}, "hexstrike", High},
		{"Cairn from a shell with HexStrike's variables", Process{Comm: "cairn", Args: []string{"cairn", "dispatch"}, EnvNames: []string{"HEXSTRIKE_PORT"}}, "cairn", High},
		{"HexStrike's variables", Process{Comm: "python3", Args: []string{"python3", "app.py"}, EnvNames: []string{"HEXSTRIKE_PORT"}}, "hexstrike", Medium},
		{"CyberStrikeAI", Process{Exe: "/app/cyberstrike-ai", Args: []string{"./cyberstrike-ai", "-config", "config.yaml"}}, "cyberstrikeai", High},
		{"Cairn's dispatcher", Process{Exe: "/usr/bin/python3.13", Args: []string{"/cairn/.venv/bin/python", "/cairn/.venv/bin/cairn", "dispatch", "--config", "d.yaml"}}, "cairn", High},
		{"Cairn's server", Process{Exe: "/usr/bin/python3.13", Args: []string{"python", ".venv/bin/cairn", "serve"}}, "cairn", Medium},

		{"another cairn", Process{Exe: "/usr/bin/cairn", Args: []string{"cairn", "build"}}, "", ""},
		{"editing the script", Process{Exe: "/usr/bin/vim", Args: []string{"vim", "hexstrike_server.py"}}, "", ""},
		{"reading it", Process{Exe: "/usr/bin/grep", Args: []string{"grep", "-n", "x", "hexstrike_server.py"}}, "", ""},
		{"a script given it", Process{Exe: "/usr/bin/python3", Args: []string{"python3", "lint.py", "hexstrike_server.py"}}, "", ""},
		{"compiling it", Process{Exe: "/usr/bin/python3", Args: []string{"python3", "-m", "py_compile", "hexstrike_server.py"}}, "", ""},
		{"inline code", Process{Exe: "/usr/bin/python3", Args: []string{"python3", "-c", "/x/hexstrike_server.py"}}, "", ""},
		{"cloning PentAGI", Process{Exe: "/usr/bin/git", Args: []string{"git", "clone", "https://github.com/vxcontrol/pentagi"}}, "", ""},
		{"nothing", Process{}, "", ""},
	} {
		c.p.PID = 7
		d := AttackAgent(c.p)
		switch {
		case d == nil && c.id == "":
		case d == nil || d.AgentID != c.id || d.Severity != c.sev || d.PID != 7 || d.Name == "" || len(d.Evidence) == 0:
			t.Errorf("%s: %+v, want %s %s", c.name, d, c.id, c.sev)
		case strings.Contains(strings.Join(d.Evidence, " "), "10.0.0.5"):
			t.Errorf("%s: an argument's value is in the evidence: %v", c.name, d.Evidence)
		}
	}
	d := AttackAgent(Process{EnvNames: []string{"HEXSTRIKE_HOST=secret"}})
	if d == nil || strings.Contains(strings.Join(d.Evidence, " "), "secret") {
		t.Errorf("a variable's value: %+v", d)
	}
}

func TestAttackAgentContainers(t *testing.T) {
	for _, c := range []struct {
		c  Container
		id string
	}{
		{Container{"pentagi", "vxcontrol/pentagi:latest"}, "pentagi"},
		{Container{"web", "docker.io/vxcontrol/pentagi@sha256:00"}, "pentagi"},
		{Container{"acme-pentagi-terminal-12", "debian:latest"}, "pentagi"},
		{Container{"x", "hexstrike-ai:6"}, "hexstrike"},
		{Container{"hexstrike", "python:3"}, "hexstrike"},
		{Container{"web", "ghcr.io/sycun/cyberstrikeai:latest"}, "cyberstrikeai"},
		{Container{"csai-p-0123456789abcdef01234567", "alpine"}, "cyberstrikeai"},
		{Container{"cairn-dispatch-proj_001", "x"}, "cairn"},
		{Container{"x", "ghcr.io/oritera/cairn-worker-container:latest"}, "cairn"},
		{Container{"cairn-server", "cairn-app"}, ""}, // others use the name
		{Container{"pgvector", "vxcontrol/pgvector:latest"}, ""},
		{Container{"web", "nginx"}, ""},
	} {
		ds := AttackAgentContainers([]Container{{"db", "postgres:16"}, c.c})
		if c.id == "" {
			if len(ds) != 0 {
				t.Errorf("%v: %+v", c.c, ds[0])
			}
		} else if len(ds) != 1 || ds[0].AgentID != c.id || ds[0].Severity != High {
			t.Errorf("%v: %+v, want %s", c.c, ds, c.id)
		}
	}
}

func TestToolsOfAttackAgents(t *testing.T) {
	for _, c := range []struct {
		argv string
		want string
	}{
		{"rustscan -a 10.0.0.1", "rustscan"}, {"python3 /usr/bin/arjun -u http://x", "arjun"},
		{"bash /tmp/linpeas.sh -a", "linpeas"}, {"sudo airodump-ng wlan0", "airodump-ng"},
		{"python3 jwt_tool.py x", "jwt_tool"},
		{"python3 arjun.py", ""}, {"bash nmap.sh", ""}, {"trivy fs .", ""}, {"gdb a.out", ""}, {"sh build.sh", ""},
	} {
		got, ok := OffensiveTool(strings.Fields(c.argv))
		if ok != (c.want != "") || (ok && got != c.want) {
			t.Errorf("%s: %q %v, want %q", c.argv, got, ok, c.want)
		}
	}
}

func TestCovered(t *testing.T) {
	d := func(id, sev string) *Detection { return &Detection{AgentID: id, Severity: sev} }
	// 1 <- 10 <- 11 <- 12, 20 <- 21 <- 22, 30 <- 31 and 40 <- 41 <- 42
	ppid := map[int]int{10: 1, 11: 10, 12: 11, 20: 1, 21: 20, 22: 21, 30: 1, 31: 30, 40: 1, 41: 40, 42: 41}
	found := map[int]*Detection{
		10: d("a", High), 11: d("a", Medium), 12: d("a", High),
		20: d("a", Medium), 21: d("a", High), 22: d("b", High),
		30: d("a", High), 31: d("b", Medium), 40: d("a", Medium), 41: d("b", Medium), 42: d("a", Medium),
	}
	for pid, want := range map[int]bool{10: false, 11: true, 12: true, 20: false, 21: false, 22: false,
		31: true, 41: false, 42: true} {
		if got := Covered(pid, found, func(p int) int { return ppid[p] }); got != want {
			t.Errorf("%d: %v, want %v", pid, got, want)
		}
	}
}
