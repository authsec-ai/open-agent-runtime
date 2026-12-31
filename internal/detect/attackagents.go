package detect

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Other AI attack agents than ARTEX. What identifies each was read in its
// source on 2026-12-31: vxcontrol/pentagi bfe9bf1, 0x4m4/hexstrike-ai
// d689933, Sycun/CyberStrikeAI 9e59870 and oritera/Cairn 8e7e0ea.
// docs/notes/attack-agents.md says what is and is not covered.
//
// High is only for what a process itself is (its program, arguments, script
// or folder) or a container: it can quarantine an agent. A variable alone is
// medium, since everything started from a shell that has it set inherits it.
type attackAgent struct {
	id, name string
	// programs are binaries, or scripts and modules run by an interpreter.
	programs []string
	// commands limit programs whose name others use too to these first
	// arguments, with the severity of each.
	commands map[string]string
	// paths are parts of the binary's path (a renamed copy in its image).
	paths []string
	// envNames and envPrefix are variable names only this program has.
	envNames  []string
	envPrefix string
	// container and image match container names and image names.
	container, image *regexp.Regexp
}

var attackAgents = []attackAgent{
	{
		id: "pentagi", name: "PentAGI (AI pentest agent)",
		programs:  []string{"pentagi"},                                   // Dockerfile ENTRYPOINT
		paths:     []string{"/opt/pentagi/bin/"},                         // Dockerfile
		envNames:  []string{"DOCKER_DEFAULT_IMAGE_FOR_PENTEST"},          // config.go; docker-compose.yml always sets it
		envPrefix: "PENTAGI_",                                            // docker-compose.yml and the installer
		container: regexp.MustCompile(`^pentagi$|pentagi-terminal-\d+$`), // docker-compose.yml; docker/client.go, after a tenant prefix
		image:     regexp.MustCompile(`(^|/)vxcontrol/pentagi(:|@|$)`),
	},
	{
		id: "hexstrike", name: "HexStrike AI (AI attack tool server)",
		programs:  []string{"hexstrike_server", "hexstrike_mcp"}, // the two scripts; Kali's package has commands of these names
		envPrefix: "HEXSTRIKE_",                                  // HEXSTRIKE_HOST, HEXSTRIKE_PORT
		container: regexp.MustCompile(`(^|[-_])hexstrike([-_]|$)`),
		image:     regexp.MustCompile(`(^|/)hexstrike[^/]*$`),
	},
	{
		id: "cyberstrikeai", name: "CyberStrikeAI (AI pentest agent)",
		programs:  []string{"cyberstrike-ai", "mcp_pent_claude_agent"},          // run.sh, Dockerfile; mcp-servers/
		envPrefix: "CYBERSTRIKE_",                                               // CYBERSTRIKE_CONTAINER is set in its image
		container: regexp.MustCompile(`^cyberstrike-ai$|^csai-p-[0-9a-f]{24}$`), // docker-compose.yml; pluginhub/runner/docker.go
		image:     regexp.MustCompile(`(^|/)cyberstrike-?ai(:|@|$)`),
	},
	{
		id: "cairn", name: "Cairn (AI pentest agent)",
		programs: []string{"cairn"}, // pyproject.toml. Other programs have this name.
		commands: map[string]string{"dispatch": High, "serve": Medium},
		// docker-compose.yaml; dispatcher/runtime/containers.py
		container: regexp.MustCompile(`^cairn-dispatcher$|^cairn-dispatch-`),
		image:     regexp.MustCompile(`(^|/)cairn-worker-container(:|@|$)`),
	},
}

// AttackAgent reports a known AI attack agent (other than ARTEX) in one
// process, or nil. It looks at names only and touches no file. The most severe
// sign counts: a variable of one, inherited from the shell, must not hide that
// the process is another.
func AttackAgent(p Process) *Detection {
	var found *Detection
	for i := range attackAgents {
		f := &attackAgents[i]
		sev, ev := f.process(p)
		if sev == "" || (found != nil && sev != High) {
			continue
		}
		found = &Detection{Rule: RuleAttackAgent, Severity: sev, Title: f.name + " is running",
			PID: p.PID, AgentID: f.id, Name: f.name, Evidence: ev}
		if sev == High {
			break
		}
	}
	return found
}

func (f *attackAgent) process(p Process) (sev string, ev []string) {
	raise := func(s, why string) {
		if sev != High {
			sev = s
		}
		ev = append(ev, why)
	}
	for _, want := range f.programs {
		args, ok := runs(p, want)
		if !ok {
			continue
		}
		if f.commands == nil {
			raise(High, "program "+want)
		} else if len(args) > 0 && f.commands[args[0]] != "" {
			raise(f.commands[args[0]], "program "+want+" "+args[0])
		}
		break
	}
	for _, d := range f.paths {
		if strings.Contains(p.Exe, d) {
			raise(High, "its binary is in "+d)
		}
	}
	var env []string
	for _, n := range p.EnvNames {
		n, _, _ = strings.Cut(n, "=") // never a value
		if slices.Contains(f.envNames, n) || (f.envPrefix != "" && strings.HasPrefix(n, f.envPrefix)) {
			env = append(env, n)
		}
	}
	if len(env) > 0 {
		sort.Strings(env)
		raise(Medium, "variables: "+joinCapped(env, 5))
	}
	return sev, ev
}

// runs reports whether a process runs program, as its binary or as the
// script or module of an interpreter, and with which arguments.
func runs(p Process, program string) (args []string, ok bool) {
	is := func(s string) bool { return stripScriptExt(strings.TrimSuffix(baseName(s), ".exe")) == program }
	if len(p.Args) > 0 {
		family := interpreterFamily(baseName(p.Args[0]))
		if family == "" && p.Exe != "" {
			family = interpreterFamily(baseName(p.Exe))
		}
		if family != "" {
			for i := 1; i < len(p.Args); i++ {
				switch a := p.Args[i]; {
				case interpreterCodeFlags[family][a]:
					return nil, false
				case a == "-m" && family == "python":
					if i+1 < len(p.Args) {
						mod, _, _ := strings.Cut(p.Args[i+1], ".")
						return p.Args[i+2:], strings.EqualFold(mod, program)
					}
					return nil, false
				case interpreterArgFlags[family][a]:
					i++
				case strings.HasPrefix(a, "-"):
				default:
					return p.Args[i+1:], is(a)
				}
			}
			return nil, false
		}
		if is(p.Args[0]) {
			return p.Args[1:], true
		}
	}
	if is(p.Exe) {
		if len(p.Args) > 0 {
			args = p.Args[1:]
		}
		return args, true
	}
	return nil, false
}

// Container is a running container.
type Container struct{ Name, Image string }

// AttackAgentContainers reports the containers of known AI attack agents
// other than ARTEX, one detection for each agent.
func AttackAgentContainers(cs []Container) []*Detection {
	var out []*Detection
	for _, f := range attackAgents {
		var hits []string
		for _, c := range cs {
			switch {
			case f.image.MatchString(strings.ToLower(c.Image)):
				hits = append(hits, c.Name+" (image "+c.Image+")")
			case f.container.MatchString(strings.ToLower(c.Name)):
				hits = append(hits, c.Name)
			}
		}
		if len(hits) > 0 {
			sort.Strings(hits)
			out = append(out, &Detection{Rule: RuleAttackAgent, Severity: High, Title: f.name + " containers are running",
				AgentID: f.id, Name: f.name, Key: f.id, Evidence: []string{"containers: " + joinCapped(hits, 5)}})
		}
	}
	return out
}
