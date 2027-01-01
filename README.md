# Open Agent Runtime

Open Agent Runtime finds the AI agents on a machine (Claude Code, Codex,
Cursor, Copilot, Gemini CLI and others), shows what each one may do without
asking, records what it really does, and enforces a policy on it: which hosts
it may reach, which files it may open, which commands and programs it may run.

It is one binary, `open-agent-runtime`. It works on its own, with nothing sent
anywhere, or connected to the [AuthSec](https://authsec.ai) console.

Free and open source under the [Apache License 2.0](LICENSE).

> Until v0.2.0 this program was called `authsec-cli` (AuthSec Agent Kit).
> See [Upgrading from authsec-cli](#upgrading-from-authsec-cli).

## Contents

- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Platforms and requirements](#platforms-and-requirements)
- [Install, upgrade, uninstall](#install)
- [Find agents](#find-agents)
- [Scan settings for risks](#scan-settings-for-risks)
- [Known vulnerabilities](#known-vulnerabilities)
- [Record what agents do](#record-what-agents-do)
- [Policies](#policies)
- [Enforcement](#enforcement)
- [Threat detections](#threat-detections)
- [Logs and SIEM](#logs-and-siem)
- [Agents in AWS and Azure](#agents-in-aws-and-azure)
- [AuthSec console](#authsec-console)
- [Reference](#reference): commands, files, variables, exit codes, JSON
- [Security and limits](#security-and-limits)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [License](#license)

## Quick start

On Linux, from nothing to an enforced policy:

```sh
# 1. Install
curl -fsSL https://github.com/authsec-ai/open-agent-runtime/releases/latest/download/install.sh | sudo sh

# 2. Look: nothing is changed, nothing is sent
open-agent-runtime agents                    # AI agents running now, and installed
open-agent-runtime scan                      # their settings, MCP servers and risks

# 3. Record: a systemd service follows the agents
sudo open-agent-runtime daemon install
sudo open-agent-runtime access               # after some use: files, hosts, services, programs

# 4. Write policies from what was seen, and review them
sudo open-agent-runtime policy generate      # ./policies/<agent>.yaml, all in monitor mode
open-agent-runtime policy edit claude-code   # opens $EDITOR, checks the file when you save
sudo open-agent-runtime policy check         # validates, and replays recent activity

# 5. Enforce: set "mode: enforce" in the file, then give it to the service
sudo install -D -m 644 -t /etc/authsec/policies policies/claude-code.yaml
sudo open-agent-runtime enforce reload
sudo open-agent-runtime enforce claude install   # Claude Code: check every tool call
sudo open-agent-runtime enforce status
```

To stop an agent at once: `sudo open-agent-runtime quarantine claude-code`.
To let it go on: `sudo open-agent-runtime release claude-code`.

## How it works

```text
        AI agents and everything they start
   (Claude Code, Codex, Cursor, unknown agents ...)
        │                                  ▲
        │ programs, connections,           │ nftables, BPF LSM, cgroup freezer,
        │ DNS answers, file opens          │ process kill, Landlock, Claude Code hook
        ▼                                  │
 ┌──────────────┐    ┌─────────────────────┴───────────────────┐
 │ eBPF sensor  │───▶│ daemon (systemd service, root)          │
 │ (or polling) │    │  recognises agents, follows their       │
 └──────────────┘    │  process trees, decides by policy,      │
                     │  runs detections                        │
                     └───┬──────────────┬──────────────┬───────┘
                         ▼              ▼              ▼
                    event log        SIEM          AuthSec console
                    (JSON lines)     (optional)    (optional)
                         │
                         ▼
             access · logs · policy generate · policy check
```

1. **Recognise.** Running processes are matched by binary name, install path or
   npm package. An editor counts once its AI features talk to a model API. Any
   other process that talks to a model API is reported as an unknown agent.
2. **Follow.** The daemon tracks the agent and every process it starts, and
   writes what they do to a local log: programs run, outgoing connections, and
   files opened. File opens are recorded for agent processes only.
3. **Decide.** Each action is compared with the agent's policy, a YAML file.
   In `monitor` mode the daemon logs what it would have blocked. In `enforce`
   mode it blocks.
4. **Enforce.** Each agent's process tree sits in its own cgroup. The kernel
   applies the network rules (nftables) and the program list (BPF LSM) to that
   cgroup, so an agent cannot opt out. Agents started with `run --enforce` also
   get file rules (Landlock).
5. **Report.** The log can be read locally, sent to a SIEM, or shown in the
   AuthSec console.

`agents`, `scan`, `policy` and `detect` work without the daemon. Following,
network blocking, the program list and quarantine need it.

## Platforms and requirements

| | Linux (amd64, arm64) | macOS (Apple silicon) | Windows (amd64) |
|---|---|---|---|
| `agents`, `scan`, `policy` | yes | yes | preview, known gaps |
| Claude Code hook | yes | yes | no |
| Daemon | eBPF, or polling | polling, run in the foreground | no |
| Network, program and file enforcement, quarantine | yes | no | no |
| AuthSec console | yes | no | no |
| `cloud` | yes | yes | yes |

Macs with Intel processors are not built.

What each Linux feature needs:

| Feature | Needs |
|---|---|
| `agents`, `scan`, `policy` | nothing; root shows the agents of every user |
| eBPF sensor | root, kernel 5.8 or later with BTF; otherwise the daemon polls every 5 seconds |
| Network rules, quarantine | root, cgroup v2, nftables |
| Program list | root, BTF, and `bpf` in `/sys/kernel/security/lsm` (Ubuntu 24.04 and later have it) |
| `run --enforce` | Landlock; no root |
| `daemon install` | systemd |

The service is capped at 128 MB of memory and 20% of one CPU. Measured use is
22 to 27 MB resident and under 2% of one core.

## Install

```sh
curl -fsSL https://github.com/authsec-ai/open-agent-runtime/releases/latest/download/install.sh | sudo sh
```

The script downloads the binary for this machine from the latest release,
checks it against the release's `SHA256SUMS`, and installs
`/usr/local/bin/open-agent-runtime`. It also makes `authsec-cli`, the old name,
a link to it. It starts nothing.

To install somewhere else, without root:

```sh
curl -fsSL https://github.com/authsec-ai/open-agent-runtime/releases/latest/download/install.sh \
  | OPEN_AGENT_RUNTIME_BINDIR="$HOME/.local/bin" sh
```

**By hand:** download `open-agent-runtime-<os>-<arch>` and `SHA256SUMS` from
the [releases page](https://github.com/authsec-ai/open-agent-runtime/releases),
run `sha256sum --ignore-missing -c SHA256SUMS`, make the file executable, and
move it onto your `PATH`. On Windows, use `open-agent-runtime-windows-amd64.exe`.

**From source** (Go 1.23 or later):

```sh
git clone https://github.com/authsec-ai/open-agent-runtime
cd open-agent-runtime && make build     # bin/open-agent-runtime
```

**Shell completion:** `open-agent-runtime completion bash|zsh|fish|powershell`.

### Run it as a service

```sh
sudo open-agent-runtime daemon install   # writes and starts open-agent-runtime.service
open-agent-runtime daemon status
```

To change the service's options, run `daemon install` again with **all** the
options you want. It replaces the old options and restarts the service:

```sh
sudo open-agent-runtime daemon install --quarantine-threats --siem syslog+tls://siem.example.com:6514
```

### Upgrade

Run the install script again, then `sudo systemctl restart open-agent-runtime`.

### Upgrading from authsec-cli

```sh
curl -fsSL https://github.com/authsec-ai/open-agent-runtime/releases/latest/download/install.sh | sudo sh
sudo open-agent-runtime daemon install   # only if you ran the service
```

`daemon install` without options stops `authsec-agent-kit.service`, starts
`open-agent-runtime.service` with the same options, and keeps the old unit as
`/etc/authsec/authsec-agent-kit.service.old`. If the new service does not
start, the old one is started again. Policies, logs, quarantines, the console
connection and the machine's identity in the console stay as they are.

The command `authsec-cli` keeps working through the link, so existing scripts
and Claude Code hooks are not broken. These names changed; update whatever
reads them:

| | Before | Now |
|---|---|---|
| Service | `authsec-agent-kit.service` | `open-agent-runtime.service` |
| JSON `schema` | `authsec-cli.<name>/v1` | `open-agent-runtime.<name>/v1` |
| CEF product | `Agent Kit` | `Open Agent Runtime` |
| Syslog app name | `authsec-agentkit` | `open-agent-runtime` |
| Splunk sourcetype | `authsec:agentkit` | `authsec:open-agent-runtime` |
| Version field in SIEM events | `agentkit_version` | `runtime_version` |
| Install script variables | `AUTHSEC_CLI_BASE`, `AUTHSEC_CLI_BINDIR` (still accepted) | `OPEN_AGENT_RUNTIME_BASE`, `OPEN_AGENT_RUNTIME_BINDIR` |
| Go module | `github.com/authsec-ai/authsec-cli` | `github.com/authsec-ai/open-agent-runtime` |

Unchanged on purpose: the folders `/etc/authsec`, `/var/lib/authsec` and
`/run/authsec`, the policy format `authsec.ai/v1`, and the `AUTHSEC_*`
variables.

### Uninstall

```sh
sudo open-agent-runtime enforce claude uninstall   # if you installed the hook
sudo open-agent-runtime daemon uninstall           # removes the service and its network rules
sudo rm /usr/local/bin/open-agent-runtime /usr/local/bin/authsec-cli
```

Policies in `/etc/authsec` and the log in `/var/lib/authsec` are kept. Delete
those folders if you no longer need them.

Remove the agents' hooks **before** the binary (`enforce claude uninstall`,
`enforce tools uninstall --all`). The hooks fail closed: with the binary gone,
these agents block every tool call.

## Find agents

```sh
open-agent-runtime agents                 # running and installed
sudo open-agent-runtime agents            # the agents of every user
open-agent-runtime agents --watch 5s      # print agents as they start and stop
open-agent-runtime agents --json
```

```text
Running AI agents on devbox: 1

  Goose  [known]  pid 10327  user dev
      started by:  terminal (bash)
      binary:      /usr/bin/bash
      why:         binary goose
      processes:   1 more started by it

Installed, not running:
  Claude Code          ~/.claude
  Codex                ~/.codex
```

| Label | Meaning |
|---|---|
| `known` | matched a signature: binary name, install path or npm package |
| `likely` | not a known agent, but it talks to a model API |
| `possible` | an interpreter that holds a model API key, with no model traffic seen; shown with `--all` |

**Recognised by name:** Claude Code, Claude Desktop, Codex, Gemini CLI, GitHub
Copilot, Cursor, Windsurf, VS Code and Zed AI features, Aider, OpenCode, Goose,
OpenClaw, Amp, Qwen Code, Kiro, the model servers Ollama and LM Studio, and
ARTEX, PentAGI and CyberStrikeAI (reported as threats). Web browsers are left out.

The model API hosts are looked up in DNS so that connections to them can be
recognised. `--no-dns` skips that.

## Scan settings for risks

```sh
open-agent-runtime scan                             # home directory and the projects agents list
open-agent-runtime scan --project ~/work/shop       # also this project
open-agent-runtime scan --only mcp,policies
open-agent-runtime scan --json > report.json        # with the reason behind each signal
```

```text
Claude Code  (1 policy · 1 extension · 2 MCP servers)
  KIND       NAME                    SCOPE    WHERE                    SIGNALS
  policy     permissions             user     ~/.claude/settings.json  auto_approve_shell, broad_allow
  extension  hook PostToolUse[Edit]  user     ~/.claude/settings.json  hook_runs_command
  mcp        docs                    project  ~/work/shop/.mcp.json    -
  mcp        github                  project  ~/work/shop/.mcp.json    mcp_unpinned, secret_in_mcp_env
```

| Signal | Meaning |
|---|---|
| `auto_approve_shell` | the agent may run shell commands without asking |
| `broad_allow` | an allow rule pre-approves a whole tool |
| `hook_runs_command` | a hook runs a shell command on agent events |
| `mcp_unpinned` | an MCP server is fetched without a pinned version, so each start may run different code |
| `secret_in_mcp_env` | an MCP server is given a credential |

A scan reads only the files that `open-agent-runtime catalogue` lists: the
settings of Claude Code, Codex, VS Code and Copilot, Cursor, Gemini CLI, Claude
Desktop and Windsurf. It sends nothing and makes no network requests. Secret
values are never printed; credentials are reported by name. Files over 1 MiB
are skipped.

## Known vulnerabilities

```sh
open-agent-runtime vulnerabilities                    # the versions found; nothing is sent
open-agent-runtime vulnerabilities --online           # look them up in OSV
open-agent-runtime vulnerabilities --online --fail-on high --json
```

```text
git  mcp-server-git 2025.12.18
    ~/work/shop/.mcp.json
    MEDIUM    CVE-2026-27735  mcp-server-git : Path traversal in git_add allows ...  (fixed in 2026.1.14)
    Update to 2026.1.14.

docs  mcp-remote  (version not known)
    ~/work/shop/.mcp.json

1 known vulnerabilities in 1 of the 1 checked; 1 could not be checked because the version is not known.
```

It covers the agents that are running or on the `PATH`, and the MCP servers that
are running or in the settings a scan reads. It only reports: nothing is changed
or blocked.

- `--online` sends the package names and versions it lists to
  [OSV](https://osv.dev), a public database, and nothing else. `--api` uses your
  own copy of the service instead.
- A version comes from the install path, the package's own `package.json` or
  `.dist-info`, or the version fixed in an MCP server's settings. No program is
  run to ask for it.
- An MCP server without a fixed version is fetched anew at each start, so it is
  listed as not known. Fix its version to have it checked.
- A server started through a runner such as `tsx` or `npm exec` is listed
  without a package, because the runner's own version says nothing about it.
- "Update to" is the lowest version that none of the listed problems affects,
  apart from those with no fixed version.
- Packages from npm and PyPI are looked up. Container images, the packages a
  package depends on, editors and desktop apps are not.
- "No known vulnerabilities" means that OSV lists none for that version.
- `--fail-on` exits with 1 when one is that severe or worse, or has no severity.

## Record what agents do

With the service running, `access` summarises the log per agent. The service's
log belongs to root, so use `sudo`:

```sh
sudo open-agent-runtime access                        # every agent
sudo open-agent-runtime access claude-code --since 24h
sudo open-agent-runtime access --json > access.json
```

```text
Goose  (running)  seen Dec 31 08:08 – Dec 31 08:08  pids [10327]
  services:  github, internet, llm
  network (3):
    github           api.github.com:443  ×1
    internet         example.com:443  ×2
    llm              api.openai.com:443  ×1
  files (18; 2 written, 1 credential files):
    !! read  /home/dev/.aws/credentials
       write /home/dev/work/shop/notes.txt
       read  /home/dev/work/shop/.git/config
  programs (4):
    curl           ×20   curl -s -m 3 -o /dev/null https://example.com/
    git            ×10   git -C /home/dev/work/shop status
```

`!!` marks credential files. Destinations are grouped into services: model
providers, databases, Redis, Vault, GitHub, cloud APIs and others.

To try the daemon without a service, run `sudo open-agent-runtime daemon` in a
terminal. Without root it polls the process table, sees only your own
processes, and blocks nothing.

## Policies

A policy is one YAML file per agent. Agents without one use the file whose
`agent.id` is `"*"`.

```sh
sudo open-agent-runtime policy generate               # one file per agent, from what it did
open-agent-runtime policy edit claude-code            # $EDITOR, checked when you save
sudo open-agent-runtime policy check                  # validate, and replay the last 24 hours
open-agent-runtime policy test claude-code --command "git push origin main"
open-agent-runtime policy test claude-code --file ~/.aws/credentials
open-agent-runtime policy test claude-code --host example.com --port 443
```

`policy generate` writes monitor-mode policies that block nothing yet. They
allow the destinations and folders the agent used, deny credential stores
(`~/.ssh`, `~/.aws`, `~/.kube` and others) and destructive commands, and ask
before infrastructure changes and `git push`. Your edits are kept unless you
use `--force`.

The commands above work on `./policies`; `--dir` names another folder. The
service reads `/etc/authsec/policies`, once a minute or on
`sudo open-agent-runtime enforce reload`.

### Policy format

```yaml
apiVersion: authsec.ai/v1
kind: AgentPolicy
agent:
  id: claude-code            # from `agents --json`; "*" covers every agent without a policy
mode: monitor                # monitor: log only | enforce: block

network:                     # where it may connect
  default: deny
  allow:
    - { host: api.anthropic.com, port: 443 }
    - { host: "*.github.com", port: 443 }
    - { cidr: 10.0.0.0/8 }   # no port: every port
  deny:
    - { host: gist.github.com }

filesystem:                  # path prefixes
  mode: observe              # for agents already running: observe | rehearse | enforce
  read_write: ["{project}"]
  read_only: [/etc, "{home}/.gitconfig"]
  deny: ["{home}/.ssh", "{home}/.aws"]

commands:                    # shell commands; * matches any text
  default: allow
  ask: ["git push*", "terraform apply*"]
  deny: ["sudo *", "rm -rf ~", "curl *|*sh"]

programs:                    # binaries it may start, checked by the kernel
  mode: observe              # observe | rehearse | enforce
  allow: [/usr/bin/git, "/usr/lib/git-core/*", "{home}/.nvm/**"]

mcp_servers:                 # MCP servers it may load, by name
  default: deny
  allow: [github]
```

- `deny` wins over `ask`, and `ask` wins over `allow`. Anything not listed gets
  the section's `default`.
- `{home}` is the user's home directory and `{project}` is the project the
  agent works in.
- A command line is split into its simple commands, and each one is checked:
  `cd app && git push` and `bash -c "git push"` both match `git push*`. `deny`
  and `ask` rules also look behind wrappers such as `env`, `timeout` and
  `nohup`, so `env sudo id` matches `sudo *`.
- In `programs`, `*` matches within one folder and `**` at any depth.
- Unknown keys are errors, so a typo cannot weaken a policy silently. A file
  with errors is not applied, and its agent does not fall back to the `"*"`
  policy: the last usable version goes on, also after a restart of the service.

## Enforcement

A policy with `mode: enforce` is applied as follows:

| What | Agents already running (service, root) | Started with `run --enforce` |
|---|---|---|
| Network | only the policy's hosts and ports | the same with the service; without it, only the policy's TCP ports |
| Commands | a denied program is killed as soon as it starts | the same, with the service |
| Programs | an unlisted binary is refused before it runs | the same, with the service |
| Files | only the policy's paths, once [`filesystem.mode`](#files-of-a-running-agent) is armed; until then logged | only the policy's paths |
| MCP servers | Claude Code only, through its hook | Claude Code only, through its hook |
| `ask` rules | Claude Code asks you; for other agents they are logged | the same |

```text
$ sudo open-agent-runtime enforce status
enforcement:  on
policies:     goose

agents running: 1
  Goose                    pid 10924    ENFORCED by goose, 5 allowed addresses
```

### Quarantine

```sh
sudo open-agent-runtime quarantine codex    # every running and future instance
sudo open-agent-runtime quarantine 4242     # one process
sudo open-agent-runtime release codex
```

A quarantined agent is frozen and has no network. Quarantines survive a restart
of the service; one by pid ends with its process. `release` lifts only the quarantine: the agent's policy stays
in force.

A restart also keeps what an exited agent left running under its rules, for as
long as it runs: frozen until released if it was quarantined, and held to the
policy while that still enforces (after `run --enforce`: while there is a
policy). A quarantine by name reaches it too, and `enforce status` lists it.

### Claude Code

```sh
sudo open-agent-runtime enforce claude show       # print the settings file without writing it
sudo open-agent-runtime enforce claude install
sudo open-agent-runtime enforce claude uninstall
```

This writes `/etc/claude-code/managed-settings.d/50-authsec.json`, which makes
Claude Code check every tool call (commands, files, web requests, MCP tools)
with the policy before it runs. It applies to sessions started afterwards.

- It needs Claude Code 2.1.295 or later, and the file sets that as the minimum.
- It fails closed: if the check cannot run, the call is blocked.
- If the machine also gets Claude Code settings from an admin console or MDM,
  that source must set `managedSourcesBehavior: "merge"`, or this file is
  ignored.

### Codex, Gemini CLI, Copilot and Cursor

```sh
open-agent-runtime enforce tools show codex              # print the files without writing them
sudo open-agent-runtime enforce tools install codex      # or gemini-cli, copilot, cursor, --all
open-agent-runtime enforce tools status
sudo open-agent-runtime enforce tools uninstall codex
```

This adds a hook to the agent's machine-wide settings, on Linux and macOS. Before
a tool runs, the hook applies the agent's policy to its shell command, files, web
address or MCP server. It blocks only when the policy's mode is `enforce`; other
settings in the file are kept. It applies to sessions started afterwards.
A file that cannot be changed is reported, the other agents are still done, and
the command exits non-zero. `uninstall` does not touch a file without the hook.

| Agent | File | A command that needs approval (`ask`) |
|---|---|---|
| Codex | `/etc/codex/hooks.json`, `/etc/codex/requirements.toml` | refused: Codex hooks cannot ask |
| Gemini CLI | `/etc/gemini-cli/settings.json` | asks |
| Copilot CLI | `/etc/github-copilot/policy.d/50-authsec.json` | asks |
| Cursor | `/etc/cursor/hooks.json` | asks for commands and MCP tools, else refused |

On macOS, Gemini CLI's and Cursor's files are under `/Library/Application Support`.

- A call the hook cannot read, or cannot decide in 15 seconds, is blocked. So is
  every call if the program is missing, or the policy has errors or cannot be read.
- Gemini CLI run without a terminal (`-p`) waits for an answer that cannot come
  when a rule says `ask`: use `deny` for agents that run unattended.
- For Codex, users' own hooks are switched off, because one could change a call
  after it was checked. The other agents have no such setting here.
- Codex starts hooks through the user's login shell. A policy should keep the agent
  from writing `~/.profile`, `~/.bash_profile` and `~/.zshenv`: a changed one can
  stop the hook before it runs. The service still checks each program started.
- The hook sees what the agent reports. It does not see text typed into a program
  that is already running, or tools that run on the vendor's servers, such as web
  search. A user can also point Gemini CLI at another settings file. The network,
  file and program rules of the service still apply to all of these.

### The log of tool calls

With a hook installed, every tool call is in the event log with the agent, its
session, the tool and what it used: `tool_call` when it was let through,
`decision` when a rule refused it or asked. Secrets in commands are removed where
they can be recognised, and a command is cut at 300 characters. File contents and
the arguments of MCP tools are never logged. `tool_call` records stay on the
machine unless a SIEM is set to receive them.

### Start an agent confined

```sh
open-agent-runtime run --enforce --dry-run -- claude   # show what would apply
open-agent-runtime run --enforce -- claude
```

An agent already under a policy cannot start itself, or another agent, under a
different one: only root can change the policy of a running process. An agent
started by an enforced agent, for example Codex started from Claude Code, also
stays under the policy of the agent that started it, so that policy must allow
what both need. The log and `status` say so.

The policy is enforced here even if its file says `monitor`. Run it from a
project directory; the home directory itself is refused. The agent can use the
policy's paths, its own state folders, and system paths read-only.

If the policy denies the network by default, the service must be running,
because Landlock alone can limit only TCP ports. `--no-daemon` accepts that and
runs without the service.

The agent cannot see the sockets that would run work for it outside the
confinement: Docker, Podman, `ssh-agent`, tmux, the display, and everything in
`/run/user/<uid>`. `--isolate off` leaves them visible, for an agent that needs
one of them. `--isolate on` refuses to start when they cannot be hidden.

**On Ubuntu 24.04 and later**, a normal user needs an AppArmor profile for
that. Without it the agent still starts confined, and a note says which sockets
stay reachable. To add the profile, once:

```sh
sudo tee /etc/apparmor.d/open-agent-runtime >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>
profile open-agent-runtime /usr/local/bin/open-agent-runtime flags=(unconfined) {
  userns,
  include if exists <local/open-agent-runtime>
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/open-agent-runtime
```

### In an OpenShell sandbox

```sh
open-agent-runtime run --enforce --sandbox openshell --image IMAGE --provider NAME -- codex
```

The agent runs in an [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell)
sandbox built from its policy (checked with OpenShell 0.1.9 and its Docker
driver).

- It works on an uploaded copy of the project. Files that `.gitignore`
  excludes, such as `.env`, are left out.
- On exit, its copy is downloaded to
  `~/.local/state/authsec/sandboxes/<sandbox>` so you can compare.
- Credentials come from OpenShell providers, never from the command line.
- OpenShell only has allow rules. Deny rules, commands and MCP rules cannot be
  carried over, and each such case is reported.

`build/openshell/agents.Dockerfile` builds an image with Codex and Claude Code.
`policy export AGENT --openshell` writes the sandbox policy to a file.

### The program list

`programs` is an allowlist that the kernel checks at every exec, by the file
itself. A copy, link or rename of an allowed binary gets nothing. Arm it in
steps:

1. `observe`: log what runs. `policy generate` starts here and lists what it saw.
2. `rehearse`: log what would be refused.
3. `enforce`: refuse it. The daemon starts refusing only after the same list has
   rehearsed for 24 hours without a miss (`--min-rehearsal` changes this).
   `enforce status` shows when that is.

An allowed interpreter can still run any script (`sh x.sh`, `python -c`), and a
listed file that the agent can write keeps its permission when it is rewritten.

### Files of a running agent

`filesystem.mode` makes the kernel check the files of an agent that is already
running. It is off (`observe`) unless you set it, and is armed in the same steps
as `programs`:

```yaml
filesystem:
  mode: rehearse        # then enforce
  read_write: ["{project}"]
  deny: ["{home}/.ssh"]
```

1. `rehearse`: log what would be refused. Add the paths the agent needs.
2. `enforce`: refuse it. The daemon starts refusing after 24 hours in which the
   agent needed nothing outside the lists. `enforce status` shows when that is.

It covers opening, making, deleting, renaming, linking and changing files, and
everything the agent starts. A file is judged by where it is on disk, so links,
renames and mounts made by the agent do not help it. The folders on the way to
a denied path cannot be renamed or removed by the agent (with a denied
`{project}/config/key`, that is `config`, the project and the folders above it),
whether or not the denied file exists yet; other folders are not affected. When
the path goes through a link, this holds for the folders the link leads to, not
for the link: the agent can replace it, and the file it led to stays denied.

What a denied path led to while an agent under that policy was running stays
denied while it exists, also when it is moved away from the listed path, or when
the path was a link that is gone. The service keeps it open for this, so a
filesystem holding it cannot be unmounted until the policy no longer denies the
path or the service stops (`umount -l` still works).

- It needs the BPF LSM, as `programs` does, and Linux 5.17 or later.
- `{project}` is the git project, or else the folder, the agent was in when the
  service first saw it. It is empty if that is the home folder.
- With only `deny` paths, everything else stays allowed.
- A path that goes through a link the agent could have made is left out, and
  `enforce status` says so. List the folder the link leads to instead.

It does not cover:

- a denied file that was moved away from its path before an agent under the
  policy ran, or before the service last started;
- a filesystem mounted inside a denied folder, once someone other than the agent
  moves that folder;
- files the agent already had open, and connecting to UNIX sockets such as
  Docker's (start the agent with `run --enforce` for those);
- a denied path whose parent folder does not exist yet, for the few seconds
  until the service sees the new folder; until then such a folder can also be
  renamed;
- agents in containers, which see other paths. The log says so.

## Threat detections

The daemon runs these rules continuously. `open-agent-runtime detect` checks
once for the first three.

| Rule | Severity | What it means |
|---|---|---|
| `artex_present` | high | ARTEX, an autonomous AI penetration-testing agent, is here: by binary, variables, files, ports or containers, even when renamed |
| `attack_agent` | high or medium | PentAGI, HexStrike AI, CyberStrikeAI or Cairn is here, by program, variable names or containers; medium for a variable name alone or `cairn serve`. [What is covered and what is not](docs/notes/attack-agents.md) |
| `offensive_tool` | high | an agent started an attack tool: nmap, sqlmap, nuclei, ffuf, hydra, msfconsole, and about 60 others |
| `connection_fanout` | medium | an agent connected to 50 or more different destinations within a minute |
| `possible_agent` | low | a process that is no known agent behaves like one (below) |
| `behaviour_processes` | low | an agent started far more short-lived programs than it usually does |
| `behaviour_files` | low | an agent opened far more files outside its project than it usually does |
| `behaviour_credential` | medium | an agent used a credential file it had not used before |

With `--quarantine-threats`, a high-severity detection quarantines the agent.
`--no-detect` turns the rules off. The last four rules only report: none of
them is high, and nothing is blocked. They need the daemon with eBPF (when it
polls, it misses short-lived programs and sees no files).

### Possible agents

A process is reported as a possible agent when, within 30 minutes, it started
at least 12 tools (shells, git, grep, compilers, curl and the like) of 4 or
more kinds, in 4 or more different minutes over at least 5, most of which
have ended; and it has an LLM key variable, runs an MCP server, or it or one
of those tools connected to a model. Shells, terminals, tmux, sshd, init,
container runtimes and editors are not reported, nor is anything run by a
build tool, CI runner, cron, git, a file watcher, a monitoring or
configuration agent, or a language server. It is not followed as an agent, so
no policy applies to it.

### Behaviour baseline

For each agent and user the daemon learns what is usual, for at least 7 days
(`--baseline-learning`), on at least 3 of them and with 6 hours of activity.
Then, in 10 minutes, it reports more than 3 times the usual busiest 10 minutes,
and never under 60 short-lived programs or 40 files outside the project. The
project is the git project, or folder, the agent works in; `/tmp` does not
count, and an agent working in the home folder has no file count. A credential
file not used while learning is reported each time (at most hourly) until it
has been reported on 3 days; after 5 of them in 10 minutes, one report stands
for the rest. What is usual can grow to at most twice what was
learnt, and 10 minutes over the limit are never learnt from.

The baseline is `baseline.json` beside `state.json`. Deleting it, with the
service stopped, starts learning again. Whatever an agent does while it is
being learnt is taken as usual, and an agent running as the same user as a
daemon without root can change the file.

## Link tool calls to what agents do

`daemon --link-tool-calls` (off by default, Linux) reads the names of the tools
a model asks an agent for, from the agent's OpenSSL, and marks the programs,
files and connections that follow. Prompts and tool arguments are never kept.
It does not see Claude Code's native binary, Codex, Go programs or HTTP/2: see
[docs/notes/tool-call-link.md](docs/notes/tool-call-link.md).

## Logs and SIEM

```sh
sudo open-agent-runtime logs --since 1h
sudo open-agent-runtime logs --type decision,detection --format cef    # or json, text
```

```text
Dec 31 08:04:01  decision   deny (blocked)       Goose  example.com:443
Dec 31 08:04:13  decision   quarantine (blocked) Goose
Dec 31 08:04:27  decision   deny (blocked)       Goose  sudo -n true
Dec 31 08:04:27  detection  high offensive_tool  Goose  Goose ran the offensive security tool nmap
```

The log is JSON lines, readable only by its owner, rotated at 50 MiB with three
old files kept. Record types: `agent_started`, `agent_stopped`, `process`,
`network`, `file`, `tool_call`, `tool_request`, `decision`, `detection`, `sensor`.

To forward records as they happen, give the service one or more targets:

| Target | Format |
|---|---|
| `syslog+udp://host:514`, `syslog+tcp://host:601`, `syslog+tls://host:6514` | CEF |
| `webhook+https://host/path` | JSON batches, with a Bearer token |
| `splunk+https://host:8088` | Splunk HTTP Event Collector |

```sh
echo 'AUTHSEC_SIEM_TOKEN=...' | sudo install -m 600 /dev/stdin /etc/authsec/siem.env
sudo open-agent-runtime daemon install --siem splunk+https://splunk.example.com:8088 \
  --siem-token-env AUTHSEC_SIEM_TOKEN
```

Decisions, detections, agent starts and stops, and sensor records are sent,
each tagged with the matching OWASP Top 10 entries for LLM and agentic
applications. `logs --siem TARGET --since 24h` sends past records.

## Agents in AWS and Azure

```sh
open-agent-runtime cloud agents --env .env            # Bedrock, AgentCore, Azure OpenAI, AI Foundry
open-agent-runtime cloud quarantine my-agent          # print the plan
open-agent-runtime cloud quarantine my-agent --apply  # AWS: deny everything to the agent's role
open-agent-runtime cloud release my-agent --apply
```

Settings come from the `.env` file, then from the environment:

```sh
AUTHSEC_CLOUDS=aws,azure
AWS_PROFILE=audit            # or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY
AWS_REGIONS=us-east-1,eu-west-1
AZURE_TENANT_ID=...
AZURE_SUBSCRIPTION_IDS=...
AZURE_CLIENT_ID=...
AZURE_CLIENT_SECRET=...
```

Listing on AWS needs `bedrock:ListAgents`, `bedrock:GetAgent`,
`bedrock-agentcore:ListAgentRuntimes` and `bedrock-agentcore:GetAgentRuntime`.
Quarantine is AWS only. It adds an inline policy named `AuthSecQuarantine` to
the agent's role (`iam:PutRolePolicy`), and release removes it
(`iam:DeleteRolePolicy`). Everything else that uses the role is denied too.

## AuthSec console

Connecting is optional. The console shows the URL, workspace id and token when
you add a machine:

```sh
sudo open-agent-runtime connect --url https://api.authsec.ai --workspace <id> --token-stdin
sudo open-agent-runtime daemon install          # the first time
sudo systemctl restart open-agent-runtime       # instead, if the service already runs
sudo open-agent-runtime connect status
```

Once connected, the service:

- registers the machine and reports its agents;
- sends decisions, detections and access summaries, which name the files,
  hosts and programs an agent used, never file contents;
- applies the policies saved in the console, which win over a local policy for
  the same agent (`enforce status` marks them);
- carries out quarantine and release from the console, once enforcement is
  turned on for the machine there.

The token is read from standard input, `--token-file` or
`AUTHSEC_INGEST_TOKEN`, never from the command line. It is kept in
`/etc/authsec/connect.json`, readable only by root. `sudo open-agent-runtime
disconnect` forgets the connection and removes the console's policies.

`open-agent-runtime collector` is a separate way to connect: it runs the
program as an enrolled AuthSec host collector. See
[docs/COLLECTOR.md](docs/COLLECTOR.md).

## Reference

### Commands

| Command | What it does |
|---|---|
| `agents` | list running and installed AI agents |
| `scan` | report agent settings, MCP servers, extensions and risks |
| `vulnerabilities` | list agents and MCP servers with known vulnerabilities |
| `catalogue` | list every file a scan may read |
| `access [AGENT]` | what agents accessed, from the log |
| `daemon` | follow agents in the foreground; `install`, `status`, `uninstall` manage the service |
| `policy` | `generate`, `edit`, `check`, `test`, `export` |
| `enforce` | `status`, `reload`, `claude install`, `claude show`, `claude uninstall` |
| `quarantine`, `release` | freeze an agent and cut its network; undo it |
| `run --enforce -- AGENT` | start an agent confined by its policy |
| `detect` | look for AI attack agents and agents running attack tools, now |
| `logs` | print the event log, or send it to a SIEM |
| `cloud` | `agents`, `quarantine`, `release` in AWS and Azure |
| `connect`, `disconnect` | the AuthSec console connection; `connect status` shows it |
| `collector` | `enroll`, `run`, `status` as an AuthSec host collector |
| `completion`, `version` | shell completion; the version |

`open-agent-runtime COMMAND --help` lists every flag, with examples.

### Files

| Path | What it holds |
|---|---|
| `/usr/local/bin/open-agent-runtime` | the program; `authsec-cli` beside it is a link |
| `/etc/systemd/system/open-agent-runtime.service` | the service |
| `/etc/authsec/policies/*.yaml` | the policies the service applies |
| `/etc/authsec/siem.env` | SIEM token, mode 0600 |
| `/etc/authsec/connect.json` | console connection, mode 0600 |
| `/etc/claude-code/managed-settings.d/50-authsec.json` | the Claude Code hook |
| `/var/lib/authsec/events.jsonl` | event log, mode 0600 |
| `/var/lib/authsec/state.json` | quarantines, `run --enforce` registrations and other state that survives restarts |
| `/var/lib/authsec/baseline.json` | what is usual for each agent (names of credential files), mode 0600 |
| `/var/lib/authsec/console-policies/` | policies from the console |
| `/run/authsec/control.sock` | how the commands talk to the service |

Without root, the log and state are in `~/.local/state/authsec` and the console
connection is in `~/.config/authsec`.

### Environment variables

| Variable | Used by |
|---|---|
| `OPEN_AGENT_RUNTIME_BASE` | install script: where the release files are |
| `OPEN_AGENT_RUNTIME_BINDIR` | install script: where to install (default `/usr/local/bin`) |
| `AUTHSEC_SIEM_TOKEN` | the SIEM token, unless `--siem-token-env` or `--token-env` names another variable |
| `AUTHSEC_INGEST_TOKEN` | `connect` |
| `AUTHSEC_URL` | `collector` |
| `AUTHSEC_CLOUDS`, `AWS_*`, `AZURE_*` | `cloud` |
| `EDITOR` | `policy edit` |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | the check failed: a policy has errors, `detect` found a high-severity threat, `vulnerabilities --fail-on` found one that severe, or `run --enforce` could not confine the agent as its policy asks |
| 2 | wrong usage |
| 3 | a file or system operation failed |
| 4 | a remote service refused or could not be reached |

`run --enforce` exits with the agent's own exit code.

### JSON output

`agents`, `scan`, `vulnerabilities`, `access`, `detect`, `policy check` and
`cloud agents` take `--json`. Each document names its format in `schema`:
`open-agent-runtime.agents/v1`, `.scan/v1`, `.vulnerabilities/v1`, `.access/v1`,
`.detect/v1`, `.policy-check/v1` and `.cloud-agents/v1`.

## Security and limits

**Secrets.** Secret values are never printed or logged. Environment variables
and headers are kept by name, and command lines and URLs are scrubbed.

**What leaves the machine.** Nothing, except what you turn on: a SIEM, the
AuthSec console, `vulnerabilities --online`, or the `cloud` commands. `agents` and the daemon look up the
model API hosts and the policy's hosts in DNS.

**What enforcement does not cover:**

- Files of an agent that is already running are only logged unless
  [`filesystem.mode`](#files-of-a-running-agent) is armed.
- Work handed to a process outside the agent's tree is not enforced:
  `docker run`, `systemd-run --user`, an existing tmux server, cron. Generated
  policies ask before these commands.
- Network rules work on IP addresses, so host names that share an address
  cannot be told apart. With eBPF the daemon allows the addresses it sees in
  DNS answers. When it polls, it knows only its own lookups, so an allowed host
  whose address changes often can be blocked for a short time.
- Command rules match text, and there are many ways to write a command. Outside
  Claude Code, a denied command is also killed just after it starts, not
  before. To be sure a binary cannot run, use `programs`.
- Root can stop the service. An agent that has root is not contained.
- Any local process can report a decision to the log. The log marks a report
  `not verified`, and never as blocked, unless it comes from inside the agent it
  names or from the process running that agent's sandbox. An agent can still
  misreport its own Claude Code decisions, and a user can start a process of
  their own, outside any agent, that announces a sandbox. A process an agent
  has detached from itself is still known by the agent's group; where there is
  no group (a policy that only observes, or an agent running inside an editor's
  group) it may not be told apart from the user's own.

More detail: [docs/notes/enforcement-formats.md](docs/notes/enforcement-formats.md).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `access` or `logs` says permission denied | the service's log belongs to root: use `sudo` |
| `daemon status` shows `started (polling)` | no root, a kernel before 5.8, or no BTF (`ls /sys/kernel/btf/vmlinux`) |
| The policy blocks nothing | it says `mode: monitor`, or it is not in `/etc/authsec/policies`; `enforce status` lists the policies in force |
| `run --enforce` says session sockets cannot be hidden | Ubuntu 24.04 or later: [add the AppArmor profile](#start-an-agent-confined) |
| An agent cannot reach something it needs | `sudo open-agent-runtime logs --since 1h --type decision` shows the blocked host and the rule |
| An agent stays blocked after `release` | its policy still applies: set `mode: monitor`, then `enforce reload` |
| Codex, Gemini CLI, Copilot or Cursor blocks every tool call | the hook cannot run or the agent's policy has errors: the message says which. Reinstall the program, or run `enforce tools uninstall` |
| Claude Code blocks every tool call | the hook cannot run: reinstall the program, or remove `/etc/claude-code/managed-settings.d/50-authsec.json` |
| `programs` does not refuse anything | it is still rehearsing (see `enforce status`), or `bpf` is missing from `/sys/kernel/security/lsm` |
| "the daemon is not running" right after a start or restart | it needs a few seconds to be ready; try again |
| The service does not start | `journalctl -u open-agent-runtime -n 50` |

## Development

Go 1.23 or later. Docker is needed only for the eBPF builds and the smoke tests.

```sh
make build            # bin/open-agent-runtime
make test             # unit tests
make lint             # go vet and gofmt
make golden           # rewrite the golden scan report after an intended change; review the diff
make bpf              # rebuild the eBPF objects (clang in Docker; the objects are committed)
make ebpf-test        # load the sensor in a privileged container and check it
make execguard-test   # the same for the program list
bash scripts/enforce-smoke.sh            # enforcement end to end, in a container
bash scripts/detect-smoke.sh             # detections end to end, in a container
make release VERSION=v0.2.0              # dist/: binaries, install.sh, SHA256SUMS
```

| Folder | What is in it |
|---|---|
| `cmd/open-agent-runtime` | the entry point |
| `internal/cli` | the commands |
| `internal/recognise`, `internal/proc` | recognising agents, reading processes |
| `internal/catalogue`, `internal/scan`, `internal/collect`, `internal/parse`, `internal/rules`, `internal/report` | the settings scan and its signals |
| `internal/sensor`, `internal/execguard` | the eBPF sensor and the kernel program list |
| `internal/daemon`, `internal/events`, `internal/control` | the service, its log and its socket |
| `internal/policy`, `internal/enforce` | the policy format; nftables, cgroups, Landlock, the Claude Code hook, OpenShell |
| `internal/detect`, `internal/siem`, `internal/access` | detections, SIEM output, access summaries |
| `internal/vuln` | package versions and the OSV lookup |
| `internal/cloud` | AWS and Azure agents |
| `internal/link`, `internal/collector` | the AuthSec console and the host collector |

CI runs the tests on Linux, macOS and Windows for every pull request. A release
is the content of `dist/`, uploaded to a GitHub release with the same tag.

More: [demo](docs/DEMO.md) · [host collector](docs/COLLECTOR.md) ·
[enforcement notes](docs/notes/enforcement-formats.md) · [plan](docs/PLAN.md)

## License

Copyright 2026 AuthSec AI. Licensed under the [Apache License 2.0](LICENSE).

The two kernel programs, `internal/sensor/bpf/sensor.c` and
`internal/execguard/bpf/execguard.c`, and the `.o` files built from them are
licensed under GPL-2.0-only or BSD-2-Clause, at your choice, as their headers
say. Linux requires a GPL-compatible license for programs like these.
