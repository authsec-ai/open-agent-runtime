# AI attack agents: what is covered

What the runtime does about five AI attack agents, on a machine where it is
installed. Their source was read on 2026-12-31 (ARTEX on 2026-11-13).

| Agent | How it runs | Found by |
|---|---|---|
| ARTEX | one Go binary, or Docker | binary, `ARTEX_*` variables, files, ports, containers |
| PentAGI | a Docker service that starts a Kali container for each task | binary, its folder, `DOCKER_DEFAULT_IMAGE_FOR_PENTEST`, container names and image |
| HexStrike AI | a Python server that runs any command it is sent, and an MCP server that Claude, Cursor and others use to reach it | the two scripts, container names and image |
| CyberStrikeAI | one Go binary, or Docker | binary, `CYBERSTRIKE_CONTAINER`, container names and image |
| Cairn | a Python dispatcher that starts Claude Code, Codex or Pi with permission checks off, in containers or locally | `cairn dispatch`, container names and image |

High severity is for the program or script itself, PentAGI's folder, `cairn
dispatch` and the containers. Weaker signs are medium and never quarantine
anything: a variable name alone (`DOCKER_DEFAULT_IMAGE_FOR_PENTEST`,
`PENTAGI_*`, `HEXSTRIKE_*`, `CYBERSTRIKE_*`), because everything started from a
shell that has it set inherits it, and `cairn serve`, since other programs are
called cairn. ARTEX is the exception: an `ARTEX_*` name alone is high. A child
process is listed beside its parent only when it is more severe.

## What happens then

- The agent is logged as a threat and followed: its programs, connections and
  files are in the log.
- HexStrike's MCP server is reported for the agent that uses it, such as
  Claude Code. With `--quarantine-threats` that agent is frozen too.
- An attack tool started by any followed agent is reported (`offensive_tool`),
  and so is scanning (`connection_fanout`).
- With `--quarantine-threats` the agent is frozen and has no network, with all it
  started. Without it nothing is blocked, only reported.
- To stop it beforehand, deny the MCP server and the tools in the policy of the
  agents you do use, and install the tool-call hooks (`enforce tools install`).

## Gaps

- **Not on this machine.** These agents mostly attack from somewhere else. The
  runtime sees only machines it is installed on.
- **Inside containers.** A container is reported by its name and image, but
  not quarantined: PentAGI's and Cairn's work runs in containers they start,
  and the Docker service starts those, not the agent. Stopping them is left to
  an administrator.
- **Renamed copies.** HexStrike and Cairn renamed, and CyberStrikeAI renamed
  outside its container, are not found by name. What they do can still be
  (`possible_agent`, and `offensive_tool` once they are followed). ARTEX is
  found by its variables when renamed. PentAGI renamed and moved out of its
  folder is reported by its variables as medium only, so it is not quarantined.
- **Started from source.** `go run ./cmd/server` names CyberStrikeAI's binary
  `server`.
- **Attack tools that are ordinary programs.** curl, python, ssh and the cloud
  command lines are not in the list, and neither are tools as often used to
  defend (trivy, prowler, gdb). Use a policy's `commands` and `network`.
- **Between two scans.** Without eBPF, an agent and the programs it starts are
  found only at the next scan: one that ends before it is missed, so is one
  whose parent has ended by then (`nohup nmap ... &`), and no files are logged.
- **macOS and Windows.** Reported only; nothing is quarantined there.
