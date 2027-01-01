# Linking tool calls to what agents do

`daemon --link-tool-calls` (off by default, Linux with the eBPF sensor) reads
which tools a model asks an agent for, and marks what the agent's processes do
next with that call.

```text
tool_request  the model asked for the tool Bash (call toolu_01A)
process       curl https://example.com  <- tool call Bash toolu_01A (likely)
```

**Status:** tested on Ubuntu 24.04 (kernel 6.8, arm64) with the distribution's
Python and OpenSSL against a local HTTPS server that answers like a model API:
`sudo scripts/tlstap-smoke.sh <binary>`. The x86-64 object is built from the
same source and has not run on such a machine. No real agent and no real model
API has been tried.

## What is kept

The tool's name (at most 64 characters of letters, digits and `_-.:/`), the
call's id, the provider's format, the process and the time. Prompts, message
text, tool arguments, headers and keys are not stored, logged or sent.

To get those few fields, the daemon does see more for a moment:

- the first 128 bytes of each `POST` an agent process writes, which can hold
  the start of a header (only the path is looked at);
- the reply to it, up to 16 KiB a read.

Both stay in the daemon's memory while the reply is parsed. The buffers are
cleared afterwards, but copies Go made while they grew or were decoded are only
freed, so they can stay in memory until it is used again. The kernel's ring buffer keeps the bytes until
they are overwritten, and only root can map it. A `POST` to something other
than a model API has its reply copied until the daemon has seen the path.

The `process` records show command lines, scrubbed, as they did before this
option. A command the model asked for appears there.

## How it works

- Uprobes on `SSL_write`, `SSL_write_ex`, `SSL_read`, `SSL_read_ex` and
  `SSL_free`, attached per process, to agents and what they start. Editors are
  left out. A process is looked at every 250 ms for 5 seconds, then every 5
  seconds, so a library loaded late is found. At most 128 processes.
- Replies to `/v1/messages`, `.../chat/completions`, `/v1/responses` and
  Vertex `rawPredict` are read: whole JSON or server-sent events, with
  Content-Length or chunked, plain, gzip or deflate. A gzip or deflate reply
  is read once it has all arrived.
- A call's window opens when the reply names it and closes when the same
  process sends its next model request, or after 2 minutes.

## What a link means

It is a correlation by time and process tree, not proof.

| Confidence | Meaning |
|---|---|
| `likely` | one call was open, and the process that acted was started after it |
| `weak` | one call was open, and the process was already running (the agent itself, an MCP server, a shell kept open) |
| `ambiguous` | more than one call was open; the candidates are listed and none is chosen |

Links can be wrong:

- something the agent starts on its own during a window (a status line, a
  background job, telemetry) is linked to the call;
- a call that was refused, or runs on the provider's side, still opens a
  window;
- a second model request from the same process (a title, a token count, a
  parallel subagent) closes the windows early, and later work gets no link;
- a call whose reply could not be read is not counted, so another open call
  can look like the only one;
- an agent's tool that itself calls a model opens calls in the same tree;
- an agent started by an agent is followed on its own: its work is not linked
  to the outer agent's call;
- kernel events and replies arrive on two queues, so an action in the first
  moments after a call can rarely miss its link.

The reply is read from the agent's own memory and can be forged by whatever
controls that process. Do not use a link as a security decision.

## Which agents this can see

Only programs that call OpenSSL's `SSL_read` and `SSL_write` through a
`libssl` shared library, or export them from their own binary, and speak
HTTP/1.1. Only the first
row has been checked against a real program (Python's own HTTPS client, not the
SDKs).

| Program | Expected |
|---|---|
| Python agents on a distribution's Python (OpenAI, Anthropic SDKs) | yes |
| Python from uv or python-build-standalone (OpenSSL built in, not exported) | no |
| Node agents on a distribution's or nodejs.org's Node (Gemini CLI) | yes |
| Claude Code's native binary (Bun, BoringSSL built in) | no |
| Codex (rustls) | no |
| Go programs (`crypto/tls`) | no |
| Clients that negotiate HTTP/2 (curl by default), WebSockets | no |

Also not read: replies compressed with brotli or zstd, AWS Bedrock's event
stream, Gemini's own API format, OpenAI's legacy `function_call`, stream
events over 64 KiB, whole replies over 512 KiB, gzip or deflate replies over
256 KiB or over 1 MiB once unpacked, and the first request of a process that
sends it before it has been probed.

An HTTP/2 connection, or a reply that cannot be read, is noted once an hour per
agent as a `sensor` record. A program that is not probed leaves no note: no
`tool_request` records is not proof of no tool calls.

On x86-64, kernels 6.11 to 6.13 have a fault that can kill a process with a
seccomp filter when a return probe fires, so nothing is probed there.
