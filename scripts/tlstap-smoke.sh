#!/bin/bash
# Real run of `daemon --link-tool-calls` as root on Linux with the eBPF sensor:
#   sudo scripts/tlstap-smoke.sh <open-agent-runtime binary>
# An agent (Python under the name codex, with the distribution's OpenSSL) talks
# HTTPS to a local stand-in for a model API and runs what it asks for.
set -uo pipefail
bin=$(realpath "$1")
bpftool prog >/dev/null || { echo "this test needs bpftool"; exit 1; }
w=$(mktemp -d /var/tmp/tlstap.XXXX); S=; D=; A=
trap 'kill -9 $S $D $A 2>/dev/null; sleep 0.3; rm -rf "$w"' EXIT
mkdir -p "$w/bin" "$w/policies"; cp "$(readlink -f /usr/bin/python3)" "$w/bin/codex"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$w/key" -out "$w/cert" -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
cat > "$w/server.py" <<'P'
import gzip, http.server, json, ssl, sys
def tool(id, name): return {"type": "tool_use", "id": id, "name": name, "input": {"arg": "SECRETARG"}}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_POST(self):
        want = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        ids, how = want["calls"], want["how"]
        self.send_response(200)
        if how == "stream":
            self.send_header("Content-Type", "text/event-stream"); self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            ev = [{"type": "message_start", "message": {"content": []}}, {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "SECRETREPLY" * 400}}]
            for i, c in enumerate(ids):
                ev += [{"type": "content_block_start", "index": i + 1, "content_block": tool(*c)}, {"type": "content_block_stop", "index": i + 1}]
            ev.append({"type": "message_stop"})
            for e in ev:
                b = ("event: %s\ndata: %s\n\n" % (e["type"], json.dumps(e))).encode()
                for j in range(0, len(b), 700):  # an event comes in pieces
                    p = b[j:j + 700]; self.wfile.write(b"%x\r\n%s\r\n" % (len(p), p)); self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n"); return
        if how == "openai":
            body = {"choices": [{"message": {"tool_calls": [{"id": i, "type": "function", "function": {"name": n, "arguments": "SECRETARG"}} for i, n in ids]}}]}
        else:
            body = {"type": "message", "role": "assistant", "content": [{"type": "text", "text": "SECRETREPLY" * 3000}] + [tool(*c) for c in ids]}
        b = json.dumps(body).encode()
        if how == "gzip": b = gzip.compress(b); self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
s = http.server.ThreadingHTTPServer(("127.0.0.1", 18443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1], sys.argv[2])
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
P
cat > "$w/agent.py" <<'P'
import http.client, json, ssl, subprocess, sys, time
cert, prefix, wait, out = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
ctx = ssl.create_default_context(cafile=cert); time.sleep(wait)
c = http.client.HTTPSConnection("localhost", 18443, context=ctx)
def ask(path, how, *calls):
    c.request("POST", path, json.dumps({"calls": calls, "how": how, "prompt": "SECRETPROMPT"}), {"Authorization": "Bearer SECRETKEY", "Content-Type": "application/json"})
    r = c.getresponse(); b = r.read(); assert r.status == 200 and b
def run(name): time.sleep(0.4); subprocess.run(["/bin/sh", "-c", "sleep 0.3; exit 0", prefix + name]); time.sleep(0.4)
run("before")
ask("/v1/messages", "stream", ("id-stream", "Bash")); run("stream")
ask("/v1/messages?beta=true", "gzip", ("id-gzip", "Read")); run("gzip")
ask("/v1/chat/completions", "openai", ("id-openai", "shell")); run("openai")
ask("/v1/messages", "json", ("id-two-a", "Bash"), ("id-two-b", "Edit")); run("two")
ask("/v1/messages", "json"); run("none")
ask("/telemetry", "json", ("id-other", "Nope")); run("other")
print("first part done", file=open(out, "a"), flush=True)
end = time.time() + 14  # requests go on while the service stops
n = 0
while time.time() < end: ask("/v1/messages", "stream", ("id-late", "Bash")); n += 1
print("survived", n, file=open(out, "a"), flush=True)
P
cat > "$w/policies/codex.yaml" <<'Y'
apiVersion: authsec.ai/v1
kind: AgentPolicy
agent: {id: codex}
mode: monitor
commands: {default: allow}
Y
fails=0; ok() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; fails=1; fi; }
python3 "$w/server.py" "$w/cert" "$w/key" 2>"$w/server.err" & S=$!
"$bin" daemon run --policies "$w/policies" --log "$w/events.jsonl" --no-connect --no-detect --link-tool-calls 2>"$w/err" & D=$!
sleep 5
"$w/bin/codex" "$w/agent.py" "$w/cert" agent- 3 "$w/out" 2>"$w/agent.err" & A=$!
python3 "$w/agent.py" "$w/cert" plain- 1 "$w/plain" 2>/dev/null &
for _ in $(seq 40); do grep -q first "$w/out" 2>/dev/null && break; sleep 0.5; done; sleep 2
L="$w/events.jsonl"; cp "$L" "$w/part1"
# line: the record of the program the agent ran after a call
line() { grep '"process"' "$w/part1" | grep -- "agent-$1\"\|agent-$1 \|agent-$1\\\\" | head -1; }
req() { grep '"tool_request"' "$w/part1" | grep -c -- "\"$1\""; }
for id in stream gzip openai two-a two-b; do ok "call id-$id is logged once" "[ $(req id-$id) = 1 ]"; done
ok "a POST to something else is not a tool call" "[ $(req id-other) = 0 ]"
for n in stream gzip openai; do ok "what ran after $n is linked to it (likely)" "line $n | grep likely | grep -q id-$n"; done
ok "two open calls are ambiguous" "line two | grep -q ambiguous"
for n in before none; do ok "nothing linked: $n" "[ -n \"\$(line $n)\" ] && ! line $n | grep -q 'likely\|weak\|ambiguous'"; done
ok "another program is not read" "grep -q first $w/plain && ! grep -q 'plain-' $w/part1 && ! grep tool_request $w/part1 | grep -vq '\"pid\":$A,'"
# A program is freed only when no probe holds it any more.
programs() { bpftool prog | grep -c tls_; }
probes=$(bpftool perf list | grep "^pid $D " | grep -c 'uprobe\|uretprobe')
kill -TERM $D; wait $D 2>/dev/null; D=
ok "the agent goes on when the service stops" "wait $A && grep -q survived $w/out"
ok "no prompt, reply, argument or key in the log" "! grep -q 'SECRET' $L $w/err"
ok "no probe is left" "[ $probes -gt 0 ] && [ \$(programs) = 0 ]"
ok "no crash" "! grep -qi 'panic\|fatal' $w/err"
cat "$w/out"
[ $fails = 0 ] && { echo PASS; exit; }
echo FAILED; tail -n 5 "$w/err" "$w/agent.err" "$w/server.err"; grep -v id-late "$w/part1" | cut -c1-400 | head -40; exit 1
