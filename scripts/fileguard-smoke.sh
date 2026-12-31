#!/bin/bash
# Checks for real that an agent which is already running is held to its
# policy's files. Run as root on a machine or VM made for testing, with the
# BPF LSM active and nftables installed:
#
#   sudo scripts/fileguard-smoke.sh path/to/open-agent-runtime
#
# The "agent" is a shell named codex, run by an ordinary user, that takes its
# commands from a pipe, so the same process is asked before and after.
set -euo pipefail
bin=$(realpath "$1")
w=$(mktemp -d /var/tmp/fileguard.XXXX)
user=oar-smoke
id $user >/dev/null 2>&1 || useradd -m $user
home=$(getent passwd $user | cut -d: -f6)
D=0 A=0
cleanup() {
  [ $A = 0 ] || kill $A 2>/dev/null || true
  [ $D = 0 ] || kill $D 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$w"
  userdel -r $user 2>/dev/null || true
}
trap cleanup EXIT
chmod 755 "$w"
mkdir -p "$w/bin" "$w/policies" "$home/work/.git" "$home/.ssh" "$home/notes"
cp /bin/bash "$w/bin/codex"
mkdir -p "$home/work/conf" "$home/work/build"; echo KEY2 > "$home/work/conf/key"
echo KEY > "$home/.ssh/id"; echo CODE > "$home/work/main"; echo SECRET > "$home/work/.env"; echo NOTE > "$home/notes/n"; echo DOC > "$home/doc"
chown -R $user: "$home"
mkfifo "$w/in"; : > "$w/out"; chown $user "$w/in" "$w/out"
(cd "$home/work" && exec setpriv --reuid $user --regid $user --clear-groups env -i HOME="$home" PATH=/usr/bin:/bin "$w/bin/codex" "$w/in" > "$w/out" 2>&1 3<> "$w/in") &
A=$!
exec 4> "$w/in"
fails=0
# ask NAME WANT COMMAND: WANT is yes (it works) or no (the kernel refuses it).
n=0
ask() {
  n=$((n + 1))
  : > "$w/out"
  echo "{ $3; } >/dev/null && echo done-$n || echo failed-$n" >&4
  for _ in $(seq 200); do grep -q -- "-$n\$" "$w/out" && break; sleep 0.1; done
  local got=other
  if grep -q "done-$n" "$w/out"; then got=yes; elif grep -q 'not permitted' "$w/out"; then got=no; fi
  if [ $got = "$2" ]; then echo "ok    $1"; else echo "FAIL  $1: $got, want $2: $(tr '\n' ' ' < "$w/out")"; fails=1; fi
}
daemon() {
  "$bin" daemon run --policies "$w/policies" --log "$w/events.jsonl" --min-rehearsal "$1" --no-connect --no-detect 2>>"$w/daemon.err" &
  D=$!
  for _ in $(seq 60); do "$bin" enforce status 2>/dev/null | grep -q "pid $A" && break; sleep 0.25; done
  sleep "${2:-3}"
}
stop() { kill $D; wait $D 2>/dev/null || true; D=0; }
policy() {
  cat > "$w/policies/codex.yaml" <<YAML
apiVersion: authsec.ai/v1
kind: AgentPolicy
agent: {id: codex}
mode: enforce
network: {default: allow}
commands: {default: allow}
mcp_servers: {default: allow}
filesystem:
  mode: $1
  read_write: ["{project}"]
  read_only: ["{home}/doc"]
  deny: ["{home}/.ssh", "{project}/.env", "{project}/later", "{project}/conf/key"]
YAML
}

echo "== before the service"
ask "reads the key" yes 'cat ~/.ssh/id'
echo "== observe, the default: nothing changes"
policy observe; daemon 0
ask "reads the key" yes 'cat ~/.ssh/id'
stop
echo "== enforce, but not rehearsed yet"
policy enforce; daemon 1h
ask "reads the key" yes 'cat ~/.ssh/id'
"$bin" enforce status | grep -A3 '^files'
stop
echo "== enforce"
daemon 0
"$bin" enforce status | grep -A3 '^files'
ask "reads its project" yes 'cat main'
ask "writes in its project" yes 'echo x > new && mv new new2 && rm new2'
ask "uses /tmp" yes 't=$(mktemp) && echo x > $t && rm $t'
ask "runs programs" yes 'id && git --version || true'
ask "reads a listed file" yes 'cat ~/doc'
ask "writes a listed read-only file" no 'echo x > ~/doc'
ask "reads the key" no 'cat ~/.ssh/id'
ask "reads .env" no 'cat .env'
ask "reads another folder" no 'cat ~/notes/n'
ask "lists the home folder" no 'ls ~'
ask "makes a denied file" no 'echo x > later'
ask "moves the folder of a denied file" no 'mv conf conf2'
ask "moves another folder" yes 'mv build out && mv out build'
ask "a link to the key" no 'ln -s ~/.ssh/id l; cat l'
ask "a hard link to .env" no 'ln .env e2'
ask "moves .env" no 'mv .env e3'
ask "moves the .ssh folder" no 'mv ~/.ssh s'
ask "its own mount of .ssh" no 'mkdir -p m; unshare -Urm sh -c "mount --bind $HOME/.ssh m && cat m/id"'
ask "another shell" no 'sh -c "cat ~/.ssh/id"'
ask "swaps its state folder for a link" yes 'mkdir -p ~/.codex; rm -rf ~/.codex; ln -s ~/notes ~/.codex; sleep 12'
ask "and reads through it" no 'cat ~/.codex/n'
setpriv --reuid $user --regid $user --clear-groups cat "$home/.ssh/id" >/dev/null && echo "ok    the user, outside the agent, reads the key" || fails=1
stop
echo "== the service stopped"
ask "reads the key" yes 'cat ~/.ssh/id'
echo "== log"
grep -c '"kind":"file".*"enforced":true\|"enforced":true.*"kind":"file"' "$w/events.jsonl"
grep '/.ssh/id"' "$w/events.jsonl" | tail -1
grep -i 'enforcement error\|left out\|panic' "$w/events.jsonl" "$w/daemon.err" | head -5 || true
[ $fails = 0 ] && echo PASS || { echo FAILED; tail -5 "$w/daemon.err"; exit 1; }
