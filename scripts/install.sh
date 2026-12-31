#!/bin/sh
# Installs Open Agent Runtime (open-agent-runtime) to /usr/local/bin.
#
#   curl -fsSL https://github.com/authsec-ai/open-agent-runtime/releases/latest/download/install.sh | sudo sh
#
# It downloads the binary for this OS and CPU from the same release as this
# script, checks it against the release's SHA256SUMS, and installs it. It also
# links the program's name before v0.2.0, authsec-cli, to it: existing Claude
# Code hooks, services and scripts, and the AuthSec console's instructions,
# use that name. Nothing else is changed: connect and start the daemon
# afterwards (`open-agent-runtime connect`, `open-agent-runtime daemon install`).
#
#   OPEN_AGENT_RUNTIME_BASE     where the release files are (default: the latest GitHub release)
#   OPEN_AGENT_RUNTIME_BINDIR   where to install (default /usr/local/bin)
set -eu

BASE="${OPEN_AGENT_RUNTIME_BASE:-${AUTHSEC_CLI_BASE:-https://github.com/authsec-ai/open-agent-runtime/releases/latest/download}}"
BINDIR="${OPEN_AGENT_RUNTIME_BINDIR:-${AUTHSEC_CLI_BINDIR:-/usr/local/bin}}"

fail() { echo "open-agent-runtime install: $*" >&2; exit 1; }

os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported OS $os (Linux and macOS; on Windows download open-agent-runtime-windows-amd64.exe)" ;;
esac
case "$arch" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "unsupported CPU $arch" ;;
esac
[ "$os/$arch" = "darwin/amd64" ] && fail "macOS on Intel is not built; use an Apple silicon Mac or Linux"
name="open-agent-runtime-$os-$arch"

command -v curl >/dev/null 2>&1 || fail "curl is required"
if command -v sha256sum >/dev/null 2>&1; then sum() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
else fail "sha256sum or shasum is required"; fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT INT TERM

echo "downloading $name from $BASE"
curl -fsSL --proto '=https,http' -o "$tmp/$name" "$BASE/$name" || fail "download of $name failed"
curl -fsSL --proto '=https,http' -o "$tmp/SHA256SUMS" "$BASE/SHA256SUMS" || fail "download of SHA256SUMS failed"

want=$(awk -v n="$name" '$2 == n || $2 == "*"n {print $1}' "$tmp/SHA256SUMS")
[ -n "$want" ] || fail "SHA256SUMS has no entry for $name"
got=$(sum "$tmp/$name")
[ "$want" = "$got" ] || fail "checksum mismatch for $name (want $want, got $got): not installed"

mkdir -p "$BINDIR"
install -m 0755 "$tmp/$name" "$BINDIR/open-agent-runtime" 2>/dev/null || { cp "$tmp/$name" "$BINDIR/open-agent-runtime" && chmod 0755 "$BINDIR/open-agent-runtime"; } \
  || fail "cannot write $BINDIR (run with sudo)"
echo "installed $("$BINDIR/open-agent-runtime" version 2>/dev/null | head -1) to $BINDIR/open-agent-runtime"
# A link made next to the target and renamed over it, so a hook that runs
# authsec-cli never finds it missing.
rm -f "$BINDIR/authsec-cli.new" && ln -s open-agent-runtime "$BINDIR/authsec-cli.new" && mv -f "$BINDIR/authsec-cli.new" "$BINDIR/authsec-cli" \
  || fail "cannot link $BINDIR/authsec-cli"
if [ -e /etc/systemd/system/authsec-agent-kit.service ]; then
  echo "next: sudo open-agent-runtime daemon install   (replaces authsec-agent-kit.service and keeps its options)"
else
  echo "next: open-agent-runtime agents, then sudo open-agent-runtime daemon install"
  echo "      to use the AuthSec console, first: sudo open-agent-runtime connect ... (the console's Add machine shows the command)"
fi
