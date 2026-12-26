#!/usr/bin/env bash
# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.
#
# The VPS half of the interception drill: plays an interceptor beside the
# PostQNet server. You do not start this by hand: drill.bat on your Windows PC
# copies it here and runs it.
#
#   bash drill.sh start   starts the interceptor, for two hours at most
#   bash drill.sh log     shows the last interception in the server's log
#   bash drill.sh stop    stops the interceptor and closes its port again
set -euo pipefail

PORT=8443
ETC=/etc/postqnet
STATE=/var/lib/postqnet-drill
HERE=$(cd "$(dirname "$0")" && pwd)

ok() { printf 'OK: %s\n' "$*"; }
fail() {
  printf 'PROBLEM: %s\n' "$1"
  [ -z "${2:-}" ] || printf 'What to do: %s\n' "$2"
  exit 1
}

[ "$(id -u)" -eq 0 ] || fail "the drill needs root on the VPS" "log in as root, or use a user with passwordless sudo"

# Only what the drill itself opened is closed again.
open_port() {
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active" && ! ufw status | grep -q "^$PORT/udp"; then
    ufw allow "$PORT/udp" >/dev/null && touch "$STATE/ufw"
  fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --add-port="$PORT/udp" --timeout=7200 >/dev/null && touch "$STATE/firewalld"
  fi
}

stop() {
  local pid
  pid=$(cat "$STATE/pid" 2>/dev/null || true)
  if [ -n "$pid" ] && grep -qa pqn-bench "/proc/$pid/cmdline" 2>/dev/null; then kill -- "-$pid" 2>/dev/null || true; fi
  if [ -e "$STATE/ufw" ]; then ufw delete allow "$PORT/udp" >/dev/null 2>&1 || true; fi
  if [ -e "$STATE/firewalld" ]; then firewall-cmd --remove-port="$PORT/udp" >/dev/null 2>&1 || true; fi
  rm -rf "$STATE"
}

start() {
  local hash self other
  if [ ! -s "$ETC/edge.json" ] || ! command -v pqn-edge >/dev/null; then
    fail "PostQNet is not installed on this VPS" "run server\\deploy.bat on your Windows PC first"
  fi
  stop
  other=$(ss -Hulpn "sport = :$PORT" 2>/dev/null || true)
  [ -z "$other" ] || fail "UDP port $PORT is used by another program: $other" "stop that program for the time of the drill"
  hash=$(pqn-edge descriptor --dir "$ETC" | sed -n 's/.*"cert_sha256": *"\([0-9a-f]\{64\}\)".*/\1/p')
  [ -n "$hash" ] || fail "the server's certificate could not be read" "run server\\deploy.bat on your Windows PC again"
  # The server's own address, so that its log names it as the interceptor's.
  self=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  mkdir -p "$STATE"
  : >"$STATE/out"
  chmod 755 "$HERE" "$HERE/pqn-bench"
  open_port
  # As "nobody", in a process group of its own, and never longer than two hours.
  setsid setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups --no-new-privs \
    timeout 7200 "$HERE/pqn-bench" intercept --listen "0.0.0.0:$PORT" --to "${self:-127.0.0.1}:443" --hash "$hash" >"$STATE/out" 2>&1 </dev/null &
  echo $! >"$STATE/pid"
  for _ in $(seq 1 50); do
    hash=$(sed -n 's/.*"hash":"\([0-9a-f]\{64\}\)".*/\1/p' "$STATE/out")
    [ -z "$hash" ] || break
    sleep 0.1
  done
  if [ -z "$hash" ]; then
    cat "$STATE/out"
    stop
    fail "the interceptor did not start (its words are above)" "send these lines when you report the problem"
  fi
  ok "an interceptor is running on the VPS, on UDP port $PORT, for two hours at most"
  echo "HASH=$hash"
}

case "${1:-}" in
start) start ;;
stop)
  stop
  ok "the interceptor is stopped, and the VPS has closed UDP port $PORT again"
  ;;
log) journalctl -u pqn-edge -n 200 -o cat --no-pager 2>/dev/null | grep -A1 "INTERCEPTION (E103)" | tail -n 2 ;;
*) fail "unknown step ${1:-}" "you do not start this by hand: double-click drill.bat on your Windows PC" ;;
esac
