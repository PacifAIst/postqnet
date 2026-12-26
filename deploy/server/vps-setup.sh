#!/usr/bin/env bash
# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.
#
# Installs the PostQNet server. deploy.ps1 copies this folder to the VPS and
# runs this as root:
#
#   bash vps-setup.sh --origin postqnet.pages.dev --host 203.0.113.10
#   bash vps-setup.sh --uninstall
#
# Running it again updates the programs and the site and keeps the keys. It
# writes the public key file to pqn.json, next to this script.
set -euo pipefail

PORT=443
BIN=/usr/local/bin/pqn-edge
ETC=/etc/postqnet
SITE=/usr/local/share/postqnet/site
UNITS=/etc/systemd/system
HERE=$(cd "$(dirname "$0")" && pwd)

ok() { printf 'OK: %s\n' "$*"; }
note() { printf 'NOTE: %s\n' "$*"; }
fail() {
  printf 'PROBLEM: %s\n' "$1"
  [ -z "${2:-}" ] || printf 'What to do: %s\n' "$2"
  exit 1
}

[ "$(id -u)" -eq 0 ] || fail "this setup needs root" "log in as root, or use a user with passwordless sudo"
[ -d /run/systemd/system ] || fail "this server has no systemd" "use a VPS with Ubuntu 24.04, Debian 13 or newer"

firewall() { # allow | remove
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    if [ "$1" = allow ]; then ufw allow "$PORT/udp" >/dev/null; else ufw delete allow "$PORT/udp" >/dev/null 2>&1 || true; fi
    ok "firewall (ufw): UDP $PORT $1"
  fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    if [ "$1" = allow ]; then firewall-cmd --add-port="$PORT/udp" --permanent >/dev/null; else firewall-cmd --remove-port="$PORT/udp" --permanent >/dev/null 2>&1 || true; fi
    firewall-cmd --reload >/dev/null
    ok "firewall (firewalld): UDP $PORT $1"
  fi
}

ORIGIN='' HOST=''
while [ $# -gt 0 ]; do
  case "$1" in
  --uninstall)
    systemctl disable --now pqn-edge.socket pqn-edge.service pqn-site.service >/dev/null 2>&1 || true
    rm -f "$UNITS"/pqn-edge.socket "$UNITS"/pqn-edge.service "$UNITS"/pqn-site.service "$BIN"
    rm -rf "$(dirname "$SITE")"
    systemctl daemon-reload
    firewall remove
    ok "PostQNet is removed from this server."
    note "the server's keys are still in $ETC. Delete that folder only if you will not run this site again: with new keys, every visitor has to accept a new identity."
    exit 0
    ;;
  --origin) ORIGIN=${2:-} && shift 2 ;;
  --host) HOST=${2:-} && shift 2 ;;
  *) fail "unknown option $1" ;;
  esac
done
[ -n "$ORIGIN" ] || fail "--origin is missing" "you do not start this by hand: double-click deploy.bat on your Windows PC, and it runs this here"

# --- the addresses that visitors will use
is_public() { # leaves out private, shared, local and reserved ranges
  case "$1" in
  10.* | 127.* | 0.* | 169.254.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].* | 100.6[4-9].* | 100.[7-9][0-9].* | 100.1[01][0-9].* | 100.12[0-7].*) return 1 ;;
  *:*) case "$1" in 2* | 3*) return 0 ;; *) return 1 ;; esac ;;
  *.*.*.*) return 0 ;;
  *) return 1 ;;
  esac
}
FOUND=()
add() {
  is_public "$1" || return 0
  for a in ${FOUND[@]+"${FOUND[@]}"}; do [ "$a" != "$1" ] || return 0; done
  FOUND+=("$1")
}
case "$HOST" in
'') ;;
*[!0-9a-fA-F.:]*) for a in $(getent ahosts "$HOST" | awk '{print $1}' | sort -u); do add "$a"; done ;;
*) add "$HOST" ;;
esac
for a in $(ip -o addr show scope global 2>/dev/null | grep -v -e temporary -e deprecated | awk '{sub(/\/.*/, "", $4); print $4}'); do add "$a"; done
[ ${#FOUND[@]} -gt 0 ] || fail "no public IP address found" "run deploy again with the public IP address of the VPS"
ADDRS=()
for a in "${FOUND[@]}"; do
  case "$a" in *:*) ADDRS+=(--addr "[$a]:$PORT") ;; *) ADDRS+=(--addr "$a:$PORT") ;; esac
done

# --- is the port free?
if command -v ss >/dev/null; then
  other=$(ss -Hulpn "sport = :$PORT" 2>/dev/null | grep -v -e '"pqn-edge"' -e '"systemd"' || true)
  [ -z "$other" ] || fail "UDP port $PORT is used by another program: $other" "stop that program (a web server with HTTP/3?), then run deploy again"
fi

# --- the program
chmod +x "$HERE/pqn-edge"
"$HERE/pqn-edge" version >/dev/null 2>&1 || fail "the uploaded program does not run on this server" "it needs an x86-64 processor and Ubuntu 24.04, Debian 13 or newer"
install -m 755 "$HERE/pqn-edge" "$BIN.new" && mv -f "$BIN.new" "$BIN"
ok "$("$BIN" version) installed"

# --- keys and site
install -d -m 700 "$ETC"
"$BIN" init --dir "$ETC" --origin "$ORIGIN" "${ADDRS[@]}" --experimental yes 2>&1 | sed 's/^/    /'
chmod 600 "$ETC/identity.json"
chmod 644 "$ETC/edge.json"
rm -rf "$SITE.new"
install -d -m 755 "$SITE.new"
cp -r "$HERE/site/." "$SITE.new/"
head -c 10000000 /dev/urandom >"$SITE.new/10mb.bin"
chmod -R a+rX,go-w "$SITE.new"
rm -rf "$SITE" && mv "$SITE.new" "$SITE"
getent group postqnet >/dev/null || groupadd --system postqnet
ok "keys in $ETC, site in $SITE"

# --- services
HARDENING='NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
UMask=0077
LimitCORE=0
MemorySwapMax=0
Restart=on-failure
RestartSec=2'

cat >"$UNITS/pqn-edge.socket" <<EOF
[Unit]
Description=PostQNet: UDP port $PORT

[Socket]
ListenDatagram=$PORT
ReceiveBuffer=4M
SendBuffer=4M

[Install]
WantedBy=sockets.target
EOF

# The edge gets the open socket from systemd. It lives in an empty network of
# its own, so even a flaw in it could not reach anything but the site. It may
# still create sockets there: its QUIC library tries out at start what the
# system can do, and without an answer it would lose packets.
cat >"$UNITS/pqn-edge.service" <<EOF
[Unit]
Description=PostQNet: the server's end of the tunnel
Requires=pqn-edge.socket
Wants=pqn-site.service
After=pqn-edge.socket pqn-site.service

[Service]
ExecStart=$BIN serve --identity \${CREDENTIALS_DIRECTORY}/identity --config \${CREDENTIALS_DIRECTORY}/edge --site unix:/run/postqnet-site/site.sock
LoadCredential=identity:$ETC/identity.json
LoadCredential=edge:$ETC/edge.json
DynamicUser=yes
SupplementaryGroups=postqnet
MemoryMax=512M
TasksMax=64
$HARDENING

[Install]
WantedBy=multi-user.target
EOF

cat >"$UNITS/pqn-site.service" <<EOF
[Unit]
Description=PostQNet: the demo site behind the tunnel

[Service]
ExecStart=$BIN site --root $SITE --at unix:/run/postqnet-site/site.sock
DynamicUser=yes
Group=postqnet
RuntimeDirectory=postqnet-site
RuntimeDirectoryMode=0750
MemoryMax=256M
TasksMax=64
$HARDENING
UMask=0007

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable pqn-edge.socket pqn-edge.service pqn-site.service >/dev/null 2>&1
systemctl stop pqn-edge.service >/dev/null 2>&1 || true
systemctl restart pqn-site.service pqn-edge.socket
systemctl restart pqn-edge.service
sleep 1
for u in pqn-site.service pqn-edge.service; do
  if ! systemctl is-active --quiet "$u"; then
    journalctl -u "$u" -n 12 --no-pager 2>/dev/null || true
    fail "$u did not start (its last lines are above)" "send these lines when you report the problem"
  fi
done
ok "services running on UDP $PORT (they start again after a reboot)"
firewall allow

"$BIN" descriptor --dir "$ETC" >"$HERE/pqn.json"
chmod 644 "$HERE/pqn.json"
ok "the server's link: $("$BIN" link --dir "$ETC")"
note "if your VPS provider has a firewall in its web panel, allow UDP $PORT there too."
