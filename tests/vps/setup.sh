#!/usr/bin/env bash
# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.
#
# Sets up the real server here as deploy.bat does on a VPS, with systemd and
# all its confinement, connects to it, plays the interception drill, updates
# the server and removes it again. For throwaway machines, as root:
#
#   tests/vps/setup.sh PQN-EDGE PQN-BENCH PQN-BRIDGE
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
edge=$(realpath "$1") bench=$(realpath "$2") bridge=$(realpath "$3")
# Release builds take public addresses only. This one stays on this machine.
ip=198.41.0.99
site=postqnet.pages.dev

step() { printf '\n--- %s\n' "$*"; }
good() { printf 'ok    %s\n' "$*"; }
bad() {
  printf 'FAIL  %s\n' "$*"
  journalctl -u pqn-edge -u pqn-site -n 40 --no-pager || true
  exit 1
}

ip addr add "$ip/32" dev lo
work=$(mktemp -d)
chmod 755 "$work"
mkdir "$work/up" "$work/drill"
cp -r "$edge" "$root/deploy/server/vps-setup.sh" "$root/site" "$work/up/"
cp "$bench" "$root/deploy/drill/drill.sh" "$work/drill/"

step "the setup, by hand and wrong"
if said=$(bash "$work/up/vps-setup.sh"); then bad "it ran without a site"; fi
[[ $said == *"double-click deploy.bat on your Windows PC"* ]] || bad "$said"
good "it points to the Windows PC"

step "the setup"
bash "$work/up/vps-setup.sh" --origin "$site" --host "$ip" || bad "vps-setup.sh"
"$bridge" check "$work/up/pqn.json" || bad "the tunnel"
good "a visitor reaches the site through the confined server"

step "the interception drill"
said=$(bash "$work/drill/drill.sh" start) || bad "$said"
hash=$(sed -n 's/^HASH=//p' <<<"$said")
python3 - "$work/up/pqn.json" "$hash" "$ip" >"$work/altered.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
d["edge"].update(addrs=[sys.argv[3] + ":8443"], cert_sha256=sys.argv[2])
json.dump(d, sys.stdout)
P
if said=$("$bridge" check "$work/altered.json"); then bad "nobody noticed the interceptor"; fi
[[ $said == *PQN-E103* ]] || bad "$said"
good "the visitor is stopped: $said"
sleep 1
said=$(bash "$work/drill/drill.sh" log)
[[ $said == *'"event":"interception"'*'"diagnosis":"key-file-altered"'* ]] || bad "the server's log: $said"
good "the server was told"
bash "$work/drill/drill.sh" stop
if pgrep -f "pqn-bench intercept" >/dev/null || [ -e /var/lib/postqnet-drill ]; then bad "the interceptor is still there"; fi
good "nothing of the drill is left"

step "an update"
before=$(sha256sum /etc/postqnet/identity.json)
bash "$work/up/vps-setup.sh" --origin "$site" --host "$ip" >/dev/null || bad "the second setup"
[ "$before" = "$(sha256sum /etc/postqnet/identity.json)" ] || bad "the keys changed"
"$bridge" check "$work/up/pqn.json" >/dev/null || bad "the tunnel after the update"
good "the keys stay, and the tunnel works"

step "the end"
bash "$work/up/vps-setup.sh" --uninstall
if systemctl is-active --quiet pqn-edge.service || [ -e /usr/local/bin/pqn-edge ]; then bad "the server is still there"; fi
[ -s /etc/postqnet/identity.json ] || bad "the keys are gone"
good "removed, with the keys kept"
ip addr del "$ip/32" dev lo
rm -rf "$work"
printf '\nall passed\n'
