#!/usr/bin/env bash
# Print the tailnet policy for Bastion's server, filled in for this Mac. Changes nothing.
# bash 3.2 compatible (macOS default /bin/bash).
#
# Usage: ./scripts/tailnet-policy.sh | pbcopy
# then replace everything at https://login.tailscale.com/admin/acls/file and save.
#
# The output has your login and device addresses in it: never commit it.
# Run it again if this Mac is ever removed from Tailscale and added back (its address changes).
set -euo pipefail

die() { echo "$*" >&2; exit 1; }

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/core-host.sh
. "$REPO/scripts/core-host.sh"

TS="$(find_tailscale)"
[[ -n "$TS" ]] || die "Tailscale CLI not found."
STATUS="$("$TS" status --json)" || die "tailscale status failed. Is Tailscale running?"

STATUS="$STATUS" python3 - "$REPO/deploy/tailscale/policy.hujson.tmpl" <<'PY'
import ipaddress
import json
import os
import re
import sys

status = json.loads(os.environ["STATUS"])
me = status.get("Self") or {}
if status.get("BackendState") != "Running" or me.get("Tags"):
    raise SystemExit("Run this on the Mac, signed in to Tailscale with your own account.")
owner = (status.get("User") or {}).get(str(me.get("UserID")), {}).get("LoginName", "")
if not re.fullmatch(r"[^\s\"\\@]+@[^\s\"\\@]+", owner):
    raise SystemExit("Couldn't read your Tailscale login.")


def addresses(device):
    return sorted((ipaddress.ip_address(a) for a in device.get("TailscaleIPs") or []),
                  key=lambda a: a.version)


mine = addresses(me)
if [a.version for a in mine] != [4, 6]:
    raise SystemExit("Expected one IPv4 and one IPv6 Tailscale address on this Mac.")

# The tests also prove that the server can't reach any other device you own, such as the phone.
deny = []
for peer in (status.get("Peer") or {}).values():
    if peer.get("Tags") or peer.get("UserID") != me.get("UserID"):
        continue
    for addr in addresses(peer):
        host = f"[{addr}]" if addr.version == 6 else str(addr)
        deny += [f'\t\t\t\t"{host}:{port}",' for port in (22, 443)]

with open(sys.argv[1], encoding="utf-8") as f:
    text = f.read()
text = text[text.index("{\n"):]   # drop the template's own header
for name, value in {"__MAC_IP4__": str(mine[0]), "__MAC_IP6__": str(mine[1]),
                    "__OWNER__": owner, "__PEER_DENY__\n": "".join(d + "\n" for d in deny)}.items():
    text = text.replace(name, value)
if re.search(r"__[A-Z0-9_]+__", text):
    raise SystemExit("The template has a name this script doesn't fill in.")
sys.stdout.write(text)
PY
