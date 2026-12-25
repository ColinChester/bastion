#!/usr/bin/env bash
# Bastion Phase 3 setup: the executor (in bastiond) and the action gateway (a container).
#
# Safe to re-run. It:
#   1. updates bastiond
#   2. creates the gateway's command-signing key (kept in deploy/.env.gateway, never shown)
#   3. turns on bastiond's executor in SHADOW mode, trusting only that key
#   4. starts the gateway container and rebuilds the others
#   5. runs the checks and tells you how to register your passkey
#
# Nothing here lets Bastion change your Mac. Shadow mode only logs what it would have
# done. After 14 days, you switch real actions on yourself:  sudo bastion autonomy on
#
#   ./scripts/setup-phase3.sh              full setup
#   ./scripts/setup-phase3.sh --no-update  skip reinstalling bastiond
#   ./scripts/setup-phase3.sh --new-key    replace the signing key (old commands stop working)
set -euo pipefail

UPDATE=1; NEWKEY=0
for a in "$@"; do
  case "$a" in
    --no-update) UPDATE=0 ;;
    --new-key) NEWKEY=1 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
REPO="$(cd "$(dirname "$0")/.." && pwd)"
ENVF="$REPO/deploy/.env"
GWF="$REPO/deploy/.env.gateway"
KEYTMP="$REPO/deploy/.gateway-key"
COMPOSE=(docker compose -f "$REPO/deploy/docker-compose.yml")
BASTION=/usr/local/bin/bastion
CONSOLE_PORT=8444   # not 443, which other apps such as T3 Code claim (issue 62)
STEP=0

step() { STEP=$((STEP + 1)); printf '\n\033[1m[%d] %s\033[0m\n' "$STEP" "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf '    \033[33m! %s\033[0m\n' "$*"; }
die()  { printf '\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

get_env() { grep -E "^$2=" "$1" 2>/dev/null | tail -1 | cut -d= -f2- || true; }
set_env() {  # set_env FILE KEY VALUE  (never echoes the value)
  local tmp; tmp="$(mktemp)"
  grep -vE "^$2=" "$1" > "$tmp" 2>/dev/null || true
  printf '%s=%s\n' "$2" "$3" >> "$tmp"
  cat "$tmp" > "$1"; rm -f "$tmp"
}

[[ "$(uname -s)" == "Darwin" ]] || die "Run this on your Mac."
[[ $EUID -ne 0 ]] || die "Run as yourself, not root (it asks for sudo when needed)."
[[ -x "$BASTION" ]] || die "Phase 1 isn't installed. Run ./scripts/bootstrap.sh first."
[[ -f "$ENVF" ]] || die "Phase 2 isn't set up. Run ./scripts/setup-phase2.sh first."
[[ -n "$(get_env "$ENVF" BASTION_EDGE_TOKEN)" ]] || die "deploy/.env has no edge token. Run ./scripts/setup-phase2.sh first."
docker info >/dev/null 2>&1 || die "Docker isn't running. Open OrbStack, then re-run this script."
sudo -v

step "Update bastiond"
if [[ $UPDATE -eq 1 ]]; then
  "$REPO/scripts/bootstrap.sh" --update | tail -12 | sed 's/^/    /'
else
  note "skipped (--no-update)"
fi
"$BASTION" enable-presence --help >/dev/null 2>&1 \
  || die "The installed bastion is too old for this script. Re-run without --no-update."

step "Console address (passkeys are tied to it)"
CONSOLE="$(get_env "$ENVF" BASTION_CONSOLE_URL)"
if [[ "$CONSOLE" == https://* ]]; then
  RP="${CONSOLE#https://}"; RP="${RP%%/*}"; RP="${RP%%:*}"
  if [[ "$RP" == *.ts.net && "${CONSOLE%/}" == "https://$RP" ]]; then
    # An address from before the console had its own port. Passkeys are tied to the host
    # name, not the port, so they keep working.
    CONSOLE="https://$RP:$CONSOLE_PORT"
    set_env "$ENVF" BASTION_CONSOLE_URL "$CONSOLE"
  fi
  if [[ "$RP" == *.ts.net && "$CONSOLE" == "https://$RP:$CONSOLE_PORT" ]]; then
    TS=""
    for c in tailscale /Applications/Tailscale.app/Contents/MacOS/Tailscale; do
      if command -v "$c" >/dev/null 2>&1; then TS="$c"; break; fi
    done
    if [[ -z "$TS" ]] || ! "$TS" serve --bg --https="$CONSOLE_PORT" http://127.0.0.1:8787 \
        >/dev/null 2>&1; then
      warn "tailscale serve failed, so the address below won't open yet. Start Tailscale and"
      warn "re-run this script. Until then, view the console at http://localhost:8787."
    fi
  fi
  note "console: $CONSOLE"
else
  CONSOLE="http://localhost:8787"; RP="localhost"
  warn "No Tailscale HTTPS address in deploy/.env, so approvals will only work in a"
  warn "browser on this Mac (http://localhost:8787). Fix Tailscale Serve with"
  warn "./scripts/setup-phase2.sh and re-run this script to approve from your phone."
fi

step "Gateway signing key"
touch "$GWF"; chmod 600 "$GWF"
if [[ $NEWKEY -eq 1 || -z "$(get_env "$GWF" BASTION_GATEWAY_KEY)" ]]; then
  rm -f "$KEYTMP"
  PUB="$("$BASTION" gateway-keygen --out "$KEYTMP")"
  set_env "$GWF" BASTION_GATEWAY_KEY "$(cat "$KEYTMP")"
  rm -f "$KEYTMP"
  set_env "$GWF" BASTION_GATEWAY_PUBLIC "$PUB"
  note "new key created (private half stays in deploy/.env.gateway, mode 600)"
else
  PUB="$(get_env "$GWF" BASTION_GATEWAY_PUBLIC)"
  note "keeping the existing key"
fi
[[ -n "$PUB" ]] || die "deploy/.env.gateway has a key but no public half. Re-run with --new-key."
if [[ -z "$(get_env "$ENVF" BASTION_GATEWAY_TOKEN)" ]]; then
  set_env "$ENVF" BASTION_GATEWAY_TOKEN "$(openssl rand -hex 32)"
fi
set_env "$GWF" BASTION_GATEWAY_TOKEN "$(get_env "$ENVF" BASTION_GATEWAY_TOKEN)"
set_env "$GWF" BASTION_EDGE_TOKEN "$(get_env "$ENVF" BASTION_EDGE_TOKEN)"
set_env "$ENVF" COMPOSE_PROFILES actions

step "Heartbeat (tells sleep apart from silence)"
if [[ -z "$(get_env "$ENVF" BASTION_PRESENCE_TOKEN)" ]]; then
  set_env "$ENVF" BASTION_PRESENCE_TOKEN "$(openssl rand -hex 32)"
fi
get_env "$ENVF" BASTION_PRESENCE_TOKEN \
  | sudo "$BASTION" enable-presence --url http://127.0.0.1:8787 | sed 's/^/    /'

step "Turn on the executor"
sudo "$BASTION" enable-executor --public-key "$PUB" --rp-id "$RP" --origin "$CONSOLE" \
  | sed 's/^/    /'
sudo launchctl kickstart -k system/com.bastion.bastiond
sleep 3
AUTONOMY_STATUS="$(sudo "$BASTION" autonomy status)"
printf '%s\n' "$AUTONOMY_STATUS" | sed 's/^/    /'

step "Build and start the containers"
"${COMPOSE[@]}" up -d --build 2>&1 | tail -8 | sed 's/^/    /'

step "Checks"
sleep 15   # the heartbeat retries every 10 s while the console restarts
"${COMPOSE[@]}" exec -T core bastion-core check | sed 's/^/    /' || true
sudo "$BASTION" doctor | grep -E "executor|passkey|audit" | sed 's/^/    /' || true

if grep -q '^automatic containment: ON$' <<<"$AUTONOMY_STATUS"; then
  cat <<EOF2

Done. Automatic containment is ON.

1. Register your passkey (once per device you want to approve from):
     sudo bastion passkey enroll
   then open  $CONSOLE/enroll  on your phone and type the code it prints.

2. Turn automatic containment off again at any time:
     sudo bastion autonomy off
EOF2
else
  cat <<EOF2

Done. Bastion is in SHADOW mode: it records what it would have done and changes nothing.

1. Register your passkey (once per device you want to approve from):
     sudo bastion passkey enroll
   then open  $CONSOLE/enroll  on your phone and type the code it prints.

2. For the next 14 days, look at  $CONSOLE/approvals  now and then (or run
   sudo bastion actions). Every "shadow" line is something Bastion would have done.
   If any of them would have been wrong, tell Claude before going live.

3. When the 14 days are clean, switch real containment on yourself:
     sudo bastion autonomy on
   and off again at any time:
     sudo bastion autonomy off

Try it safely now:  ./scripts/test-triggers.sh   (shadow entries appear, nothing changes)
EOF2
fi
