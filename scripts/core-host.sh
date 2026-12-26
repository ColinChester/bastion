# shellcheck shell=bash
# Shared helpers for running Bastion's core on a separate Tailscale host (BASTION_CORE_HOST).
# Sourced by scripts/setup-phase2.sh and scripts/setup-phase3.sh after note/warn/die are defined.
# Compatible with bash 3.2 on macOS.

CONSOLE_URL_FILE="${CONSOLE_URL_FILE:-/opt/bastion/console-url}"

validate_core_host() {
  local host="$1"
  local re='^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+ts\.net$'
  if [[ ! "$host" =~ $re ]]; then
    die "BASTION_CORE_HOST must be a plain lowercase *.ts.net host name (no scheme, port or path), e.g. bastion-vm.example.ts.net"
  fi
}

find_tailscale() {
  local c
  for c in tailscale /Applications/Tailscale.app/Contents/MacOS/Tailscale; do
    if command -v "$c" >/dev/null 2>&1; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  return 0
}

local_ts_name() {
  local ts="$1"
  [[ -n "$ts" ]] || return 0
  "$ts" status --json 2>/dev/null \
    | sed -n 's/.*"DNSName": *"\([^"]*\)\.".*/\1/p' | head -1 || true
}

# Going back to the Mac: starting its core while the server still runs one would make both
# analyse, and pay for, every detection.
refuse_while_server_runs() {
  local console="$1" ts name host
  host="${console#https://}"; host="${host%%/*}"; host="${host%%:*}"
  [[ "$host" == *.ts.net ]] || return 0
  ts="$(find_tailscale)"
  name="$(local_ts_name "$ts")"
  [[ -n "$name" && "$host" != "$name" ]] || return 0
  if curl -fsS --max-time 5 "https://$host/healthz" >/dev/null 2>&1; then
    die "Bastion still runs on $host, and two cores must not run together. Stop it first:
  ssh ubuntu@$host 'cd /opt/bastion && docker compose stop'
then re-run this script. To keep it on the server, set BASTION_CORE_HOST in deploy/.env."
  fi
}

write_console_url() {
  local url="$1"
  printf '%s\n' "$url" | sudo tee "$CONSOLE_URL_FILE" >/dev/null
  sudo chmod 644 "$CONSOLE_URL_FILE"
}

clear_console_url() {
  if [[ -e "$CONSOLE_URL_FILE" ]]; then
    sudo rm -f "$CONSOLE_URL_FILE"
  fi
}

stop_local_core() {
  local repo="$1"
  # Stop without removing containers or volumes so rollback keeps its data.
  docker compose -f "$repo/deploy/docker-compose.yml" stop core web ntfy 2>&1 | sed 's/^/    /'
}

serve_mac_backends() {
  local ts="$1" ok=1
  if ! "$ts" serve --bg --tcp=8765 tcp://127.0.0.1:8765 >/dev/null 2>&1; then
    warn "tailscale serve failed for edge API (tcp 8765)."
    ok=0
  fi
  if ! "$ts" serve --bg --tcp=8788 tcp://127.0.0.1:8788 >/dev/null 2>&1; then
    warn "tailscale serve failed for gateway (tcp 8788)."
    ok=0
  fi
  # To the trace filter (6007), never to Phoenix itself: Serve also shares everything below a
  # path, and Phoenix deletes traces there (issue 65). Serve strips --set-path before proxying,
  # so the target repeats it.
  if ! "$ts" serve --bg --http=6006 --set-path=/v1/traces http://127.0.0.1:6007/v1/traces >/dev/null 2>&1; then
    warn "tailscale serve failed for the trace filter (http 6006)."
    ok=0
  fi
  if [[ $ok -eq 1 ]]; then
    note "edge API: tcp 8765 -> 127.0.0.1:8765"
    note "gateway:  tcp 8788 -> 127.0.0.1:8788"
    note "traces:   http 6006 /v1/traces -> 127.0.0.1:6007/v1/traces"
  fi
}

unserve_mac_backends() {
  local ts="$1" mode="${2:-always}" has_8765=0 has_8788=0 has_6006=0
  if [[ "$mode" == "--if-present" ]]; then
    local status found
    status="$("$ts" serve status --json 2>/dev/null || true)"
    [[ -n "$status" ]] || return 0
    if command -v python3 >/dev/null 2>&1; then
      found="$(printf '%s' "$status" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
tcp = d.get("TCP") or {}
if (tcp.get("8765") or {}).get("TCPForward") == "127.0.0.1:8765":
    print("8765")
if (tcp.get("8788") or {}).get("TCPForward") == "127.0.0.1:8788":
    print("8788")
for hp, cfg in (d.get("Web") or {}).items():
    if hp.endswith(":6006"):
        h = (cfg.get("Handlers") or {}).get("/v1/traces") or {}
        # 6006: entries made before the filter existed.
        if h.get("Proxy", "").startswith(("http://127.0.0.1:6006/", "http://127.0.0.1:6007/")):
            print("6006")
            break
' 2>/dev/null || true)"
      case "$found" in *8765*) has_8765=1 ;; esac
      case "$found" in *8788*) has_8788=1 ;; esac
      case "$found" in *6006*) has_6006=1 ;; esac
    fi
    [[ $((has_8765 + has_8788 + has_6006)) -gt 0 ]] || return 0
  else
    has_8765=1; has_8788=1; has_6006=1
  fi
  if [[ $has_8765 -eq 1 ]]; then
    "$ts" serve --tcp=8765 off >/dev/null 2>&1 || warn "couldn't remove tailscale serve tcp 8765"
  fi
  if [[ $has_8788 -eq 1 ]]; then
    "$ts" serve --tcp=8788 off >/dev/null 2>&1 || warn "couldn't remove tailscale serve tcp 8788"
  fi
  if [[ $has_6006 -eq 1 ]]; then
    "$ts" serve --http=6006 --set-path=/v1/traces off >/dev/null 2>&1 \
      || warn "couldn't remove tailscale serve http 6006 /v1/traces"
  fi
  if [[ $has_6006 -eq 1 ]]; then
    # docker-compose.yml doesn't have the filter, so nothing else would ever stop it.
    # shellcheck disable=SC2153  # REPO is set by the script that sources this file
    docker compose -f "$REPO/deploy/docker-compose.mac.yml" rm -sf trace-filter >/dev/null 2>&1 \
      || warn "couldn't remove the trace filter container"
  fi
  note "removed Bastion's server-mode Tailscale Serve entries (8765, 8788, 6006 /v1/traces)"
}

_check_http_ok() {
  local label="$1" url="$2" attempts="${3:-1}" i body
  for i in $(seq 1 "$attempts"); do
    body="$(curl -fsS --max-time 5 "$url" 2>/dev/null || true)"
    if [[ "$body" == *'"ok":true'* || "$body" == *'"ok": true'* ]]; then
      note "[ ok ] $label ($url)"
      return 0
    fi
    [[ "$i" -lt "$attempts" ]] && sleep 2
  done
  warn "[fail] $label ($url)"
  return 1
}

check_mac_and_server() {
  local core_host="$1"
  _check_http_ok "edge API" "http://127.0.0.1:8765/v1/health" 5 || true
  _check_http_ok "gateway"  "http://127.0.0.1:8788/healthz" 10 || true
  _check_http_ok "traces"   "http://127.0.0.1:6007/healthz" 10 || true
  _check_http_ok "console"  "https://$core_host/healthz" 3 || true
}

print_server_env_note() {
  cat <<'EOF2'

Match these keys in /opt/bastion/.env on the server (never printed here):
  BASTION_EDGE_TOKEN
  BASTION_GATEWAY_TOKEN
  BASTION_PRESENCE_TOKEN
  BASTION_NTFY_TOPIC
Send them with:  ./scripts/deploy-aws.sh env
EOF2
}
