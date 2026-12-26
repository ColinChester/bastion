#!/usr/bin/env bash
# Build, deploy, configure, inspect, and roll back Bastion on the AWS server.
#
# Usage:
#   ./scripts/deploy-aws.sh [--host HOST] [--allow-dirty]
#   ./scripts/deploy-aws.sh --start-core [--host HOST]
#   ./scripts/deploy-aws.sh --rollback [--host HOST]
#   ./scripts/deploy-aws.sh env [--host HOST]
#   ./scripts/deploy-aws.sh status [--host HOST]
#
# The server has a 12 GB disk and no IPv4 internet, so images are built on the Mac
# for linux/arm64 and streamed directly to `docker load` over Tailscale SSH.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
ENVF="$REPO/deploy/.env"
COMPOSE_SRC="$REPO/deploy/docker-compose.aws.yml"
HEALTH_TIMEOUT="${BASTION_HEALTH_TIMEOUT:-60}"
CORE_STABLE_SECS="${BASTION_CORE_STABLE_SECS:-10}"
REMOTE_DIR="/opt/bastion"
REMOTE_USER="ubuntu"
# accept-new: with BatchMode, ssh would refuse a server it has never seen. Tailscale has already
# checked that it is the right machine.
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3)

ACTION="deploy"
HOST_ARG=""
ALLOW_DIRTY=0

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*"; }

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

get_env() { grep -E "^$2=" "$1" 2>/dev/null | tail -1 | cut -d= -f2- || true; }

validate_host() {
  local h="$1"
  [[ -n "$h" ]] || die "No server host. Pass --host HOST or set BASTION_CORE_HOST in deploy/.env."
  [[ "$h" != -* ]] || die "Invalid host (must not start with '-'): $h"
  [[ ${#h} -le 253 ]] || die "Invalid host (too long): $h"
  if [[ ! "$h" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$ ]]; then
    die "Invalid host name: $h"
  fi
}

validate_positive_int() {
  [[ "$2" =~ ^[0-9]+$ ]] || die "$1 must be a non-negative integer: $2"
}

find_tailscale() {
  local c
  for c in tailscale /Applications/Tailscale.app/Contents/MacOS/Tailscale; do
    if command -v "$c" >/dev/null 2>&1; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  return 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      [[ $# -ge 2 ]] || die "--host requires a value"
      HOST_ARG="$2"; shift 2 ;;
    --host=*)
      HOST_ARG="${1#--host=}"; shift ;;
    --allow-dirty)
      ALLOW_DIRTY=1; shift ;;
    --start-core)
      ACTION="start-core"; shift ;;
    --rollback)
      ACTION="rollback"; shift ;;
    env|status)
      ACTION="$1"; shift ;;
    -h|--help)
      usage 0 ;;
    *)
      die "Unknown argument: $1" ;;
  esac
done

HOST="${HOST_ARG:-$(get_env "$ENVF" BASTION_CORE_HOST)}"
validate_host "$HOST"
validate_positive_int BASTION_HEALTH_TIMEOUT "$HEALTH_TIMEOUT"
validate_positive_int BASTION_CORE_STABLE_SECS "$CORE_STABLE_SECS"
TARGET="${REMOTE_USER}@${HOST}"

remote_bash() {
  ssh "${SSH_OPTS[@]}" -- "$TARGET" bash -s
}

# Shared shell helpers embedded in remote scripts so every mode uses the same checks.
remote_preamble() {
  cat <<'EOF'
set -euo pipefail
REMOTE_DIR=/opt/bastion
COMPOSE=(docker compose -f "$REMOTE_DIR/docker-compose.yml")

require_ready() {
  test -f /var/lib/bastion-ready || { echo "ERROR: /var/lib/bastion-ready missing; first boot not finished" >&2; exit 1; }
  test -d "$REMOTE_DIR" || { echo "ERROR: $REMOTE_DIR missing" >&2; exit 1; }
}

take_lock() {
  exec 9>"$REMOTE_DIR/.deploy.lock"
  flock -n 9 || { echo "ERROR: another deploy is already running" >&2; exit 1; }
}

core_is_active() {
  local st
  st="$(docker ps --filter label=com.docker.compose.project=bastion \
    --filter label=com.docker.compose.service=core --format '{{.State}}' 2>/dev/null | head -1 || true)"
  [[ "$st" == "running" || "$st" == "restarting" ]]
}

core_container_id() {
  docker ps -a --filter label=com.docker.compose.project=bastion \
    --filter label=com.docker.compose.service=core --format '{{.ID}}' 2>/dev/null | head -1 || true
}

wait_http() {
  local name="$1" url="$2" timeout="$3" waited=0
  while [[ $waited -lt $timeout ]]; do
    if curl -fsS -g --max-time 3 "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
    waited=$((waited + 2))
  done
  echo "ERROR: $name health check failed at $url after ${timeout}s" >&2
  return 1
}

wait_core_stable() {
  local timeout="$1" stable="$2" waited=0 cid st restarts_before restarts_after
  cid=""
  while [[ $waited -lt $timeout ]]; do
    cid="$(core_container_id)"
    if [[ -n "$cid" ]]; then
      st="$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || true)"
      [[ "$st" == "running" ]] && break
    fi
    sleep 2
    waited=$((waited + 2))
  done
  if [[ -z "$cid" ]] || [[ "$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || true)" != "running" ]]; then
    echo "ERROR: core container is not running after ${timeout}s" >&2
    return 1
  fi
  restarts_before="$(docker inspect -f '{{.RestartCount}}' "$cid" 2>/dev/null || echo -1)"
  sleep "$stable"
  st="$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || true)"
  restarts_after="$(docker inspect -f '{{.RestartCount}}' "$cid" 2>/dev/null || echo -2)"
  if [[ "$st" != "running" || "$restarts_before" != "$restarts_after" ]]; then
    echo "ERROR: core unstable (status=$st restarts=$restarts_before->$restarts_after)" >&2
    return 1
  fi
  return 0
}

check_health() {
  local check_core="$1" timeout="$2" stable="$3"
  wait_http web http://[::1]:8787/healthz "$timeout" || return 1
  wait_http ntfy http://[::1]:8090/v1/health "$timeout" || return 1
  if [[ "$check_core" == "1" ]]; then
    wait_core_stable "$timeout" "$stable" || return 1
  fi
  return 0
}

start_services() {
  local with_core="$1"
  # "|| return 1" because set -e doesn't work inside a condition, which is where this is called.
  "${COMPOSE[@]}" up -d --no-build ntfy || return 1
  "${COMPOSE[@]}" up -d --no-build --force-recreate web || return 1
  if [[ "$with_core" == "1" ]]; then
    "${COMPOSE[@]}" up -d --no-build --force-recreate core || return 1
  fi
}

cleanup_tags() {
  local old_prev_id="${1:-}" cur_id prev_id ref
  cur_id="$(docker image inspect -f '{{.Id}}' bastion-core:current 2>/dev/null || true)"
  prev_id="$(docker image inspect -f '{{.Id}}' bastion-core:previous 2>/dev/null || true)"
  while IFS= read -r ref; do
    case "$ref" in
      ""|bastion-core:current|bastion-core:previous|bastion-core:\<none\>) continue ;;
      *) docker image rm "$ref" >/dev/null 2>&1 || true ;;
    esac
  done < <(docker image ls --format '{{.Repository}}:{{.Tag}}' bastion-core 2>/dev/null || true)
  # Remove only the displaced image ID so the 12 GB disk keeps just current and previous.
  if [[ -n "$old_prev_id" && "$old_prev_id" != "$cur_id" && "$old_prev_id" != "$prev_id" ]]; then
    docker image rm "$old_prev_id" >/dev/null 2>&1 || true
  fi
}
EOF
}

check_local_core_stopped() {
  local running
  if ! running="$(docker ps --filter label=com.docker.compose.project=bastion \
    --filter label=com.docker.compose.service=core --format '{{.ID}}' 2>&1)"; then
    die "Could not check local Docker containers: $running"
  fi
  if [[ -n "$running" ]]; then
    die "Refusing to start server core: local bastion core container is still running ($running)."
  fi
}

do_deploy() {
  [[ -f "$COMPOSE_SRC" ]] || die "Missing compose file: $COMPOSE_SRC"
  docker info >/dev/null 2>&1 || die "Docker isn't running on this Mac."

  local dirty_state short_sha tag compose_b64
  dirty_state="$(git -C "$REPO" status --porcelain)"
  if [[ -n "$dirty_state" && $ALLOW_DIRTY -ne 1 ]]; then
    die "Checkout is dirty. Commit changes or pass --allow-dirty."
  fi
  short_sha="$(git -C "$REPO" rev-parse --short HEAD)"
  tag="$short_sha"
  [[ -n "$dirty_state" ]] && tag="${short_sha}-dirty"
  [[ "$tag" =~ ^[A-Za-z0-9_.-]+$ ]] || die "Invalid image tag: $tag"

  note "Building bastion-core:$tag for linux/arm64"
  docker build --platform linux/arm64 -f "$REPO/deploy/Dockerfile" -t "bastion-core:$tag" "$REPO"

  note "Streaming bastion-core:$tag to $HOST"
  # Load under the deploy lock so overlapping runs cannot race or fill the disk.
  docker save "bastion-core:$tag" | gzip | ssh "${SSH_OPTS[@]}" -- "$TARGET" \
    'set -eu; test -f /var/lib/bastion-ready || { echo "ERROR: /var/lib/bastion-ready missing" >&2; exit 1; }; exec 9>/opt/bastion/.deploy.lock; flock -n 9 || { echo "ERROR: another deploy is already running" >&2; exit 1; }; gunzip | docker load'

  compose_b64="$(base64 < "$COMPOSE_SRC" | tr -d '\n')"

  note "Activating bastion-core:$tag on $HOST"
  {
    remote_preamble
    printf 'TAG=%q\nCOMPOSE_B64=%q\nHEALTH_TIMEOUT=%q\nCORE_STABLE_SECS=%q\n' \
      "$tag" "$compose_b64" "$HEALTH_TIMEOUT" "$CORE_STABLE_SECS"
    cat <<'EOF'
require_ready
take_lock
test -f "$REMOTE_DIR/.env" || { echo "ERROR: $REMOTE_DIR/.env missing; run deploy-aws.sh env first" >&2; exit 1; }
docker image inspect "bastion-core:$TAG" >/dev/null 2>&1 || { echo "ERROR: image bastion-core:$TAG not loaded" >&2; exit 1; }

had_prev=0
old_prev_id="$(docker image inspect -f '{{.Id}}' bastion-core:previous 2>/dev/null || true)"
old_cur_id="$(docker image inspect -f '{{.Id}}' bastion-core:current 2>/dev/null || true)"
new_id="$(docker image inspect -f '{{.Id}}' "bastion-core:$TAG")"

core_was_running=0
if core_is_active; then
  core_was_running=1
fi

compose_tmp="$(mktemp "$REMOTE_DIR/docker-compose.yml.XXXXXX")"
trap 'rm -f "$compose_tmp"' EXIT
printf '%s' "$COMPOSE_B64" | base64 -d > "$compose_tmp"
chmod 600 "$compose_tmp"

had_old_compose=0
if [[ -f "$REMOTE_DIR/docker-compose.yml" ]]; then
  cp -p "$REMOTE_DIR/docker-compose.yml" "$REMOTE_DIR/docker-compose.yml.prev"
  had_old_compose=1
fi
mv "$compose_tmp" "$REMOTE_DIR/docker-compose.yml"

# Keep the older :previous intact when redeploying the exact same image ID.
if [[ -n "$old_cur_id" && "$old_cur_id" != "$new_id" ]]; then
  docker tag "$old_cur_id" bastion-core:previous
  had_prev=1
elif [[ -n "$old_prev_id" ]]; then
  had_prev=1
fi
docker tag "$new_id" bastion-core:current

if ! start_services "$core_was_running" \
  || ! check_health "$core_was_running" "$HEALTH_TIMEOUT" "$CORE_STABLE_SECS"; then
  echo "Deploy health check failed; dumping recent logs." >&2
  "${COMPOSE[@]}" logs --tail=30 web ntfy >&2 || true
  if [[ "$core_was_running" == "1" ]]; then
    "${COMPOSE[@]}" logs --tail=30 core >&2 || true
  fi
  if [[ "$had_prev" == "1" ]]; then
    echo "Rolling back to bastion-core:previous." >&2
    prev_id="$(docker image inspect -f '{{.Id}}' bastion-core:previous)"
    docker tag "$prev_id" bastion-core:current
    if [[ "$had_old_compose" == "1" && -f "$REMOTE_DIR/docker-compose.yml.prev" ]]; then
      mv "$REMOTE_DIR/docker-compose.yml.prev" "$REMOTE_DIR/docker-compose.yml"
    fi
    if start_services "$core_was_running" \
      && check_health "$core_was_running" "$HEALTH_TIMEOUT" "$CORE_STABLE_SECS"; then
      # The version before stays available, and the failed one doesn't fill the disk.
      if [[ -n "$old_prev_id" ]]; then docker tag "$old_prev_id" bastion-core:previous; fi
      cleanup_tags
      echo "Rollback succeeded; previous version is running." >&2
    else
      echo "ERROR: rollback health check also failed." >&2
    fi
  fi
  exit 1
fi

rm -f "$REMOTE_DIR/docker-compose.yml.prev"
cleanup_tags "$old_prev_id"
if [[ "$core_was_running" == "1" ]]; then
  echo "Deployed bastion-core:$TAG (web, ntfy, core healthy)."
else
  echo "Deployed bastion-core:$TAG (web, ntfy healthy; core left stopped)."
fi
EOF
  } | remote_bash
}

do_start_core() {
  check_local_core_stopped
  note "Starting core on $HOST"
  {
    remote_preamble
    printf 'HEALTH_TIMEOUT=%q\nCORE_STABLE_SECS=%q\n' "$HEALTH_TIMEOUT" "$CORE_STABLE_SECS"
    cat <<'EOF'
require_ready
take_lock
test -f "$REMOTE_DIR/.env" || { echo "ERROR: $REMOTE_DIR/.env missing; run deploy-aws.sh env first" >&2; exit 1; }
"${COMPOSE[@]}" up -d --no-build core
check_health 1 "$HEALTH_TIMEOUT" "$CORE_STABLE_SECS"
echo "Core started and healthy."
EOF
  } | remote_bash
}

do_rollback() {
  note "Rolling back $HOST"
  {
    remote_preamble
    printf 'HEALTH_TIMEOUT=%q\nCORE_STABLE_SECS=%q\n' "$HEALTH_TIMEOUT" "$CORE_STABLE_SECS"
    cat <<'EOF'
require_ready
take_lock
cur_id="$(docker image inspect -f '{{.Id}}' bastion-core:current 2>/dev/null || true)"
prev_id="$(docker image inspect -f '{{.Id}}' bastion-core:previous 2>/dev/null || true)"
[[ -n "$cur_id" ]] || { echo "ERROR: bastion-core:current not found" >&2; exit 1; }
[[ -n "$prev_id" ]] || { echo "ERROR: bastion-core:previous not found" >&2; exit 1; }
[[ "$cur_id" != "$prev_id" ]] || { echo "ERROR: current and previous point to the same image" >&2; exit 1; }

core_was_running=0
if core_is_active; then
  core_was_running=1
fi

docker tag "$prev_id" bastion-core:current
docker tag "$cur_id" bastion-core:previous
if ! start_services "$core_was_running" \
  || ! check_health "$core_was_running" "$HEALTH_TIMEOUT" "$CORE_STABLE_SECS"; then
  echo "Rollback target failed health check; restoring original tags." >&2
  docker tag "$cur_id" bastion-core:current
  docker tag "$prev_id" bastion-core:previous
  start_services "$core_was_running"
  exit 1
fi
echo "Rollback succeeded (swapped current and previous)."
EOF
  } | remote_bash
}

do_env() {
  [[ -f "$ENVF" ]] || die "Missing $ENVF"

  local ts mac_ip6 mac_name edge_tok presence_tok gw_tok topic tz aws_key env_payload env_b64
  ts="$(find_tailscale)" || die "tailscale CLI not found."
  mac_ip6="$("$ts" ip -6 2>/dev/null | head -1 | tr -d '[:space:]' || true)"
  [[ -n "$mac_ip6" && "$mac_ip6" == *:* && "$mac_ip6" =~ ^[0-9A-Fa-f:]+$ ]] \
    || die "Could not determine a valid Tailscale IPv6 address from 'tailscale ip -6'."

  mac_name="$("$ts" status --json 2>/dev/null \
    | sed -n 's/.*"DNSName": *"\([^"]*\)\.".*/\1/p' | head -1 || true)"
  [[ "$mac_name" =~ ^[a-z0-9.-]+\.ts\.net$ ]] \
    || die "Could not find this Mac's Tailscale name in 'tailscale status'."

  # Allowlist only server keys; never read COMPOSE_PROFILES, ANTHROPIC_API_KEY, or .env.gateway.
  edge_tok="$(get_env "$ENVF" BASTION_EDGE_TOKEN)"
  presence_tok="$(get_env "$ENVF" BASTION_PRESENCE_TOKEN)"
  gw_tok="$(get_env "$ENVF" BASTION_GATEWAY_TOKEN)"
  topic="$(get_env "$ENVF" BASTION_NTFY_TOPIC)"
  tz="$(get_env "$ENVF" TZ)"
  [[ -n "$tz" ]] || tz="America/New_York"

  [[ -n "$edge_tok" ]] || die "deploy/.env is missing BASTION_EDGE_TOKEN"
  [[ -n "$presence_tok" ]] || die "deploy/.env is missing BASTION_PRESENCE_TOKEN"
  [[ -n "$gw_tok" ]] || die "deploy/.env is missing BASTION_GATEWAY_TOKEN"
  [[ -n "$topic" ]] || die "deploy/.env is missing BASTION_NTFY_TOPIC"

  aws_key=""
  if [[ -t 0 ]]; then
    read -r -s -p "Separate Anthropic API key for AWS (Return to keep existing): " aws_key
    echo
  else
    read -r aws_key || true
  fi
  aws_key="${aws_key%$'\r'}"

  local k v
  for k in edge_tok presence_tok gw_tok topic tz aws_key; do
    eval "v=\$$k"
    case "$v" in
      *$'\n'*|*$'\r'*) die "Refusing to send value containing a newline ($k)." ;;
    esac
  done

  env_payload="$(
    printf 'BASTION_EDGE_TOKEN=%s\n' "$edge_tok"
    printf 'BASTION_PRESENCE_TOKEN=%s\n' "$presence_tok"
    printf 'BASTION_GATEWAY_TOKEN=%s\n' "$gw_tok"
    printf 'BASTION_NTFY_TOPIC=%s\n' "$topic"
    printf 'BASTION_CONSOLE_URL=https://%s\n' "$HOST"
    printf 'NTFY_BASE_URL=https://%s:8443\n' "$HOST"
    printf 'BASTION_MAC_IP6=%s\n' "$mac_ip6"
    printf 'BASTION_MAC_NAME=%s\n' "$mac_name"
    printf 'TZ=%s\n' "$tz"
    if [[ -n "$aws_key" ]]; then
      printf 'ANTHROPIC_API_KEY=%s\n' "$aws_key"
    fi
  )"
  env_b64="$(printf '%s\n' "$env_payload" | base64 | tr -d '\n')"
  unset aws_key edge_tok presence_tok gw_tok topic env_payload

  note "Updating $REMOTE_DIR/.env on $HOST"
  {
    remote_preamble
    printf 'ENV_B64=%q\n' "$env_b64"
    cat <<'EOF'
require_ready
take_lock
umask 077
tmp="$(mktemp "$REMOTE_DIR/.env.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

incoming="$(printf '%s' "$ENV_B64" | base64 -d)"
has_key=0
if printf '%s\n' "$incoming" | grep -q '^ANTHROPIC_API_KEY='; then
  has_key=1
fi

printf '%s\n' "$incoming" | while IFS= read -r line; do
  case "$line" in
    "") continue ;;
    COMPOSE_PROFILES=*|BASTION_GATEWAY_KEY=*|BASTION_GATEWAY_PUBLIC=*)
      echo "ERROR: refusing forbidden key in server env" >&2
      exit 1 ;;
  esac
  printf '%s\n' "$line" >> "$tmp"
done

if [[ "$has_key" == "0" ]]; then
  existing_key=""
  if [[ -f "$REMOTE_DIR/.env" ]]; then
    existing_key="$(grep -E '^ANTHROPIC_API_KEY=' "$REMOTE_DIR/.env" | tail -1 || true)"
  fi
  if [[ -n "$existing_key" ]]; then
    printf '%s\n' "$existing_key" >> "$tmp"
  else
    printf 'ANTHROPIC_API_KEY=\n' >> "$tmp"
  fi
fi

chmod 600 "$tmp"
mv "$tmp" "$REMOTE_DIR/.env"
trap - EXIT
keys="$(cut -d= -f1 "$REMOTE_DIR/.env" | tr '\n' ' ')"
echo "Wrote $REMOTE_DIR/.env (mode 600). Keys: $keys"
EOF
  } | remote_bash
  unset env_b64
}

do_status() {
  {
    remote_preamble
    cat <<'EOF'
echo "== ready =="
if [[ -f /var/lib/bastion-ready ]]; then echo "ready"; else echo "NOT ready"; fi

echo "== images =="
docker image ls bastion-core --format 'table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedSince}}' 2>/dev/null || true

echo "== containers =="
docker ps -a --filter label=com.docker.compose.project=bastion \
  --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' 2>/dev/null || true
docker ps -a --filter label=com.docker.compose.project=bastion -q 2>/dev/null \
  | while read -r cid; do
      [[ -n "$cid" ]] || continue
      docker inspect -f '{{.Name}} state={{.State.Status}} restarts={{.RestartCount}} started={{.State.StartedAt}}' "$cid"
    done

echo "== health =="
if curl -fsS -g --max-time 3 http://[::1]:8787/healthz >/dev/null 2>&1; then
  echo "web: ok"
else
  echo "web: FAIL"
fi
if curl -fsS -g --max-time 3 http://[::1]:8090/v1/health >/dev/null 2>&1; then
  echo "ntfy: ok"
else
  echo "ntfy: FAIL"
fi

echo "== disk =="
df -h / "$REMOTE_DIR" 2>/dev/null || df -h /

echo "== memory =="
free -m 2>/dev/null || true
docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}' 2>/dev/null || true
EOF
  } | remote_bash
}

case "$ACTION" in
  deploy) do_deploy ;;
  start-core) do_start_core ;;
  rollback) do_rollback ;;
  env) do_env ;;
  status) do_status ;;
esac
