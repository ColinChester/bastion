#!/usr/bin/env bash
# Pull a verified nightly SQLite backup of core.db from the AWS server to this Mac.
#
# Usage:
#   ./scripts/backup-aws.sh [--host HOST]
#   ./scripts/backup-aws.sh --install
#   ./scripts/backup-aws.sh --uninstall
#   ./scripts/backup-aws.sh --status
#   ./scripts/backup-aws.sh --restore-test FILE
#
# The server never gets access to the Mac's files. Copies are kept in
# ~/Library/Application Support/Bastion/backups (mode 700, files 600).
set -euo pipefail

# Append standard directories so launchd finds tools without shadowing test stubs.
export PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT_PATH="$REPO/scripts/backup-aws.sh"
ENVF="$REPO/deploy/.env"
PLIST_TEMPLATE="$REPO/config/launchd/com.bastion.backup-aws.plist"
PLIST_LABEL="com.bastion.backup-aws"
PLIST_PATH="$HOME/Library/LaunchAgents/${PLIST_LABEL}.plist"
LOG_PATH="$HOME/Library/Logs/Bastion/backup-aws.log"
BACKUP_DIR="${BASTION_BACKUP_DIR:-$HOME/Library/Application Support/Bastion/backups}"
REMOTE_USER="ubuntu"
# accept-new: with BatchMode, ssh would refuse a server it has never seen. Tailscale has already
# checked that it is the right machine.
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3)
STALE_DAYS=3
KEEP_DAILY=14
KEEP_MONTHS=6

ACTION="backup"
HOST_ARG=""
RESTORE_FILE=""

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
warn() { log "WARNING: $*" >&2; }
die() { log "ERROR: $*" >&2; exit 1; }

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

notify_stale() {
  local msg="$1"
  warn "$msg"
  if command -v osascript >/dev/null 2>&1; then
    osascript -e "display notification \"$msg\" with title \"Bastion Backup\"" >/dev/null 2>&1 || true
  fi
}

check_stale() {
  local status_out
  status_out="$(python3 - "$BACKUP_DIR" "$STALE_DAYS" <<'PY'
import datetime, pathlib, re, sys
bdir = pathlib.Path(sys.argv[1])
limit = int(sys.argv[2])
pat = re.compile(r"^core-(\d{4}-\d{2}-\d{2})\.db$")
dates = []
if bdir.is_dir():
    for p in bdir.iterdir():
        m = pat.match(p.name)
        if m and p.is_file():
            try:
                dates.append(datetime.date.fromisoformat(m.group(1)))
            except ValueError:
                pass
if not dates:
    print("NONE")
    sys.exit(0)
newest = max(dates)
age = (datetime.date.today() - newest).days
if age > limit:
    print(f"STALE:{newest.isoformat()}:{age}")
else:
    print(f"OK:{newest.isoformat()}:{age}")
PY
)"
  case "$status_out" in
    NONE)
      notify_stale "No good Bastion AWS backup exists yet." ;;
    STALE:*)
      local rest="${status_out#STALE:}"
      local d="${rest%%:*}"
      local age="${rest#*:}"
      notify_stale "Last good Bastion AWS backup ($d) is ${age} days old." ;;
  esac
}

verify_sqlite_file() {
  local path="$1" expected_size="${2:-}" expected_sha="${3:-}"
  python3 - "$path" "$expected_size" "$expected_sha" <<'PY'
import hashlib, pathlib, sqlite3, sys
from urllib.parse import quote

path = pathlib.Path(sys.argv[1])
expected_size = sys.argv[2]
expected_sha = sys.argv[3]

if not path.is_file():
    sys.exit("backup file missing")
size = path.stat().st_size
if size <= 0:
    sys.exit("backup file is empty")
if expected_size and str(size) != expected_size:
    sys.exit(f"size mismatch: got {size}, expected {expected_size}")

h = hashlib.sha256()
with path.open("rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
digest = h.hexdigest()
if expected_sha and digest != expected_sha:
    sys.exit(f"checksum mismatch: got {digest}, expected {expected_sha}")

uri = f"file:{quote(str(path.resolve()))}?mode=ro&immutable=1"
con = sqlite3.connect(uri, uri=True)
try:
    rows = con.execute("PRAGMA integrity_check").fetchall()
finally:
    con.close()
if rows != [("ok",)]:
    sys.exit(f"integrity_check failed: {rows}")
PY
}

prune_backups() {
  python3 - "$BACKUP_DIR" "$KEEP_DAILY" "$KEEP_MONTHS" <<'PY'
import datetime, pathlib, re, sys

bdir = pathlib.Path(sys.argv[1])
keep_daily = int(sys.argv[2])
keep_months = int(sys.argv[3])
pat = re.compile(r"^core-(\d{4}-\d{2}-\d{2})\.db$")

entries = []
for p in bdir.iterdir():
    m = pat.match(p.name)
    if not m or not p.is_file():
        continue
    try:
        entries.append((datetime.date.fromisoformat(m.group(1)), p))
    except ValueError:
        continue

if not entries:
    sys.exit(0)

entries.sort(key=lambda item: item[0], reverse=True)
keep = {p for _, p in entries[:keep_daily]}

seen_months = []
for d, p in entries:
    ym = (d.year, d.month)
    if ym not in seen_months:
        if len(seen_months) >= keep_months:
            break
        seen_months.append(ym)
        keep.add(p)

for _, p in entries:
    if p not in keep:
        p.unlink()
PY
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      [[ $# -ge 2 ]] || die "--host requires a value"
      HOST_ARG="$2"; shift 2 ;;
    --host=*)
      HOST_ARG="${1#--host=}"; shift ;;
    --install)
      ACTION="install"; shift ;;
    --uninstall)
      ACTION="uninstall"; shift ;;
    --status)
      ACTION="status"; shift ;;
    --restore-test)
      [[ $# -ge 2 ]] || die "--restore-test requires a file path"
      ACTION="restore-test"; RESTORE_FILE="$2"; shift 2 ;;
    -h|--help)
      usage 0 ;;
    *)
      die "Unknown argument: $1" ;;
  esac
done

do_backup() {
  local host target tmp err_tmp final meta expected_size expected_sha
  host="${HOST_ARG:-$(get_env "$ENVF" BASTION_CORE_HOST)}"
  validate_host "$host"
  target="${REMOTE_USER}@${host}"

  umask 077
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"

  tmp="$(mktemp "$BACKUP_DIR/.core-tmp-XXXXXX")"
  err_tmp="$(mktemp "$BACKUP_DIR/.core-err-XXXXXX")"
  trap 'rm -f "$tmp" "$err_tmp"' EXIT

  # After a wake the network can take a moment to return.
  local try
  for try in 1 2 3 4; do
    ssh "${SSH_OPTS[@]}" -- "$target" true </dev/null >/dev/null 2>&1 && break
    [[ $try -lt 4 ]] && sleep "${BASTION_RETRY_SECS:-20}"
  done

  log "Pulling SQLite backup from $host"
  if ! ssh "${SSH_OPTS[@]}" -- "$target" bash -s > "$tmp" 2> "$err_tmp" <<'EOF'
set -euo pipefail
test -f /var/lib/bastion-ready || { echo "ERROR: /var/lib/bastion-ready missing" >&2; exit 1; }
COMPOSE=(docker compose -f /opt/bastion/docker-compose.yml)

# Pick core when running, else web; both mount core-data at /data.
svc=""
for cand in core web; do
  st="$(docker ps --filter label=com.docker.compose.project=bastion \
    --filter "label=com.docker.compose.service=$cand" --format '{{.State}}' 2>/dev/null | head -1 || true)"
  if [[ "$st" == "running" ]]; then
    svc="$cand"
    break
  fi
done
[[ -n "$svc" ]] || { echo "ERROR: neither core nor web container is running" >&2; exit 1; }

# Stage the copy in /data (EBS), not /tmp (tmpfs counts against web's 192 MB limit).
"${COMPOSE[@]}" exec -T "$svc" python3 - <<'PY'
import hashlib, os, signal, sqlite3, sys, tempfile
from urllib.parse import quote

src_path = "/data/core.db"
if not os.path.isfile(src_path):
    sys.exit(f"missing {src_path}")

def _on_signal(signum, _frame):
    raise SystemExit(128 + signum)

for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
    signal.signal(sig, _on_signal)

fd, tmp_path = tempfile.mkstemp(prefix=".core-backup-", suffix=".db", dir="/data")
os.close(fd)
src = dst = None
try:
    src = sqlite3.connect(f"file:{quote(src_path)}?mode=ro", uri=True, timeout=30.0)
    dst = sqlite3.connect(tmp_path)
    src.backup(dst)
    dst.commit()
    rows = dst.execute("PRAGMA integrity_check").fetchall()
    if rows != [("ok",)]:
        sys.exit(f"server integrity_check failed: {rows}")
    dst.close(); dst = None
    src.close(); src = None

    h = hashlib.sha256()
    size = 0
    with open(tmp_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            size += len(chunk)
            h.update(chunk)
    sys.stderr.write(f"BACKUP_META {size} {h.hexdigest()}\n")
    sys.stderr.flush()

    out = sys.stdout.buffer
    with open(tmp_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            out.write(chunk)
    out.flush()
finally:
    if dst is not None:
        dst.close()
    if src is not None:
        src.close()
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
PY
EOF
  then
    cat "$err_tmp" >&2 || true
    check_stale
    die "SSH backup failed."
  fi

  meta="$(grep -E '^BACKUP_META [0-9]+ [0-9a-f]{64}$' "$err_tmp" | tail -1 || true)"
  if [[ -z "$meta" ]]; then
    cat "$err_tmp" >&2 || true
    check_stale
    die "Backup stream missing metadata line; refusing unverified file."
  fi
  expected_size="$(printf '%s' "$meta" | awk '{print $2}')"
  expected_sha="$(printf '%s' "$meta" | awk '{print $3}')"

  if ! verify_sqlite_file "$tmp" "$expected_size" "$expected_sha"; then
    check_stale
    die "Backup verification failed on Mac; keeping all existing backups."
  fi

  chmod 600 "$tmp"
  final="$BACKUP_DIR/core-$(date +%Y-%m-%d).db"
  mv -f "$tmp" "$final"
  rm -f "$err_tmp"
  trap - EXIT

  prune_backups
  log "Saved verified backup: $final (${expected_size} bytes)"
}

do_install() {
  [[ "$(uname -s)" == "Darwin" ]] || die "Run --install on macOS."
  [[ $EUID -ne 0 ]] || die "Run --install as yourself, not root."
  [[ -f "$PLIST_TEMPLATE" ]] || die "Missing plist template: $PLIST_TEMPLATE"

  mkdir -p "$HOME/Library/LaunchAgents" "$(dirname "$LOG_PATH")" "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"

  python3 - "$PLIST_TEMPLATE" "$PLIST_PATH" "$SCRIPT_PATH" "$LOG_PATH" <<'PY'
import html, pathlib, sys
tpl = pathlib.Path(sys.argv[1]).read_text()
rendered = (
    tpl.replace("__SCRIPT_PATH__", html.escape(sys.argv[3]))
       .replace("__LOG_PATH__", html.escape(sys.argv[4]))
)
pathlib.Path(sys.argv[2]).write_text(rendered)
PY

  local domain
  domain="gui/$(id -u)"
  launchctl bootout "${domain}/${PLIST_LABEL}" >/dev/null 2>&1 || true
  launchctl bootstrap "$domain" "$PLIST_PATH"
  log "Installed launchd agent ${PLIST_LABEL} (nightly at 03:30, missed runs fire on wake)."
}

do_uninstall() {
  [[ $EUID -ne 0 ]] || die "Run --uninstall as yourself, not root."
  local domain
  domain="gui/$(id -u)"
  launchctl bootout "${domain}/${PLIST_LABEL}" >/dev/null 2>&1 || true
  rm -f "$PLIST_PATH"
  log "Removed launchd agent ${PLIST_LABEL}. Existing backups remain in $BACKUP_DIR."
}

do_status() {
  printf 'Backup directory: %s\n' "$BACKUP_DIR"
  if [[ -f "$PLIST_PATH" ]]; then
    printf 'Schedule: installed (%s)\n' "$PLIST_PATH"
  else
    printf 'Schedule: not installed\n'
  fi

  python3 - "$BACKUP_DIR" "$STALE_DAYS" <<'PY'
import datetime, pathlib, re, sys
bdir = pathlib.Path(sys.argv[1])
limit = int(sys.argv[2])
pat = re.compile(r"^core-(\d{4}-\d{2}-\d{2})\.db$")
entries = []
if bdir.is_dir():
    for p in bdir.iterdir():
        m = pat.match(p.name)
        if m and p.is_file():
            try:
                entries.append((datetime.date.fromisoformat(m.group(1)), p))
            except ValueError:
                pass
if not entries:
    print("Newest backup: none")
    print("WARNING: no good backup found.")
    sys.exit(0)
entries.sort(key=lambda item: item[0], reverse=True)
newest_date, newest_path = entries[0]
age = (datetime.date.today() - newest_date).days
size = newest_path.stat().st_size
print(f"Total backups: {len(entries)}")
print(f"Newest backup: {newest_path.name} ({size} bytes, {age} days old)")
if age > limit:
    print(f"WARNING: newest backup is older than {limit} days.")
PY
}

do_restore_test() {
  [[ -f "$RESTORE_FILE" ]] || die "Backup file not found: $RESTORE_FILE"
  python3 - "$RESTORE_FILE" <<'PY'
import pathlib, sqlite3, sys
from urllib.parse import quote

path = pathlib.Path(sys.argv[1])
uri = f"file:{quote(str(path.resolve()))}?mode=ro&immutable=1"
con = sqlite3.connect(uri, uri=True)
try:
    rows = con.execute("PRAGMA integrity_check").fetchall()
    if rows != [("ok",)]:
        sys.exit(f"integrity_check failed: {rows}")
    print("integrity: ok")
    present = {
        r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    for table in ("incidents", "spend", "triage_failures", "state", "pending_pushes"):
        if table in present:
            count = con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            print(f"{table}: {count}")
        else:
            print(f"{table}: missing")
finally:
    con.close()
PY
}

case "$ACTION" in
  backup) do_backup ;;
  install) do_install ;;
  uninstall) do_uninstall ;;
  status) do_status ;;
  restore-test) do_restore_test ;;
esac
