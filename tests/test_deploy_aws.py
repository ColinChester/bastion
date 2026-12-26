"""Tests for scripts/deploy-aws.sh using stub ssh, docker and tailscale executables."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT_SRC = REPO / "scripts" / "deploy-aws.sh"
COMPOSE_SRC = REPO / "deploy" / "docker-compose.aws.yml"
DOCKERFILE_SRC = REPO / "deploy" / "Dockerfile"


def _write_exec(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_repo(tmp_path: Path, *, dirty: bool = False) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "deploy").mkdir(parents=True)
    script = repo / "scripts" / "deploy-aws.sh"
    shutil.copy2(SCRIPT_SRC, script)
    shutil.copy2(COMPOSE_SRC, repo / "deploy" / "docker-compose.aws.yml")
    shutil.copy2(DOCKERFILE_SRC, repo / "deploy" / "Dockerfile")

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            text=True,
        )

    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "Test")
    git("add", ".")
    git("commit", "-q", "-m", "init")
    if dirty:
        (repo / "dirty.txt").write_text("uncommitted\n")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_dir = tmp_path / "logs"
    log_dir.mkdir()

    _write_exec(
        bin_dir / "docker",
        f"""
set -euo pipefail
LOG={str(log_dir / "docker.jsonl")!r}
python3 - "$LOG" "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a") as f:
    f.write(json.dumps(sys.argv[2:]) + "\\n")
PY
cmd="${{1:-}}"
case "$cmd" in
  info) exit 0 ;;
  build) exit 0 ;;
  save) printf 'FAKE_IMAGE_ARCHIVE' ;;
  ps)
    if [[ -n "${{STUB_LOCAL_CORE:-}}" && "$*" == *"service=core"* ]]; then
      printf '%s\\n' "$STUB_LOCAL_CORE"
    fi
    ;;
esac
""",
    )

    _write_exec(
        bin_dir / "ssh",
        f"""
set -euo pipefail
LOG={str(log_dir / "ssh.jsonl")!r}
STDIN_DIR={str(log_dir / "stdin")!r}
mkdir -p "$STDIN_DIR"
idx="$(ls "$STDIN_DIR" 2>/dev/null | wc -l | tr -d ' ')"
stdin_file="$STDIN_DIR/$idx.txt"
cat > "$stdin_file"
python3 - "$LOG" "$stdin_file" "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a") as f:
    f.write(json.dumps({{"args": sys.argv[3:], "stdin_file": sys.argv[2]}}) + "\\n")
PY
exit "${{STUB_SSH_RC:-0}}"
""",
    )

    _write_exec(
        bin_dir / "tailscale",
        """
if [[ "${1:-}" == "ip" && "${2:-}" == "-6" ]]; then
  echo "fd7a:115c:a1e0::42"
  exit 0
fi
if [[ "$*" == "status --json" ]]; then
  echo '  "Self": {"DNSName": "mac.example.ts.net."}'
  exit 0
fi
exit 1
""",
    )

    return repo, bin_dir, log_dir


def _run(script: Path, bin_dir: Path, *args: str, stdin: str = "", extra_env=None):
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["BASTION_HEALTH_TIMEOUT"] = "2"
    env["BASTION_CORE_STABLE_SECS"] = "0"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [str(script), *args],
        input=stdin,
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )


def _read_jsonl(path: Path) -> list:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_refuses_dirty_checkout(tmp_path):
    repo, bin_dir, log_dir = _make_repo(tmp_path, dirty=True)
    res = _run(repo / "scripts" / "deploy-aws.sh", bin_dir, "--host", "bastion-vm.example.ts.net")
    assert res.returncode != 0
    assert "dirty" in res.stderr.lower()
    assert _read_jsonl(log_dir / "ssh.jsonl") == []


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "-oProxyCommand=evil",
        "--help",
        "bad host",
        "bad;id",
        "user@example.ts.net",
        "example.ts.net:22",
        "a..b.ts.net",
        ".leading.ts.net",
        "trailing.ts.net.",
        "bad/path",
    ],
)
def test_refuses_bad_host(tmp_path, bad_host):
    repo, bin_dir, log_dir = _make_repo(tmp_path)
    res = _run(repo / "scripts" / "deploy-aws.sh", bin_dir, "--host", bad_host)
    assert res.returncode != 0
    assert _read_jsonl(log_dir / "ssh.jsonl") == []


def test_start_core_refuses_when_local_core_running(tmp_path):
    repo, bin_dir, log_dir = _make_repo(tmp_path)
    res = _run(
        repo / "scripts" / "deploy-aws.sh",
        bin_dir,
        "--start-core",
        "--host",
        "bastion-vm.example.ts.net",
        extra_env={"STUB_LOCAL_CORE": "deadbeef1234"},
    )
    assert res.returncode != 0
    assert "local" in res.stderr.lower()
    assert _read_jsonl(log_dir / "ssh.jsonl") == []


def test_start_core_proceeds_when_local_core_stopped(tmp_path):
    repo, bin_dir, log_dir = _make_repo(tmp_path)
    res = _run(
        repo / "scripts" / "deploy-aws.sh",
        bin_dir,
        "--start-core",
        "--host",
        "bastion-vm.example.ts.net",
    )
    assert res.returncode == 0, res.stderr
    calls = _read_jsonl(log_dir / "ssh.jsonl")
    assert len(calls) == 1
    remote = Path(calls[0]["stdin_file"]).read_text()
    assert "up -d --no-build core" in remote
    assert "check_health 1" in remote


def test_deploy_allow_dirty_and_never_starts_core_unconditionally(tmp_path):
    repo, bin_dir, log_dir = _make_repo(tmp_path, dirty=True)
    res = _run(
        repo / "scripts" / "deploy-aws.sh",
        bin_dir,
        "--host",
        "bastion-vm.example.ts.net",
        "--allow-dirty",
    )
    assert res.returncode == 0, res.stderr
    docker_calls = _read_jsonl(log_dir / "docker.jsonl")
    assert any(c[:3] == ["build", "--platform", "linux/arm64"] for c in docker_calls)
    assert any(c[0] == "save" and "-dirty" in c[1] for c in docker_calls)

    ssh_calls = _read_jsonl(log_dir / "ssh.jsonl")
    assert len(ssh_calls) == 2
    assert "ubuntu@bastion-vm.example.ts.net" in ssh_calls[0]["args"]
    assert "gunzip | docker load" in " ".join(ssh_calls[0]["args"])
    assert "flock -n 9" in " ".join(ssh_calls[0]["args"])

    remote = Path(ssh_calls[1]["stdin_file"]).read_text()
    assert "take_lock" in remote
    assert "core_was_running=0" in remote
    assert 'start_services "$core_was_running"' in remote
    assert "cleanup_tags" in remote
    assert "docker system prune" not in remote
    assert "docker image prune" not in remote


def test_env_excludes_forbidden_vars_and_never_leaks_secrets(tmp_path):
    repo, bin_dir, log_dir = _make_repo(tmp_path)
    mac_key = "sk-ant-mac-DO-NOT-SEND-12345"
    edge_tok = "edge-secret-ABCDEF"
    pres_tok = "pres-secret-GHIJKL"
    gw_tok = "gw-secret-MNOPQR"
    topic = "bastion-topic-SECRET"
    aws_key = "sk-ant-aws-NEW-98765"

    (repo / "deploy" / ".env").write_text(
        "\n".join(
            [
                f"ANTHROPIC_API_KEY={mac_key}",
                f"BASTION_EDGE_TOKEN={edge_tok}",
                f"BASTION_PRESENCE_TOKEN={pres_tok}",
                f"BASTION_GATEWAY_TOKEN={gw_tok}",
                f"BASTION_NTFY_TOPIC={topic}",
                "COMPOSE_PROFILES=actions",
                "TZ=America/Chicago",
                "BASTION_CORE_HOST=bastion-vm.example.ts.net",
            ]
        )
        + "\n"
    )
    (repo / "deploy" / ".env.gateway").write_text(
        "BASTION_GATEWAY_KEY=super-secret-signing-key\nBASTION_GATEWAY_PUBLIC=pub\n"
    )

    res = _run(repo / "scripts" / "deploy-aws.sh", bin_dir, "env", stdin=f"{aws_key}\n")
    assert res.returncode == 0, res.stderr

    secrets = [mac_key, edge_tok, pres_tok, gw_tok, topic, aws_key, "super-secret-signing-key"]
    ssh_calls = _read_jsonl(log_dir / "ssh.jsonl")
    assert len(ssh_calls) == 1
    args_str = " ".join(ssh_calls[0]["args"])
    for s in secrets:
        assert s not in res.stdout
        assert s not in res.stderr
        assert s not in args_str

    remote = Path(ssh_calls[0]["stdin_file"]).read_text()
    m = re.search(r"^ENV_B64=(.+)$", remote, re.MULTILINE)
    assert m, "ENV_B64 missing from remote script"
    decoded = base64.b64decode(m.group(1)).decode()
    assert f"ANTHROPIC_API_KEY={aws_key}" in decoded
    assert mac_key not in decoded
    assert "COMPOSE_PROFILES" not in decoded
    assert "BASTION_GATEWAY_KEY" not in decoded
    assert "BASTION_GATEWAY_PUBLIC" not in decoded
    assert "BASTION_CONSOLE_URL=https://bastion-vm.example.ts.net" in decoded
    assert "NTFY_BASE_URL=https://bastion-vm.example.ts.net:8443" in decoded
    assert "BASTION_MAC_IP6=fd7a:115c:a1e0::42" in decoded
    assert "BASTION_MAC_NAME=mac.example.ts.net" in decoded
    assert "TZ=America/Chicago" in decoded


def test_env_keeps_existing_key_when_prompt_empty(tmp_path):
    repo, bin_dir, log_dir = _make_repo(tmp_path)
    (repo / "deploy" / ".env").write_text(
        "\n".join(
            [
                "ANTHROPIC_API_KEY=sk-ant-mac-IGNORED",
                "BASTION_EDGE_TOKEN=e1",
                "BASTION_PRESENCE_TOKEN=p1",
                "BASTION_GATEWAY_TOKEN=g1",
                "BASTION_NTFY_TOPIC=t1",
                "BASTION_CORE_HOST=bastion-vm.example.ts.net",
            ]
        )
        + "\n"
    )
    res = _run(repo / "scripts" / "deploy-aws.sh", bin_dir, "env", stdin="\n")
    assert res.returncode == 0, res.stderr
    remote = Path(_read_jsonl(log_dir / "ssh.jsonl")[0]["stdin_file"]).read_text()
    m = re.search(r"^ENV_B64=(.+)$", remote, re.MULTILINE)
    assert m
    decoded = base64.b64decode(m.group(1)).decode()
    assert "ANTHROPIC_API_KEY=" not in decoded
    assert "sk-ant-mac-IGNORED" not in decoded


def _extract_remote_deploy_script(tmp_path: Path, *, allow_dirty: bool = False) -> str:
    repo, bin_dir, log_dir = _make_repo(tmp_path, dirty=allow_dirty)
    res = _run(
        repo / "scripts" / "deploy-aws.sh",
        bin_dir,
        "--host",
        "bastion-vm.example.ts.net",
        *(["--allow-dirty"] if allow_dirty else []),
    )
    assert res.returncode == 0, res.stderr
    return Path(_read_jsonl(log_dir / "ssh.jsonl")[1]["stdin_file"]).read_text()


def test_server_deploy_logic_health_failure_rolls_back_and_normal_skips_core(tmp_path):
    """Execute the generated server-side bash script against stub docker/curl/flock."""
    remote = _extract_remote_deploy_script(tmp_path)
    server = tmp_path / "server"
    remote_dir = server / "opt" / "bastion"
    remote_dir.mkdir(parents=True)
    (remote_dir / ".env").write_text("TZ=UTC\n")
    (remote_dir / "docker-compose.yml").write_text("old-compose\n")
    ready = server / "ready"
    ready.write_text("")

    # Rewrite hardcoded server paths to temp dir so we can execute the exact logic safely.
    script = remote.replace("/opt/bastion", str(remote_dir)).replace(
        "/var/lib/bastion-ready", str(ready)
    )
    # Remove macOS-incompatible flock wait only if missing; provide stub flock on PATH.
    state_file = server / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "images": {
                    "bastion-core:current": "sha256:old",
                    "bastion-core:previous": "sha256:older",
                    "bastion-core:new": "sha256:new",
                },
                "core_state": "",
                "up_calls": [],
                "restarts": 0,
            }
        )
    )
    # Extract the TAG emitted by deploy-aws.sh and seed it.
    m = re.search(r"^TAG=(.+)$", script, re.MULTILINE)
    assert m
    tag = m.group(1)
    st = json.loads(state_file.read_text())
    st["images"][f"bastion-core:{tag}"] = "sha256:new"
    state_file.write_text(json.dumps(st))

    s_bin = server / "bin"
    s_bin.mkdir()
    _write_exec(s_bin / "flock", "exit 0\n")
    _write_exec(s_bin / "sleep", "exit 0\n")
    _write_exec(
        s_bin / "curl",
        f"""
STATE={str(server / "curl_mode")!r}
mode="$(cat "$STATE" 2>/dev/null || echo ok)"
if [[ "$mode" == "fail_first" ]]; then
  if [[ "$*" == *"8787"* ]]; then
    echo "ok" > "$STATE"
    exit 1
  fi
fi
exit 0
""",
    )
    _write_exec(
        s_bin / "docker",
        f"""
python3 - {str(state_file)!r} "$@" <<'PY'
import json, sys
path = sys.argv[1]
args = sys.argv[2:]
st = json.load(open(path))
def save():
    json.dump(st, open(path, "w"))

if args[:2] == ["image", "inspect"]:
    ref = args[-1]
    if ref not in st["images"]:
        sys.exit(1)
    print(st["images"][ref])
elif args[:1] == ["tag"]:
    src, dst = args[1], args[2]
    st["images"][dst] = st["images"].get(src, src)
    save()
elif args[:2] == ["image", "ls"]:
    for k in list(st["images"]):
        print(k)
elif args[:2] == ["image", "rm"]:
    ref = args[2]
    st["images"].pop(ref, None)
    for k in [k for k, v in st["images"].items() if v == ref]:
        st["images"].pop(k, None)
    save()
elif args[:1] == ["ps"]:
    if st.get("core_state") and "service=core" in " ".join(args):
        print(st["core_state"])
elif args[:1] == ["compose"]:
    if "up" in args:
        st["up_calls"].append(args)
        fail = st.pop("fail_up", False)
        save()
        if fail:
            sys.exit(1)
PY
""",
    )

    # Case 1: health fails on new version -> rolls back to old image and old compose, exits 1.
    (server / "curl_mode").write_text("fail_first")
    env = os.environ.copy()
    env["PATH"] = f"{s_bin}:{env['PATH']}"
    res = subprocess.run(["bash", "-s"], input=script, text=True, capture_output=True, env=env)
    assert res.returncode == 1
    assert "Rolling back" in res.stderr
    after = json.loads(state_file.read_text())
    assert after["images"]["bastion-core:current"] == "sha256:old"
    assert after["images"]["bastion-core:previous"] == "sha256:older"   # still there to go back to
    assert "sha256:new" not in after["images"].values()                  # and the bad one is gone
    assert (remote_dir / "docker-compose.yml").read_text() == "old-compose\n"
    # Core was not running, so neither deploy nor rollback may pass "core" to compose up.
    for call in after["up_calls"]:
        assert "core" not in call

    # Case 1b: compose itself fails to start the new version -> same rollback.
    after["images"][f"bastion-core:{tag}"] = "sha256:new"
    after["fail_up"] = True
    state_file.write_text(json.dumps(after))
    res = subprocess.run(["bash", "-s"], input=script, text=True, capture_output=True, env=env)
    assert res.returncode == 1 and "Rollback succeeded" in res.stderr
    after = json.loads(state_file.read_text())
    assert after["images"]["bastion-core:current"] == "sha256:old"

    # Case 2: healthy deploy updates current, rotates previous, removes extra tags, skips core.
    (server / "curl_mode").write_text("ok")
    after["images"][f"bastion-core:{tag}"] = "sha256:new"
    after["images"]["bastion-core:extra-old-tag"] = "sha256:extra"
    after["up_calls"] = []
    state_file.write_text(json.dumps(after))

    res2 = subprocess.run(["bash", "-s"], input=script, text=True, capture_output=True, env=env)
    assert res2.returncode == 0, res2.stderr
    after2 = json.loads(state_file.read_text())
    assert after2["images"]["bastion-core:current"] == "sha256:new"
    assert after2["images"]["bastion-core:previous"] == "sha256:old"
    assert "bastion-core:extra-old-tag" not in after2["images"]
    assert f"bastion-core:{tag}" not in after2["images"]
    for call in after2["up_calls"]:
        assert "core" not in call
    assert "core left stopped" in res2.stdout


def test_server_rollback_swaps_current_and_previous(tmp_path):
    repo, bin_dir, log_dir = _make_repo(tmp_path)
    res = _run(
        repo / "scripts" / "deploy-aws.sh",
        bin_dir,
        "--rollback",
        "--host",
        "bastion-vm.example.ts.net",
    )
    assert res.returncode == 0, res.stderr
    remote = Path(_read_jsonl(log_dir / "ssh.jsonl")[0]["stdin_file"]).read_text()
    assert 'docker tag "$prev_id" bastion-core:current' in remote
    assert 'docker tag "$cur_id" bastion-core:previous' in remote
    assert "check_health" in remote
