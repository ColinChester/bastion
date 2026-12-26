"""Stubbed tests for BASTION_CORE_HOST handling in setup-phase2.sh and setup-phase3.sh."""

from __future__ import annotations

import json
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = ("core-host.sh", "setup-phase2.sh", "setup-phase3.sh")
LOCAL_HOST = "mac.example.ts.net"
CORE_HOST = "bastion-vm.example.ts.net"
FAKE_EDGE_TOKEN = "e" * 64
FAKE_GW_TOKEN = "g" * 64
FAKE_PRESENCE_TOKEN = "p" * 64
FAKE_TOPIC = "bastion-testtopic012345"


def _write_exe(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _read_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def _make_sandbox(
    tmp_path: Path,
    *,
    env_lines: list[str] | None = None,
    gateway_env: list[str] | None = None,
    serve_status: dict | None = None,
    fail_stop: bool = False,
    server_up: bool = True,
    console_url_file_content: str | None = None,
) -> tuple[Path, Path, Path, Path]:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "deploy").mkdir(parents=True)
    for name in SCRIPTS:
        shutil.copy2(REPO / "scripts" / name, repo / "scripts" / name)
    shutil.copy2(REPO / "deploy" / ".env.example", repo / "deploy" / ".env.example")
    (repo / "deploy" / "docker-compose.yml").write_text("name: bastion\n")
    (repo / "deploy" / "docker-compose.mac.yml").write_text("name: bastion\n")

    if env_lines is not None:
        (repo / "deploy" / ".env").write_text("\n".join(env_lines) + "\n")
    if gateway_env is not None:
        (repo / "deploy" / ".env.gateway").write_text("\n".join(gateway_env) + "\n")

    log_path = tmp_path / "calls.jsonl"
    console_url_file = tmp_path / "console-url"
    if console_url_file_content is not None:
        console_url_file.write_text(console_url_file_content)

    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()

    py_rec = f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
def rec(tool, args):
    with open({str(log_path)!r}, "a") as fh:
        fh.write(json.dumps({{"tool": tool, "args": args}}) + "\\n")
"""

    _write_exe(
        stub_bin / "bootstrap_stub",
        py_rec
        + 'rec("bootstrap", sys.argv[1:])\n',
    )
    _write_exe(
        repo / "scripts" / "bootstrap.sh",
        f'#!/usr/bin/env bash\nexec "{stub_bin / "bootstrap_stub"}" "$@"\n',
    )

    _write_exe(
        stub_bin / "docker",
        py_rec
        + f"""args = sys.argv[1:]
rec("docker", args)
if {fail_stop!r} and "stop" in args:
    print("stop failed", file=sys.stderr)
    sys.exit(1)
if args == ["info"]:
    sys.exit(0)
if "check" in args:
    print("[ ok ] mock core check")
sys.exit(0)
""",
    )

    ts_status = {"Self": {"DNSName": f"{LOCAL_HOST}."}}
    serve_json = json.dumps(serve_status or {})
    _write_exe(
        stub_bin / "tailscale",
        py_rec
        + f"""args = sys.argv[1:]
rec("tailscale", args)
if args == ["status", "--json"]:
    print({json.dumps(json.dumps(ts_status))})
elif args == ["serve", "status", "--json"]:
    print({json.dumps(serve_json)})
sys.exit(0)
""",
    )

    _write_exe(stub_bin / "uname", "#!/bin/sh\necho Darwin\n")   # CI runs on Linux
    _write_exe(
        stub_bin / "launchctl",
        py_rec + 'rec("launchctl", sys.argv[1:])\n',
    )

    _write_exe(
        stub_bin / "curl",
        py_rec
        + f"""args = sys.argv[1:]
rec("curl", args)
if not {server_up!r} and "https://{CORE_HOST}/healthz" in args:
    sys.exit(22)
print('{{"ok":true}}')
""",
    )

    _write_exe(
        stub_bin / "sleep",
        "#!/usr/bin/env bash\nexit 0\n",
    )

    _write_exe(
        stub_bin / "bastion",
        py_rec
        + """args = sys.argv[1:]
rec("bastion", args)
if args[:2] == ["enable-presence", "--help"]:
    sys.exit(0)
if args[:2] == ["gateway-keygen", "--out"]:
    Path(args[2]).write_text("dummy-private-key\\n")
    print("dummy-public-key")
    sys.exit(0)
sys.exit(0)
""",
    )

    _write_exe(
        stub_bin / "sudo",
        py_rec
        + f"""args = sys.argv[1:]
# Never record tokens passed on stdin; only command argv.
rec("sudo", args)
if args == ["-v"]:
    sys.exit(0)
if args and args[0] == "launchctl":
    sys.exit(0)
if args and args[0] == "tee":
    data = sys.stdin.read()
    Path(args[1]).write_text(data)
    sys.exit(0)
if args and args[0] == "chmod":
    sys.exit(0)
if args and args[0] == "rm":
    for p in args[1:]:
        if not p.startswith("-"):
            Path(p).unlink(missing_ok=True)
    sys.exit(0)
if len(args) >= 2 and "enable-edge-api" in args:
    if "--token-file" in args:
        idx = args.index("--token-file")
        Path(args[idx + 1]).write_text({FAKE_EDGE_TOKEN!r} + "\\n")
    sys.exit(0)
if len(args) >= 2 and "enable-presence" in args:
    _ = sys.stdin.readline()
    sys.exit(0)
if len(args) >= 3 and args[1:3] == ["autonomy", "status"]:
    print("automatic containment: shadow (log only)")
    sys.exit(0)
if len(args) >= 2 and args[1] == "doctor":
    print("[ ok ] executor: shadow")
    sys.exit(0)
sys.exit(0)
""",
    )

    return repo, stub_bin, log_path, console_url_file


def _run_script(
    repo: Path,
    stub_bin: Path,
    console_url_file: Path,
    name: str,
    *args: str,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": f"{stub_bin}:/usr/bin:/bin",
        "HOME": str(repo.parent),
        "BASTION": str(stub_bin / "bastion"),
        "CONSOLE_URL_FILE": str(console_url_file),
    }
    return subprocess.run(
        ["/bin/bash", str(repo / "scripts" / name), *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )


def _calls(log_path: Path) -> list[dict]:
    if not log_path.exists():
        return []
    return [json.loads(line) for line in log_path.read_text().splitlines() if line]


def _phase2_env(extra: list[str] | None = None) -> list[str]:
    lines = [
        f"BASTION_EDGE_TOKEN={FAKE_EDGE_TOKEN}",
        f"BASTION_GATEWAY_TOKEN={FAKE_GW_TOKEN}",
        f"BASTION_PRESENCE_TOKEN={FAKE_PRESENCE_TOKEN}",
        f"BASTION_NTFY_TOPIC={FAKE_TOPIC}",
        f"BASTION_CONSOLE_URL=https://{LOCAL_HOST}:8444",
        f"NTFY_BASE_URL=https://{LOCAL_HOST}:8443",
        "COMPOSE_PROFILES=actions",
    ]
    if extra:
        lines.extend(extra)
    return lines


def _gateway_env() -> list[str]:
    return [
        "BASTION_GATEWAY_KEY=dummy-private-key",
        "BASTION_GATEWAY_PUBLIC=dummy-public-key",
    ]


def test_scripts_pass_bash_syntax_check():
    for name in SCRIPTS:
        res = subprocess.run(["/bin/bash", "-n", str(REPO / "scripts" / name)],
                             capture_output=True, text=True)
        assert res.returncode == 0, f"{name}: {res.stderr}"


def test_phase2_unset_behaves_like_before(tmp_path):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=[
            "ANTHROPIC_API_KEY=dummy-key",
            f"BASTION_NTFY_TOPIC={FAKE_TOPIC}",
        ],
    )
    res = _run_script(repo, stub_bin, console_url_file, "setup-phase2.sh")
    assert res.returncode == 0, res.stderr + res.stdout

    calls = _calls(log_path)
    docker_calls = [c["args"] for c in calls if c["tool"] == "docker"]
    ts_calls = [c["args"] for c in calls if c["tool"] == "tailscale"]

    assert any("up" in a and str(repo / "deploy/docker-compose.yml") in a for a in docker_calls)
    assert any("exec" in a and "bastion-core" in a for a in docker_calls)
    assert not any("docker-compose.mac.yml" in " ".join(a) for a in docker_calls)
    assert not any("stop" in a for a in docker_calls)
    assert ["serve", "--bg", "--https=8444", "http://127.0.0.1:8787"] in ts_calls
    assert ["serve", "--bg", "--https=8443", "http://127.0.0.1:8090"] in ts_calls
    assert not any("--tcp=" in " ".join(a) or "--http=6006" in " ".join(a) for a in ts_calls)
    assert not console_url_file.exists()

    env = _read_env(repo / "deploy" / ".env")
    assert env["BASTION_CONSOLE_URL"] == f"https://{LOCAL_HOST}:8444"
    assert env["NTFY_BASE_URL"] == f"https://{LOCAL_HOST}:8443"


def test_phase2_core_host_set(tmp_path):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=_phase2_env([f"BASTION_CORE_HOST={CORE_HOST}"]),
    )
    res = _run_script(repo, stub_bin, console_url_file, "setup-phase2.sh")
    assert res.returncode == 0, res.stderr + res.stdout

    calls = _calls(log_path)
    stop_idx = next(
        i for i, c in enumerate(calls)
        if c["tool"] == "docker" and "stop" in c["args"]
    )
    assert calls[stop_idx]["args"] == [
        "compose", "-f", str(repo / "deploy/docker-compose.yml"), "stop", "core", "web", "ntfy",
    ]
    for i, c in enumerate(calls):
        if c["tool"] in ("bootstrap", "tailscale"):
            assert stop_idx < i, f"{c} ran before core was stopped"
        if c["tool"] == "docker" and "up" in c["args"]:
            assert stop_idx < i, "compose up ran before core was stopped"
        if c["tool"] == "sudo" and any("enable-edge-api" in a for a in c["args"]):
            assert stop_idx < i, "enable-edge-api ran before core was stopped"

    docker_calls = [c["args"] for c in calls if c["tool"] == "docker"]
    assert any(
        str(repo / "deploy/docker-compose.mac.yml") in a and "up" in a
        for a in docker_calls
    )
    for a in docker_calls:
        assert "down" not in a
        assert "--remove-orphans" not in a
        assert "exec" not in a

    ts_calls = [c["args"] for c in calls if c["tool"] == "tailscale"]
    assert ["serve", "--bg", "--tcp=8765", "tcp://127.0.0.1:8765"] in ts_calls
    assert ["serve", "--bg", "--tcp=8788", "tcp://127.0.0.1:8788"] in ts_calls
    assert [
        "serve", "--bg", "--http=6006", "--set-path=/v1/traces",
        "http://127.0.0.1:6007/v1/traces",
    ] in ts_calls
    assert not any(
        "reset" in a or "--https=8444" in a or "--https=8443" in a or "--https=443" in a
        for a in ts_calls
    )

    curl_urls = [c["args"][-1] for c in calls if c["tool"] == "curl"]
    assert curl_urls == [
        "http://127.0.0.1:8765/v1/health",
        "http://127.0.0.1:8788/healthz",
        "http://127.0.0.1:6007/healthz",
        f"https://{CORE_HOST}/healthz",
    ]

    env = _read_env(repo / "deploy" / ".env")
    assert env["BASTION_CONSOLE_URL"] == f"https://{CORE_HOST}"
    assert env["NTFY_BASE_URL"] == f"https://{CORE_HOST}:8443"
    assert console_url_file.read_text().strip() == f"https://{CORE_HOST}"

    for key in (
        "BASTION_EDGE_TOKEN",
        "BASTION_GATEWAY_TOKEN",
        "BASTION_PRESENCE_TOKEN",
        "BASTION_NTFY_TOPIC",
        "scripts/deploy-aws.sh env",
    ):
        assert key in res.stdout
    for secret in (FAKE_EDGE_TOKEN, FAKE_GW_TOKEN, FAKE_PRESENCE_TOKEN, FAKE_TOPIC):
        assert secret not in res.stdout + res.stderr
    assert "No API key yet" not in res.stdout


def test_phase2_aborts_if_stopping_core_fails(tmp_path):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=_phase2_env([f"BASTION_CORE_HOST={CORE_HOST}"]),
        fail_stop=True,
    )
    res = _run_script(repo, stub_bin, console_url_file, "setup-phase2.sh")
    assert res.returncode != 0
    calls = _calls(log_path)
    assert not any(c["tool"] == "docker" and "up" in c["args"] for c in calls)
    assert not any(c["tool"] == "tailscale" for c in calls)


def test_phase3_unset_behaves_like_before(tmp_path):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=_phase2_env(),
        gateway_env=_gateway_env(),
        serve_status={
            "TCP": {
                "443": {"HTTPS": True},
                "8444": {"HTTPS": True},
                "8765": {"TCPForward": "127.0.0.1:9999"},
            },
        },
    )
    res = _run_script(repo, stub_bin, console_url_file, "setup-phase3.sh", "--no-update")
    assert res.returncode == 0, res.stderr + res.stdout

    calls = _calls(log_path)
    docker_calls = [c["args"] for c in calls if c["tool"] == "docker"]
    ts_calls = [c["args"] for c in calls if c["tool"] == "tailscale"]
    sudo_calls = [c["args"] for c in calls if c["tool"] == "sudo"]

    assert any("up" in a and str(repo / "deploy/docker-compose.yml") in a for a in docker_calls)
    assert any("exec" in a and "bastion-core" in a for a in docker_calls)
    assert not any("stop" in a for a in docker_calls)
    assert not any("docker-compose.mac.yml" in " ".join(a) for a in docker_calls)
    assert ["serve", "--bg", "--https=8444", "http://127.0.0.1:8787"] in ts_calls
    assert not any("off" in a or "reset" in a or "--tcp=" in " ".join(a) for a in ts_calls)
    assert any(
        "enable-presence" in a and "http://127.0.0.1:8787" in a
        for a in sudo_calls
    )
    assert any(
        "enable-executor" in a
        and LOCAL_HOST in a
        and f"https://{LOCAL_HOST}:8444" in a
        for a in sudo_calls
    )
    assert not any("tee" in a for a in sudo_calls)
    assert not any("rm" in a for a in sudo_calls)


def test_phase3_migrates_old_local_port443_url(tmp_path):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=[
            f"BASTION_EDGE_TOKEN={FAKE_EDGE_TOKEN}",
            f"BASTION_GATEWAY_TOKEN={FAKE_GW_TOKEN}",
            f"BASTION_PRESENCE_TOKEN={FAKE_PRESENCE_TOKEN}",
            f"BASTION_NTFY_TOPIC={FAKE_TOPIC}",
            f"BASTION_CONSOLE_URL=https://{LOCAL_HOST}",
            f"NTFY_BASE_URL=https://{LOCAL_HOST}:8443",
        ],
        gateway_env=_gateway_env(),
    )
    res = _run_script(repo, stub_bin, console_url_file, "setup-phase3.sh", "--no-update")
    assert res.returncode == 0, res.stderr + res.stdout
    assert _read_env(repo / "deploy" / ".env")["BASTION_CONSOLE_URL"] == f"https://{LOCAL_HOST}:8444"


def test_phase3_core_host_set(tmp_path):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=_phase2_env([f"BASTION_CORE_HOST={CORE_HOST}"]),
        gateway_env=_gateway_env(),
    )
    res = _run_script(repo, stub_bin, console_url_file, "setup-phase3.sh")
    assert res.returncode == 0, res.stderr + res.stdout

    calls = _calls(log_path)
    stop_idx = next(
        i for i, c in enumerate(calls)
        if c["tool"] == "docker" and "stop" in c["args"]
    )
    assert calls[stop_idx]["args"] == [
        "compose", "-f", str(repo / "deploy/docker-compose.yml"), "stop", "core", "web", "ntfy",
    ]
    for i, c in enumerate(calls):
        if c["tool"] in ("bootstrap", "tailscale"):
            assert stop_idx < i, f"{c} ran before core was stopped"
        if c["tool"] == "docker" and "up" in c["args"]:
            assert stop_idx < i, "compose up ran before core was stopped"
        if c["tool"] == "sudo" and any(
            x in c["args"] for x in ("enable-presence", "enable-executor")
        ):
            assert stop_idx < i, f"{c} ran before core was stopped"

    sudo_calls = [c["args"] for c in calls if c["tool"] == "sudo"]
    assert any(
        "enable-presence" in a and f"https://{CORE_HOST}" in a
        for a in sudo_calls
    )
    assert any(
        "enable-executor" in a
        and "--rp-id" in a and CORE_HOST in a
        and "--origin" in a and f"https://{CORE_HOST}" in a
        for a in sudo_calls
    )
    assert any("doctor" in a for a in sudo_calls)

    docker_calls = [c["args"] for c in calls if c["tool"] == "docker"]
    assert any(
        str(repo / "deploy/docker-compose.mac.yml") in a and "up" in a
        for a in docker_calls
    )
    for a in docker_calls:
        assert "down" not in a
        assert "--remove-orphans" not in a
        assert "exec" not in a

    ts_calls = [c["args"] for c in calls if c["tool"] == "tailscale"]
    assert ["serve", "--bg", "--tcp=8765", "tcp://127.0.0.1:8765"] in ts_calls
    assert ["serve", "--bg", "--tcp=8788", "tcp://127.0.0.1:8788"] in ts_calls
    assert [
        "serve", "--bg", "--http=6006", "--set-path=/v1/traces",
        "http://127.0.0.1:6007/v1/traces",
    ] in ts_calls
    assert not any("reset" in a or "--https=8444" in a or "--https=8443" in a for a in ts_calls)

    curl_urls = [c["args"][-1] for c in calls if c["tool"] == "curl"]
    assert curl_urls == [
        "http://127.0.0.1:8765/v1/health",
        "http://127.0.0.1:8788/healthz",
        "http://127.0.0.1:6007/healthz",
        f"https://{CORE_HOST}/healthz",
    ]

    env = _read_env(repo / "deploy" / ".env")
    assert env["BASTION_CONSOLE_URL"] == f"https://{CORE_HOST}"
    assert env["NTFY_BASE_URL"] == f"https://{CORE_HOST}:8443"
    assert console_url_file.read_text().strip() == f"https://{CORE_HOST}"
    assert f"https://{CORE_HOST}/enroll" in res.stdout
    for secret in (FAKE_EDGE_TOKEN, FAKE_GW_TOKEN, FAKE_PRESENCE_TOKEN, FAKE_TOPIC):
        assert secret not in res.stdout + res.stderr
    assert "scripts/deploy-aws.sh env" in res.stdout


def test_phase3_rollback_from_server_url(tmp_path):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=[
            f"BASTION_EDGE_TOKEN={FAKE_EDGE_TOKEN}",
            f"BASTION_GATEWAY_TOKEN={FAKE_GW_TOKEN}",
            f"BASTION_PRESENCE_TOKEN={FAKE_PRESENCE_TOKEN}",
            f"BASTION_NTFY_TOPIC={FAKE_TOPIC}",
            "BASTION_CORE_HOST=",
            f"BASTION_CONSOLE_URL=https://{CORE_HOST}",
            f"NTFY_BASE_URL=https://{CORE_HOST}:8443",
            "COMPOSE_PROFILES=actions",
        ],
        gateway_env=_gateway_env(),
        console_url_file_content=f"https://{CORE_HOST}\n",
        server_up=False,
    )
    res = _run_script(repo, stub_bin, console_url_file, "setup-phase3.sh", "--no-update")
    assert res.returncode == 0, res.stderr + res.stdout

    env = _read_env(repo / "deploy" / ".env")
    assert env["BASTION_CONSOLE_URL"] == f"https://{LOCAL_HOST}:8444"
    assert env["NTFY_BASE_URL"] == f"https://{LOCAL_HOST}:8443"
    assert not console_url_file.exists()

    calls = _calls(log_path)
    ts_calls = [c["args"] for c in calls if c["tool"] == "tailscale"]
    assert ["serve", "--tcp=8765", "off"] in ts_calls
    assert ["serve", "--tcp=8788", "off"] in ts_calls
    assert ["serve", "--http=6006", "--set-path=/v1/traces", "off"] in ts_calls
    assert ["compose", "-f", str(repo / "deploy/docker-compose.mac.yml"), "rm", "-sf",
            "trace-filter"] in [c["args"] for c in _calls(log_path) if c["tool"] == "docker"]
    assert ["serve", "--bg", "--https=8443", "http://127.0.0.1:8090"] in ts_calls
    assert ["serve", "--bg", "--https=8444", "http://127.0.0.1:8787"] in ts_calls
    assert not any("reset" in a or "--https=443" in " ".join(a) for a in ts_calls)

    sudo_calls = [c["args"] for c in calls if c["tool"] == "sudo"]
    assert any(
        "enable-presence" in a and "http://127.0.0.1:8787" in a
        for a in sudo_calls
    )
    assert any(
        "enable-executor" in a
        and LOCAL_HOST in a
        and f"https://{LOCAL_HOST}:8444" in a
        for a in sudo_calls
    )

    docker_calls = [c["args"] for c in calls if c["tool"] == "docker"]
    assert any(
        str(repo / "deploy/docker-compose.yml") in a and "up" in a
        for a in docker_calls
    )
    assert any("exec" in a and "bastion-core" in a for a in docker_calls)
    assert not any("down" in a or "--remove-orphans" in a for a in docker_calls)


@pytest.mark.parametrize("script", ["setup-phase2.sh", "setup-phase3.sh"])
def test_rollback_refuses_while_the_server_still_runs(tmp_path, script):
    """Two cores must never run together."""
    lines = [x for x in _phase2_env(["BASTION_CORE_HOST="]) if "CONSOLE_URL" not in x]
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=[*lines, f"BASTION_CONSOLE_URL=https://{CORE_HOST}"],
        gateway_env=_gateway_env(),
    )
    res = _run_script(repo, stub_bin, console_url_file, script, "--no-update")
    assert res.returncode != 0
    assert "two cores must not run together" in res.stderr
    assert not any(c["tool"] in ("docker", "sudo") for c in _calls(log_path))


@pytest.mark.parametrize("traces_port", ["6006", "6007"])
def test_phase3_rollback_clears_leftover_serve_entries_even_after_env_restore(
        tmp_path, traces_port):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=_phase2_env(["BASTION_CORE_HOST="]),
        gateway_env=_gateway_env(),
        serve_status={
            "TCP": {
                "443": {"HTTPS": True},
                "8765": {"TCPForward": "127.0.0.1:8765"},
                "8788": {"TCPForward": "127.0.0.1:8788"},
                "6006": {"HTTP": True},
            },
            "Web": {
                f"{LOCAL_HOST}:6006": {
                    "Handlers": {
                        "/v1/traces": {"Proxy": f"http://127.0.0.1:{traces_port}/v1/traces"},
                    }
                }
            },
        },
    )
    res = _run_script(repo, stub_bin, console_url_file, "setup-phase3.sh", "--no-update")
    assert res.returncode == 0, res.stderr + res.stdout

    ts_calls = [c["args"] for c in _calls(log_path) if c["tool"] == "tailscale"]
    assert ["serve", "--tcp=8765", "off"] in ts_calls
    assert ["serve", "--tcp=8788", "off"] in ts_calls
    assert ["serve", "--http=6006", "--set-path=/v1/traces", "off"] in ts_calls
    assert ["compose", "-f", str(repo / "deploy/docker-compose.mac.yml"), "rm", "-sf",
            "trace-filter"] in [c["args"] for c in _calls(log_path) if c["tool"] == "docker"]
    assert not any("443" in " ".join(a) or "reset" in a for a in ts_calls)


@pytest.mark.parametrize("bad_host", [
    "https://bastion-vm.example.ts.net",
    "bastion-vm.example.ts.net:443",
    "bastion-vm.example.ts.net/",
    "bastion-vm.example.ts.net.",
    "bastion-vm.example.com",
    "ts.net",
    "Bastion.example.ts.net",
    "-bad.example.ts.net",
    "bad-.example.ts.net",
    "bad host.example.ts.net",
])
@pytest.mark.parametrize("script", ["setup-phase2.sh", "setup-phase3.sh"])
def test_invalid_core_host_rejected_before_side_effects(tmp_path, script, bad_host):
    repo, stub_bin, log_path, console_url_file = _make_sandbox(
        tmp_path,
        env_lines=_phase2_env([f"BASTION_CORE_HOST={bad_host}"]),
        gateway_env=_gateway_env(),
    )
    res = _run_script(repo, stub_bin, console_url_file, script, "--no-update")
    assert res.returncode != 0
    assert "BASTION_CORE_HOST" in res.stderr
    assert _calls(log_path) == []
