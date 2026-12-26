"""Safety and layout checks for the Docker Compose files."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
DEPLOY = REPO / "deploy"
BASE_FILE = DEPLOY / "docker-compose.yml"
AWS_FILE = DEPLOY / "docker-compose.aws.yml"
MAC_FILE = DEPLOY / "docker-compose.mac.yml"
AWS_ENV_EXAMPLE = DEPLOY / ".env.aws.example"


class _ComposeLoader(yaml.SafeLoader):
    pass


# Compose's !reset tag clears inherited lists (such as profiles under extends).
_ComposeLoader.add_constructor(
    "!reset",
    lambda loader, node: loader.construct_sequence(node)
    if isinstance(node, yaml.SequenceNode)
    else None,
)


def _load(path: Path, *, allow_compose_tags: bool = False) -> dict:
    loader = _ComposeLoader if allow_compose_tags else yaml.SafeLoader
    return yaml.load(path.read_text(), Loader=loader)


def _has_host_network(service: dict) -> bool:
    return service.get("network_mode") == "host"


def _published_ports(doc: dict) -> list[str]:
    out = []
    for svc in doc["services"].values():
        out.extend(str(p) for p in svc.get("ports") or [])
    return out


def _has_flag_value(cmd: list[str], flag: str, value: str) -> bool:
    return any(part == flag and cmd[i + 1] == value for i, part in enumerate(cmd[:-1]))


def test_aws_services_and_isolation():
    aws = _load(AWS_FILE)
    assert aws["name"] == "bastion"
    assert set(aws["services"]) == {"core", "web", "ntfy"}

    for name, svc in aws["services"].items():
        assert "build" not in svc, f"{name} must not build on the server"
        assert not _has_host_network(svc), f"{name} must not use host networking"

    default_net = aws["networks"]["default"]
    assert default_net["enable_ipv4"] is False
    assert default_net["enable_ipv6"] is True

    ports = _published_ports(aws)
    assert ports
    # On an IPv6-only network Docker drops 127.0.0.1 bindings, so publish on loopback ::1 only.
    assert all(p.startswith("[::1]:") for p in ports), ports


def test_aws_hardening_limits_and_logging():
    aws = _load(AWS_FILE)
    expected_mem = {"core": "448m", "web": "192m", "ntfy": "96m"}

    for name in ("core", "web"):
        svc = aws["services"][name]
        assert svc["image"] == "bastion-core:${BASTION_IMAGE_TAG:-current}"
        assert svc["pull_policy"] == "never"
        assert svc["read_only"] is True
        assert "/tmp" in svc["tmpfs"]
        assert "ALL" in svc["cap_drop"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert svc["restart"] == "unless-stopped"

    for name, mem in expected_mem.items():
        svc = aws["services"][name]
        assert svc["mem_limit"] == mem
        assert svc["memswap_limit"] == mem
        logging = svc["logging"]
        assert logging["driver"] == "json-file"
        assert logging["options"]["max-size"] == "10m"
        assert logging["options"]["max-file"] == "3"


def test_aws_env_and_endpoints():
    aws = _load(AWS_FILE)
    core_env = aws["services"]["core"]["environment"]
    web_env = aws["services"]["web"]["environment"]

    assert web_env["ANTHROPIC_API_KEY"] == ""
    assert "BASTION_MAC_IP6:?" in core_env["BASTION_EDGE_URL"]
    assert "BASTION_MAC_IP6:?" in core_env["BASTION_GATEWAY_URL"]
    # Tailscale Serve answers 404 for the bare address, so Phoenix needs the Mac's name.
    assert core_env["PHOENIX_COLLECTOR_ENDPOINT"] == "http://${BASTION_MAC_NAME}:6006"
    [host] = aws["services"]["core"]["extra_hosts"]
    assert host.startswith("${BASTION_MAC_NAME:?") and host.endswith("=${BASTION_MAC_IP6}")
    assert core_env["BASTION_NTFY_URL"] == "http://ntfy:80"
    assert "BASTION_MAC_IP6:?" in web_env["BASTION_EDGE_URL"]
    assert "BASTION_MAC_IP6:?" in web_env["BASTION_GATEWAY_URL"]
    assert "PHOENIX_COLLECTOR_ENDPOINT" not in web_env

    assert _has_flag_value(aws["services"]["web"]["command"], "--host", "::")


def test_aws_never_mentions_signing_key_or_gateway_env():
    forbidden = ("BASTION_GATEWAY_KEY", "BASTION_GATEWAY_PUBLIC", ".env.gateway")
    for path in (AWS_FILE, AWS_ENV_EXAMPLE):
        text = path.read_text()
        for token in forbidden:
            assert token not in text, f"{path.name} must not mention {token}"


def test_ntfy_image_matches_base():
    base = _load(BASE_FILE)
    aws = _load(AWS_FILE)
    assert aws["services"]["ntfy"]["image"] == base["services"]["ntfy"]["image"]


def test_phoenix_loads_nothing_from_outside():
    env = _load(BASE_FILE)["services"]["phoenix"]["environment"]
    assert env["PHOENIX_TELEMETRY_ENABLED"] == "false"
    assert env["PHOENIX_ALLOW_EXTERNAL_RESOURCES"] == "false"


def test_mac_services_and_ports():
    mac = _load(MAC_FILE, allow_compose_tags=True)
    assert mac["name"] == "bastion"
    assert set(mac["services"]) == {"gateway", "phoenix", "trace-filter"}
    assert "phoenix-data" in mac["volumes"]

    for name in ("gateway", "phoenix"):
        ext = mac["services"][name]["extends"]
        assert ext == {"file": "docker-compose.yml", "service": name}

    assert mac["services"]["gateway"]["profiles"] == []
    assert mac["services"]["gateway"]["ports"] == ["127.0.0.1:8788:8788"]
    traces = mac["services"]["trace-filter"]
    assert traces["ports"] == ["127.0.0.1:6007:6007"]
    assert not {"env_file", "environment", "volumes"} & set(traces)   # it holds no secret
    assert traces["mem_limit"] == traces["memswap_limit"] == "256m"
    assert traces["read_only"] is True and traces["cap_drop"] == ["ALL"]
    assert "two cores" in MAC_FILE.read_text().lower()

    ports = _published_ports(mac)
    assert all(p.startswith("127.0.0.1:") for p in ports), ports


def test_env_aws_example_names_only():
    lines = [
        line.strip()
        for line in AWS_ENV_EXAMPLE.read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    keys = [line.split("=", 1)[0] for line in lines]
    assert keys == [
        "ANTHROPIC_API_KEY",
        "BASTION_EDGE_TOKEN",
        "BASTION_PRESENCE_TOKEN",
        "BASTION_GATEWAY_TOKEN",
        "BASTION_NTFY_TOPIC",
        "NTFY_BASE_URL",
        "BASTION_CONSOLE_URL",
        "BASTION_MAC_IP6",
        "BASTION_MAC_NAME",
        "TZ",
    ]
    for line in lines:
        key, val = line.split("=", 1)
        if key != "TZ":
            assert val == "", f"{key} must have no value in {AWS_ENV_EXAMPLE.name}"


def _compose_available() -> bool:
    if not shutil.which("docker"):
        return False
    res = subprocess.run(["docker", "compose", "version"], capture_output=True)
    return res.returncode == 0


@pytest.mark.skipif(not _compose_available(), reason="docker compose not available")
def test_docker_compose_config(tmp_path):
    for src in (BASE_FILE, AWS_FILE, MAC_FILE):
        shutil.copy(src, tmp_path / src.name)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "ANTHROPIC_API_KEY=dummy",
                "BASTION_EDGE_TOKEN=dummy",
                "BASTION_PRESENCE_TOKEN=dummy",
                "BASTION_GATEWAY_TOKEN=dummy",
                "BASTION_NTFY_TOPIC=dummy",
                "NTFY_BASE_URL=https://example.invalid:8443",
                "BASTION_CONSOLE_URL=https://example.invalid",
                "BASTION_MAC_IP6=fd7a:115c:a1e0::1",
                "BASTION_MAC_NAME=mac.example.ts.net",
                "TZ=America/New_York",
            ]
        )
        + "\n"
    )
    clean_env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")}

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "compose", *args],
            cwd=tmp_path,
            env=clean_env,
            capture_output=True,
            text=True,
        )

    for name in (BASE_FILE.name, AWS_FILE.name, MAC_FILE.name):
        res = run("-f", str(tmp_path / name), "--env-file", str(env_file), "config")
        assert res.returncode == 0, f"{name}: {res.stderr}"

    aws_json = json.loads(
        run(
            "-f", str(tmp_path / AWS_FILE.name),
            "--env-file", str(env_file),
            "config", "--format", "json",
        ).stdout
    )
    assert set(aws_json["services"]) == {"core", "web", "ntfy"}
    assert aws_json["networks"]["default"]["enable_ipv4"] is False
    assert aws_json["networks"]["default"]["enable_ipv6"] is True
    assert aws_json["services"]["web"]["environment"]["ANTHROPIC_API_KEY"] == ""
    for svc in aws_json["services"].values():
        for port in svc.get("ports") or []:
            assert port["host_ip"] == "::1"

    mac_services = run(
        "-f", str(tmp_path / MAC_FILE.name),
        "--env-file", str(env_file),
        "config", "--services",
    ).stdout.splitlines()
    assert set(mac_services) == {"gateway", "phoenix", "trace-filter"}

    mac_json = json.loads(
        run(
            "-f", str(tmp_path / MAC_FILE.name),
            "--env-file", str(env_file),
            "config", "--format", "json",
        ).stdout
    )
    assert mac_json["volumes"]["phoenix-data"]["name"] == "bastion_phoenix-data"
    assert mac_json["services"]["gateway"]["ports"][0]["host_ip"] == "127.0.0.1"
    assert mac_json["services"]["gateway"]["ports"][0]["published"] == "8788"
    assert mac_json["services"]["phoenix"]["ports"][0]["host_ip"] == "127.0.0.1"
    assert mac_json["services"]["phoenix"]["ports"][0]["published"] == "6006"

    # BASTION_MAC_IP6 must be required with a clear error when missing.
    bad_env = tmp_path / ".env.missing-ip6"
    bad_env.write_text("TZ=America/New_York\n")
    res = run("-f", str(tmp_path / AWS_FILE.name), "--env-file", str(bad_env), "config")
    assert res.returncode != 0
    assert "set BASTION_MAC_" in res.stderr   # Compose names either missing one first
