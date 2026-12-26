import json
import os
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TEMPLATE = REPO / "deploy" / "tailscale" / "policy.hujson.tmpl"
MAC = ["100.64.0.1", "fd7a:115c:a1e0::1"]
PHONE = ["100.64.0.2", "fd7a:115c:a1e0::2"]
STATUS = {
    "BackendState": "Running",
    "Self": {"UserID": 7, "TailscaleIPs": MAC},
    "User": {"7": {"LoginName": "me@example.com"}},
    "Peer": {
        "a": {"UserID": 7, "TailscaleIPs": PHONE},
        "b": {"UserID": 7, "TailscaleIPs": ["100.64.0.3"], "Tags": ["tag:bastion-vm"]},
        "c": {"UserID": 9, "TailscaleIPs": ["100.64.0.4"]},   # someone else's
    },
}


def _run(tmp_path, status):
    stub = tmp_path / "tailscale"
    (tmp_path / "status.json").write_text(json.dumps(status))
    stub.write_text(f'#!/bin/sh\ncat "{tmp_path}/status.json"\n')
    stub.chmod(0o755)
    return subprocess.run(
        ["bash", str(REPO / "scripts" / "tailnet-policy.sh")], capture_output=True, text=True,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}, timeout=30)


def _policy(tmp_path):
    proc = _run(tmp_path, STATUS)
    assert proc.returncode == 0, proc.stderr
    text = re.sub(r"^\s*//.*$", "", proc.stdout, flags=re.M)
    return json.loads(re.sub(r",(\s*[\]}])", r"\1", text))   # HuJSON: comments, trailing commas


def test_server_reaches_only_three_ports_on_the_mac(tmp_path):
    p = _policy(tmp_path)
    assert "acls" not in p
    assert p["grants"] == [
        {"src": ["autogroup:owner"], "dst": ["autogroup:self"], "ip": ["*"]},
        {"src": ["autogroup:owner"], "dst": ["tag:bastion-vm"],
         "ip": ["tcp:22", "tcp:443", "tcp:8443"]},
        {"src": ["tag:bastion-vm"], "dst": ["mac-ip4", "mac-ip6"],
         "ip": ["tcp:8765", "tcp:8788", "tcp:6006"]},
    ]
    assert p["hosts"] == {"mac-ip4": MAC[0], "mac-ip6": MAC[1]}


def test_ssh_is_ubuntu_only_and_never_prompts(tmp_path):
    p = _policy(tmp_path)
    assert p["ssh"] == [
        {"action": "check", "src": ["autogroup:owner"], "dst": ["autogroup:self"],
         "users": ["autogroup:nonroot", "root"]},
        {"action": "accept", "src": ["autogroup:owner"], "dst": ["tag:bastion-vm"],
         "users": ["ubuntu"]},
    ]
    assert p["sshTests"] == [{"src": "me@example.com", "dst": ["tag:bastion-vm"],
                              "accept": ["ubuntu"], "deny": ["root"]}]


def test_policy_tests_cover_the_phone_but_not_the_server_itself(tmp_path):
    deny = _policy(tmp_path)["tests"][0]["deny"]
    assert {"100.64.0.2:443", "[fd7a:115c:a1e0::2]:443", "mac-ip4:3773", "mac-ip6:443"} <= set(deny)
    assert not any("100.64.0.3" in d or "100.64.0.4" in d for d in deny)


def test_refuses_to_run_signed_out_or_on_a_tagged_device(tmp_path):
    for status in ({**STATUS, "BackendState": "NeedsLogin"},
                   {**STATUS, "Self": {**STATUS["Self"], "Tags": ["tag:bastion-vm"]}}):
        proc = _run(tmp_path, status)
        assert proc.returncode != 0
        assert proc.stdout == ""


def test_template_has_no_private_details():
    text = TEMPLATE.read_text(encoding="utf-8")
    assert "@" not in text
    assert ".ts.net" not in text
    assert not re.search(r"\b100\.\d+\.\d+\.\d+\b|fd7a:", text)
