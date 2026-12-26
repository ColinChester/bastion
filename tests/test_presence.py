"""Sleep reporting: the Mac's heartbeat, the console endpoint and the silence alert."""

from __future__ import annotations

import io
import json
import logging
import sys
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from test_core import env, standard_script, start_at_zero, worker  # noqa: F401  (fixture)

from bastion import cli, power, presence
from bastion.config import PresenceConfig, load_config
from bastion.core import macstate
from bastion.core.edge import EdgeError
from bastion.core.models import ModelError
from bastion.core.push import digest_text
from bastion.core.web import create_app
from bastion.daemon import setup_logging
from bastion.presence import Reporter, allowed_url, start_presence

TOKEN = "a" * 64
MIN = 60_000


# ---- the Mac's side -------------------------------------------------------------------


def reporter(replies=None):
    sent = []

    def answer(request):
        sent.append((request, json.loads(request.content)))
        reply = replies.pop(0) if replies else 200
        if isinstance(reply, Exception):
            raise reply
        return httpx.Response(reply, json={})

    client = httpx.Client(transport=httpx.MockTransport(answer))
    return Reporter(PresenceConfig("https://vm.example.ts.net/", TOKEN), client), sent


def test_heartbeat_carries_only_a_state_and_the_token():
    r, sent = reporter()
    assert r.send()
    request, body = sent[0]
    assert str(request.url) == "https://vm.example.ts.net/api/presence"
    assert request.headers["Authorization"] == f"Bearer {TOKEN}" and body == {"state": "awake"}


def test_dark_wakes_overnight_still_say_asleep():
    """The heartbeat thread runs for a few seconds in each dark wake. Only a full wake counts."""
    r, sent = reporter()
    allowed = []
    power.handle(power.WILL_SLEEP, lambda: allowed.append(1), r.going_to_sleep, r.woke)
    power.handle(0xE0000320, lambda: allowed.append(3), r.going_to_sleep, r.woke)  # will power on
    r.send()                     # a dark wake
    r.send()
    power.handle(power.HAS_POWERED_ON, lambda: allowed.append(2), r.going_to_sleep, r.woke)
    r.send()
    assert [b["state"] for _, b in sent] == ["asleep", "asleep", "asleep", "awake"]
    assert allowed == [1]


def test_sleep_is_always_allowed_even_if_the_message_fails():
    allowed = []

    def boom():
        raise RuntimeError

    for message in (power.CAN_SLEEP, power.WILL_SLEEP):
        power.handle(message, lambda: allowed.append(1), boom, boom)
    power.handle(power.HAS_POWERED_ON, lambda: allowed.append(1), boom, boom)
    assert len(allowed) == 2


def test_a_stuck_network_does_not_hold_up_sleep(monkeypatch):
    monkeypatch.setattr(presence, "SLEEP_WAIT_S", 0.05)
    r, sent = reporter()
    stuck, allowed = threading.Event(), []
    monkeypatch.setattr(r._http, "post", lambda *a, **k: stuck.wait(10) and httpx.Response(200))
    start = time.monotonic()
    power.handle(power.WILL_SLEEP, lambda: allowed.append(1), r.going_to_sleep, r.woke)
    assert allowed == [1] and time.monotonic() - start < 5
    stuck.set()


def test_a_wake_is_sent_at_once(monkeypatch):
    r, sent = reporter()
    monkeypatch.setattr(power, "watch", lambda *_: True)
    r.state = "asleep"
    r.start()

    def wait_for(state):
        end = time.monotonic() + 5
        while time.monotonic() < end and not (sent and sent[-1][1]["state"] == state):
            time.sleep(0.01)
        return sent[-1][1]["state"] == state

    assert wait_for("asleep")
    r.woke()
    assert wait_for("awake")


def test_failures_are_logged_once_per_change_without_the_token(caplog):
    r, _ = reporter([httpx.ConnectError("no route"), 502, 200, 401])
    with caplog.at_level("INFO"):
        assert [r.send() for _ in range(4)] == [False, False, True, False]
    ours = [r for r in caplog.records if r.name == "bastion.presence"]
    assert len(ours) == 3 and TOKEN not in caplog.text


def test_the_daemon_log_has_no_line_per_request(tmp_path):
    before = logging.getLogger("httpx").level
    setup_logging(tmp_path / "x.log")
    assert not logging.getLogger("httpx").isEnabledFor(logging.INFO)
    logging.getLogger("httpx").setLevel(before)


@pytest.mark.parametrize("url,ok", [
    ("https://vm.example.ts.net", True), ("http://127.0.0.1:8787", True),
    ("http://localhost:8787", True), ("http://vm.example.ts.net", False),
    ("http://127.0.0.1.evil.example", False), ("ftp://127.0.0.1", False), ("", False),
    ("https://x:abc", False)])
def test_the_token_is_never_sent_in_the_clear(url, ok):
    assert allowed_url(url) == ok
    if not ok:
        assert start_presence(PresenceConfig(url, TOKEN)) is None


@pytest.mark.skipif(sys.platform != "darwin", reason="needs macOS")
def test_macos_accepts_the_sleep_listener():
    assert power.watch(lambda: None, lambda: None)


def test_enable_presence_reads_the_token_from_stdin(monkeypatch, tmp_path, capsys):
    path = tmp_path / "config.toml"
    path.write_text('[edge_api]\nenabled = true\n')
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(sys, "stdin", io.StringIO(TOKEN + "\n"))
    args = ["--config", str(path), "enable-presence", "--url"]
    assert cli.main([*args, "http://127.0.0.1:8787"]) == 0
    cfg = load_config(path)
    assert cfg.presence == PresenceConfig("http://127.0.0.1:8787", TOKEN)
    assert cfg.edge_api.enabled and TOKEN not in capsys.readouterr().out
    monkeypatch.setattr(sys, "stdin", io.StringIO(TOKEN + "\n"))
    with pytest.raises(SystemExit):
        cli.main([*args, "http://vm.example.ts.net"])
    monkeypatch.setattr(sys, "stdin", io.StringIO("é" * 32 + "\n"))
    with pytest.raises(SystemExit):
        cli.main([*args, "http://127.0.0.1:8787"])
    monkeypatch.setattr(sys, "stdin", io.StringIO("b" * 64 + "\n"))   # a second run replaces it
    assert cli.main([*args, "http://127.0.0.1:8787"]) == 0
    assert load_config(path).presence.token == "b" * 64
    assert path.stat().st_mode & 0o777 == 0o600


# ---- the console endpoint -------------------------------------------------------------


def test_only_the_token_can_report_and_only_a_state(env):  # noqa: F811
    s, core = env["settings"], env["core"]
    post = TestClient(create_app(s, core)).post
    assert post("/api/presence", json={"state": "asleep"}).status_code == 404   # not set up
    s.presence_token = TOKEN
    good = {"Authorization": f"Bearer {TOKEN}"}
    for headers in ({}, {"Authorization": "Bearer "}, {"Authorization": f"Bearer {TOKEN}b"}):
        assert post("/api/presence", json={"state": "asleep"}, headers=headers).status_code == 401
    for body in ({"state": "gone"}, {}, {"state": "awake", "x": 1}, {"state": ["awake"]}):
        assert post("/api/presence", json=body, headers=good).status_code == 400
    assert macstate.load(core) is None
    assert post("/api/presence", json={"state": "asleep"}, headers=good).status_code == 200
    assert macstate.load(core).asleep


def test_since_is_when_the_state_began(env):  # noqa: F811
    core = env["core"]
    for state, t in (("awake", 1), ("asleep", 5), ("asleep", 9)):
        macstate.record(core, state, t)
    assert macstate.load(core) == macstate.MacState("asleep", 5, 9)


# ---- the core -------------------------------------------------------------------------


@pytest.fixture
def quiet(env, monkeypatch):  # noqa: F811
    """A worker whose Mac doesn't answer."""
    start_at_zero(env)
    w, _ = worker(env, standard_script())
    real = env["edge"].query

    def down(*_, **__):
        raise EdgeError("no route")

    monkeypatch.setattr(env["edge"], "query", down)
    env["up"] = lambda: monkeypatch.setattr(env["edge"], "query", real)
    monkeypatch.setattr(w, "maybe_digest", lambda: False)   # not a push these tests are about
    return w, env


def run_watch(w, start, minutes):
    for m in range(minutes + 1):
        w.watch_mac(start + m * MIN, start + m * MIN)


def test_a_sleeping_mac_is_not_an_outage(quiet):
    w, env = quiet  # noqa: F811
    macstate.record(env["core"], "asleep")
    assert [w.step(15) for _ in range(12)] == [60] * 12
    assert w._failures == 0 and env["pushes"] == []
    run_watch(w, int(time.time() * 1000), 12 * 60)
    assert env["pushes"] == []
    env["up"]()
    macstate.record(env["core"], "awake")
    assert w.step(60) == env["settings"].poll_seconds     # picks up where it left off
    assert env["core"].list_incidents()


def test_silence_without_a_sleep_message_is_pushed_once(quiet):
    w, env = quiet  # noqa: F811
    t = 1_000_000_000_000
    macstate.record(env["core"], "awake", t)
    run_watch(w, t, 14)
    assert env["pushes"] == []
    run_watch(w, t + 15 * MIN, 120)
    [push] = env["pushes"]
    assert push.headers["Title"] == "Bastion: your Mac went silent"
    # it comes back, then goes silent again: that is news
    t += 300 * MIN
    macstate.record(env["core"], "awake", t)
    run_watch(w, t, 20)
    assert len(env["pushes"]) == 2


def test_no_silence_alert_while_bastiond_still_answers(quiet):
    w, env = quiet  # noqa: F811
    env["up"]()
    macstate.record(env["core"], "awake", 1_000_000_000_000)
    run_watch(w, 1_000_000_000_000, 60)
    assert env["pushes"] == []


def test_a_core_that_slept_too_does_not_blame_the_mac(quiet):
    """While both run on one Mac, the core may wake first and see an old heartbeat."""
    w, env = quiet  # noqa: F811
    t = 1_000_000_000_000
    macstate.record(env["core"], "awake", t)
    w.watch_mac(t, MIN)
    woke = t + 8 * 60 * MIN
    w.watch_mac(woke, 2 * MIN)               # running time stood still
    w.watch_mac(woke + 14 * MIN, 16 * MIN)
    assert env["pushes"] == []
    w.watch_mac(woke + 15 * MIN, 17 * MIN)   # but if it stays silent, say so
    assert len(env["pushes"]) == 1


def test_slow_passes_do_not_postpone_the_silence_alert(quiet):
    w, env = quiet  # noqa: F811
    t = 1_000_000_000_000
    macstate.record(env["core"], "awake", t)
    for m in (0, 13, 26):
        w.watch_mac(t + m * MIN, t + m * MIN)
    assert len(env["pushes"]) == 1


def test_a_clock_set_back_does_not_hide_silence(quiet):
    w, env = quiet  # noqa: F811
    t = 1_000_000_000_000
    macstate.record(env["core"], "awake", t)
    w.watch_mac(t, t)
    for m in range(16):
        w.watch_mac(t - 60 * MIN + m * MIN, t + m * MIN)
    [push] = env["pushes"]
    assert "for 15 minutes" in push.content.decode()


def test_failing_queries_count_while_bastiond_answers(quiet, monkeypatch):
    """A late heartbeat alone must not hide that detections can't be read."""
    w, env = quiet  # noqa: F811
    macstate.record(env["core"], "awake", 1)
    w.step(15)
    assert w._failures == 0      # nothing answers: the silence alert covers it

    def only_status(name, **_):
        if name != "status":
            raise EdgeError("HTTP 500")
        return {}

    monkeypatch.setattr(env["edge"], "query", only_status)
    w.step(15)
    assert w._failures == 1


def test_awake_mac_with_a_broken_connection_is_still_an_outage(quiet):
    w, env = quiet  # noqa: F811
    macstate.record(env["core"], "awake")
    w.step(15)
    assert w._failures == 1


def test_a_model_outage_counts_while_the_mac_sleeps(quiet, monkeypatch):
    w, env = quiet  # noqa: F811
    macstate.record(env["core"], "asleep")

    def fail():
        raise ModelError("AuthenticationError: x")

    monkeypatch.setattr(w, "run_once", fail)
    w.step(15)
    assert w._failures == 1


def test_digest_says_asleep_instead_of_unreachable(env):  # noqa: F811
    s, core = env["settings"], env["core"]
    _, body = digest_text(core, None, s, asleep_since_ms=1_000_000_000_000)
    assert "The Mac has been asleep since Sep 9, 01:46." in body and "⚠" not in body
    assert "Could not reach bastiond" in digest_text(core, None, s)[1]
